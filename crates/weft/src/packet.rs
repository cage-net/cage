//! Custom IP/TCP packet encoding and decoding boundary.

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, Range},
};

use crate::{packet_pool::PacketPool, wire::checksum};
use bytes::{Buf, Bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    Malformed,
    Unsupported,
    AddressFamily,
    TooLarge,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    #[default]
    None,
    Syn,
    Fin,
    Rst,
}

impl Control {
    pub fn sequence_len(self) -> usize {
        usize::from(matches!(self, Self::Syn | Self::Fin))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    pub value: u32,
    pub echo: u32,
}

/// Owned, public TCP representation. The runtime also uses a borrowed
/// representation so it need not transfer a reusable packet into `Bytes`.
pub type Segment = SegmentData<Bytes>;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SegmentData<P> {
    pub ecn: u8,
    pub ece: bool,
    pub cwr: bool,
    pub sequence: u32,
    pub acknowledgement: Option<u32>,
    pub control: Control,
    pub window: u16,
    pub max_segment_size: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub sacks: [Option<(u32, u32)>; 3],
    pub timestamp: Option<Timestamp>,
    pub payload: P,
}

impl<P: Deref<Target = [u8]>> SegmentData<P> {
    pub fn sequence_len(&self) -> usize {
        self.payload.len() + self.control.sequence_len()
    }

    /// TCP header length including options and padding.
    pub fn header_len(&self) -> usize {
        header_len(
            self.max_segment_size.is_some(),
            self.window_scale.is_some(),
            self.sack_permitted,
            self.timestamp.is_some(),
            self.sacks.iter().flatten().count(),
        )
    }
}

pub(crate) fn header_len(
    mss: bool,
    window_scale: bool,
    sack_permitted: bool,
    timestamp: bool,
    sacks: usize,
) -> usize {
    let length = 20
        + if mss { 4 } else { 0 }
        + if window_scale { 3 } else { 0 }
        + if sack_permitted { 2 } else { 0 }
        + if timestamp { 10 } else { 0 }
        + if sacks > 0 { 2 + 8 * sacks } else { 0 };
    length.next_multiple_of(4)
}

pub type TcpPacket = TcpPacketData<Bytes>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPacketData<P> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub segment: SegmentData<P>,
}

/// Accepts only complete, unfragmented TCP packets; extension headers and reassembly are normalized in the IP layer before entering here.
pub fn decode_tcp(packet: &[u8]) -> Result<TcpPacket, PacketError> {
    let (mut decoded, payload) = decode(packet, true)?;
    decoded.segment.payload = Bytes::copy_from_slice(&packet[payload]);
    Ok(decoded)
}

/// Like `decode_tcp`, keeping the payload backed by the input buffer; avoids copying or extra allocation when there are no trailing bytes.
pub fn decode_tcp_bytes(packet: Bytes) -> Result<TcpPacket, PacketError> {
    decode_owned(packet, true)
}

/// IP validation has already checked the IPv4 header. The returned payload
/// borrows the raw packet only until the connection has consumed it.
pub(crate) fn decode_tcp_ingested(packet: &[u8]) -> Result<TcpPacketData<&[u8]>, PacketError> {
    let (mut decoded, payload) = decode(packet, false)?;
    decoded.segment.payload = &packet[payload];
    Ok(decoded)
}

fn decode_owned(mut packet: Bytes, verify_ipv4: bool) -> Result<TcpPacket, PacketError> {
    let (mut decoded, payload) = decode(&packet, verify_ipv4)?;
    packet.truncate(payload.end);
    packet.advance(payload.start);
    decoded.segment.payload = packet;
    Ok(decoded)
}

/// Checks IP length, version, and the optional IPv4 checksum.
/// Fragmentation is not handled here, so IPv4 fragments are rejected as malformed. Returns the TCP byte range and endpoint addresses.
fn decode_ip(
    packet: &[u8],
    verify_ipv4: bool,
) -> Result<(IpAddr, IpAddr, Range<usize>), PacketError> {
    let malformed = Err(PacketError::Malformed);
    match packet.first().map(|v| v >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return malformed;
            }
            let header = usize::from(packet[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header < 20 || packet.len() < header || header > total || packet.len() < total {
                return malformed;
            }
            if verify_ipv4 && checksum::data(&packet[..header]) != !0 {
                return malformed;
            }
            if packet[6] & 0x20 != 0 || u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0 {
                return malformed;
            }
            if packet[9] != 6 {
                return Err(PacketError::Unsupported);
            }
            let source = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap());
            let destination = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap());
            Ok((source.into(), destination.into(), header..total))
        }
        Some(6) => {
            if packet.len() < 40 {
                return malformed;
            }
            let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if packet.len() < total {
                return malformed;
            }
            if packet[6] != 6 {
                return Err(PacketError::Unsupported);
            }
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
            Ok((source.into(), destination.into(), 40..total))
        }
        _ => malformed,
    }
}

/// Returns the packet representation without payload along with the payload byte range in the input.
fn decode<P: Default>(
    packet: &[u8],
    verify_ipv4: bool,
) -> Result<(TcpPacketData<P>, Range<usize>), PacketError> {
    let (source, destination, tcp_range) = decode_ip(packet, verify_ipv4)?;
    let tcp = &packet[tcp_range.clone()];
    let (segment, payload) = decode_segment(tcp, &source, &destination)?;
    let decoded = TcpPacketData {
        source: SocketAddr::new(source, u16::from_be_bytes([tcp[0], tcp[1]])),
        destination: SocketAddr::new(destination, u16::from_be_bytes([tcp[2], tcp[3]])),
        segment: SegmentData {
            ecn: if packet[0] >> 4 == 4 {
                packet[1] & 3
            } else {
                (packet[1] >> 4) & 3
            },
            ..segment
        },
    };
    let offset = tcp_range.start;
    Ok((decoded, offset + payload.start..offset + payload.end))
}

/// One's-complement sum of the TCP pseudo-header; matches `checksum::pseudo_header` without per-field generic summing.
fn pseudo_header(source: &IpAddr, destination: &IpAddr, length: usize) -> u16 {
    let mut sum = 6 + (length as u32 & 0xffff);
    let mut add = |octets: &[u8]| {
        for word in octets.as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*word));
        }
    };
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            add(&source.octets());
            add(&destination.octets());
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            add(&source.octets());
            add(&destination.octets());
        }
        _ => unreachable!(),
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    sum as u16
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Require non-zero ports, a valid checksum and mutually exclusive control flags,
/// reject known options with wrong lengths, skip unknown options, and retain at most the first three SACK blocks.
fn decode_segment<P: Default>(
    tcp: &[u8],
    source: &IpAddr,
    destination: &IpAddr,
) -> Result<(SegmentData<P>, Range<usize>), PacketError> {
    let malformed = Err(PacketError::Malformed);
    if tcp.len() < 20 {
        return malformed;
    }
    let header_len = usize::from(tcp[12] >> 4) * 4;
    if header_len < 20 || tcp.len() < header_len {
        return malformed;
    }
    if tcp[0..2] == [0, 0] || tcp[2..4] == [0, 0] {
        return malformed;
    }
    let sum = checksum::combine(&[
        pseudo_header(source, destination, tcp.len()),
        checksum::data(tcp),
    ]);
    if sum != !0 {
        return malformed;
    }
    let flags = tcp[13];
    let control = match (flags & 0x02 != 0, flags & 0x01 != 0, flags & 0x04 != 0) {
        (false, false, false) => Control::None,
        (true, false, false) => Control::Syn,
        (false, true, false) => Control::Fin,
        (false, false, true) => Control::Rst,
        _ => return malformed,
    };
    let mut segment = SegmentData {
        ece: flags & 0x40 != 0,
        cwr: flags & 0x80 != 0,
        sequence: read_u32(&tcp[4..]),
        acknowledgement: (flags & 0x10 != 0).then(|| read_u32(&tcp[8..])),
        control,
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        ..SegmentData::default()
    };
    let mut options = &tcp[20..header_len];
    while let Some(&kind) = options.first() {
        let length = match kind {
            0 => break,
            1 => 1,
            _ => {
                let length = usize::from(*options.get(1).ok_or(PacketError::Malformed)?);
                let Some(data) = options.get(2..length) else {
                    return malformed;
                };
                match (kind, length) {
                    (2, 4) => {
                        segment.max_segment_size = Some(u16::from_be_bytes([data[0], data[1]]))
                    }
                    (3, 3) => segment.window_scale = Some(data[0].min(14)),
                    (4, 2) => segment.sack_permitted = true,
                    (2..=4, _) => return malformed,
                    (5, n) => {
                        if n < 10 || (n - 2) % 8 != 0 {
                            return malformed;
                        }
                        segment.sacks = [None; 3];
                        for (index, block) in data.as_chunks::<8>().0.iter().take(3).enumerate() {
                            segment.sacks[index] = Some((read_u32(block), read_u32(&block[4..])));
                        }
                    }
                    (8, 10) => {
                        segment.timestamp = Some(Timestamp {
                            value: read_u32(data),
                            echo: read_u32(&data[4..]),
                        })
                    }
                    _ => (),
                }
                length
            }
        };
        options = &options[length..];
    }
    Ok((segment, header_len..tcp.len()))
}

pub fn encode_tcp(packet: &TcpPacket, mtu: usize) -> Result<Vec<u8>, PacketError> {
    encode_tcp_pooled(packet, mtu, None)
}

pub(crate) fn encode_tcp_pooled(
    packet: &TcpPacket,
    mtu: usize,
    pool: Option<&PacketPool>,
) -> Result<Vec<u8>, PacketError> {
    let payload = &packet.segment.payload;
    encode_tcp_with(packet, payload.len(), mtu, pool, |output| {
        output.extend_from_slice(payload)
    })
}

/// Writes headers, payload, and checksums into a single allocation.
/// `write_payload` must append exactly `payload_len` bytes; the `payload` field on `packet` is ignored.
pub(crate) fn encode_tcp_with(
    packet: &TcpPacket,
    payload_len: usize,
    mtu: usize,
    pool: Option<&PacketPool>,
    write_payload: impl FnOnce(&mut Vec<u8>),
) -> Result<Vec<u8>, PacketError> {
    let segment = &packet.segment;
    if packet.source.is_ipv4() != packet.destination.is_ipv4() {
        return Err(PacketError::AddressFamily);
    }
    if packet.source.port() == 0 || packet.destination.port() == 0 || segment.ecn > 3 {
        return Err(PacketError::Malformed);
    }
    let header_len = segment.header_len();
    let ip_header = if packet.source.is_ipv4() { 20 } else { 40 };
    let tcp_len = header_len
        .checked_add(payload_len)
        .ok_or(PacketError::TooLarge)?;
    let length = tcp_len
        .checked_add(ip_header)
        .ok_or(PacketError::TooLarge)?;
    if header_len > 60
        || length > mtu
        || tcp_len > u16::MAX as usize
        || (ip_header == 20 && length > u16::MAX as usize)
    {
        return Err(PacketError::TooLarge);
    }
    let mut output = pool.map_or_else(|| Vec::with_capacity(length), |pool| pool.acquire(length));
    match (packet.source.ip(), packet.destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            output.extend_from_slice(&[0x45, segment.ecn]);
            output.extend_from_slice(&(length as u16).to_be_bytes());
            // Identification 0, DF, TTL 64; checksum filled in below.
            output.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0]);
            output.extend_from_slice(&src.octets());
            output.extend_from_slice(&dst.octets());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            output.extend_from_slice(&[0x60, segment.ecn << 4, 0, 0]);
            output.extend_from_slice(&(tcp_len as u16).to_be_bytes());
            output.extend_from_slice(&[6, 64]);
            output.extend_from_slice(&src.octets());
            output.extend_from_slice(&dst.octets());
        }
        _ => unreachable!(),
    }
    let mut flags = match segment.control {
        Control::None if payload_len > 0 => 0x08,
        Control::None => 0,
        Control::Syn => 0x02,
        Control::Fin => 0x01,
        Control::Rst => 0x04,
    };
    if segment.acknowledgement.is_some() {
        flags |= 0x10;
    }
    if segment.ece {
        flags |= 0x40;
    }
    if segment.cwr {
        flags |= 0x80;
    }
    output.extend_from_slice(&packet.source.port().to_be_bytes());
    output.extend_from_slice(&packet.destination.port().to_be_bytes());
    output.extend_from_slice(&segment.sequence.to_be_bytes());
    output.extend_from_slice(&segment.acknowledgement.unwrap_or(0).to_be_bytes());
    output.extend_from_slice(&[(header_len / 4) as u8 * 16, flags]);
    output.extend_from_slice(&segment.window.to_be_bytes());
    output.extend_from_slice(&[0; 4]);
    if let Some(mss) = segment.max_segment_size {
        output.extend_from_slice(&[2, 4]);
        output.extend_from_slice(&mss.to_be_bytes());
    }
    if let Some(scale) = segment.window_scale {
        output.extend_from_slice(&[3, 3, scale]);
    }
    let blocks = segment.sacks.iter().flatten();
    if segment.sack_permitted {
        output.extend_from_slice(&[4, 2]);
    } else if segment.acknowledgement.is_some() && blocks.clone().next().is_some() {
        output.extend_from_slice(&[5, 2 + 8 * blocks.clone().count() as u8]);
        for (left, right) in blocks {
            output.extend_from_slice(&left.to_be_bytes());
            output.extend_from_slice(&right.to_be_bytes());
        }
    }
    if let Some(timestamp) = segment.timestamp {
        output.extend_from_slice(&[8, 10]);
        output.extend_from_slice(&timestamp.value.to_be_bytes());
        output.extend_from_slice(&timestamp.echo.to_be_bytes());
    }
    // Pad the options area with EndOfList (zero) bytes to the header length.
    output.resize(ip_header + header_len, 0);
    write_payload(&mut output);
    if output.len() != length {
        return Err(PacketError::Malformed);
    }
    let (source, destination) = (packet.source.ip(), packet.destination.ip());
    let tcp_checksum = !checksum::combine(&[
        pseudo_header(&source, &destination, tcp_len),
        checksum::data(&output[ip_header..]),
    ]);
    output[ip_header + 16..ip_header + 18].copy_from_slice(&tcp_checksum.to_be_bytes());
    if ip_header == 20 {
        let ip_checksum = !checksum::data(&output[..20]);
        output[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    }
    Ok(output)
}

/// Encodes `count` consecutive packets of `segment` payload bytes each using the same header template, advancing the sequence number.
/// The first packet is constructed in full; subsequent packets clone the header and only update the sequence number and TCP checksum (IPv4 header checksum stays unchanged).
pub(crate) fn encode_tcp_segments(
    packet: &TcpPacket,
    segment: usize,
    count: usize,
    mtu: usize,
    pool: Option<&PacketPool>,
    mut write_payload: impl FnMut(usize, &mut Vec<u8>),
    output: &mut VecDeque<Result<Vec<u8>, PacketError>>,
) {
    let first = encode_tcp_with(packet, segment, mtu, pool, |buffer| {
        write_payload(0, buffer)
    });
    let Ok(first) = first else {
        output.push_back(first);
        return;
    };
    let ip_header = if packet.source.is_ipv4() { 20 } else { 40 };
    let header = first.len() - segment;
    let (source, destination) = (packet.source.ip(), packet.destination.ip());
    let length = first.len();
    let pseudo = pseudo_header(&source, &destination, length - ip_header);
    let mut head = [0; 100];
    head[..header].copy_from_slice(&first[..header]);
    output.push_back(Ok(first));
    for index in 1..count {
        let mut buffer =
            pool.map_or_else(|| Vec::with_capacity(length), |pool| pool.acquire(length));
        buffer.extend_from_slice(&head[..header]);
        write_payload(index, &mut buffer);
        if buffer.len() != length {
            output.push_back(Err(PacketError::Malformed));
            return;
        }
        let sequence = packet
            .segment
            .sequence
            .wrapping_add((index * segment) as u32);
        buffer[ip_header + 4..ip_header + 8].copy_from_slice(&sequence.to_be_bytes());
        buffer[ip_header + 16..ip_header + 18].fill(0);
        let checksum = !checksum::combine(&[pseudo, checksum::data(&buffer[ip_header..])]);
        buffer[ip_header + 16..ip_header + 18].copy_from_slice(&checksum.to_be_bytes());
        output.push_back(Ok(buffer));
    }
}

/// Generates a reset per RFC 9293 when no connection matches; incoming RST packets never elicit a reply.
pub fn reset_reply(incoming: &TcpPacket) -> Option<TcpPacket> {
    reset_reply_from(incoming)
}

pub(crate) fn reset_reply_from<P: Deref<Target = [u8]>>(
    incoming: &TcpPacketData<P>,
) -> Option<TcpPacket> {
    if incoming.segment.control == Control::Rst {
        return None;
    }
    let mut segment = if let Some(ack) = incoming.segment.acknowledgement {
        Segment {
            sequence: ack,
            control: Control::Rst,
            ..Segment::default()
        }
    } else {
        Segment {
            acknowledgement: Some(
                incoming
                    .segment
                    .sequence
                    .wrapping_add(incoming.segment.sequence_len() as u32),
            ),
            control: Control::Rst,
            ..Segment::default()
        }
    };
    segment.timestamp = incoming.segment.timestamp.map(|ts| Timestamp {
        value: 0,
        echo: ts.value,
    });
    Some(TcpPacket {
        source: incoming.destination,
        destination: incoming.source,
        segment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{
        IpHeaders, Ipv4Header, Ipv6Header, PacketBuilder, TcpHeader, TcpOptionElement as OptionKind,
    };

    fn reference_ip(packet: &TcpPacket) -> IpHeaders {
        let ecn = packet.segment.ecn;
        match (packet.source.ip(), packet.destination.ip()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => IpHeaders::Ipv4(
                Ipv4Header {
                    source: src.octets(),
                    destination: dst.octets(),
                    time_to_live: 64,
                    ecn: ecn.try_into().unwrap(),
                    dont_fragment: true,
                    ..Default::default()
                },
                Default::default(),
            ),
            (IpAddr::V6(src), IpAddr::V6(dst)) => IpHeaders::Ipv6(
                Ipv6Header {
                    source: src.octets(),
                    destination: dst.octets(),
                    hop_limit: 64,
                    traffic_class: ecn,
                    ..Default::default()
                },
                Default::default(),
            ),
            _ => unreachable!(),
        }
    }

    fn reference_options(s: &Segment, reserve_sacks: bool) -> Vec<OptionKind> {
        let mut options = Vec::new();
        if let Some(mss) = s.max_segment_size {
            options.push(OptionKind::MaximumSegmentSize(mss));
        }
        if let Some(scale) = s.window_scale {
            options.push(OptionKind::WindowScale(scale));
        }
        if s.sack_permitted {
            options.push(OptionKind::SelectiveAcknowledgementPermitted);
        }
        if (reserve_sacks || (!s.sack_permitted && s.acknowledgement.is_some()))
            && let [Some(first), second, third] = s.sacks
        {
            options.push(OptionKind::SelectiveAcknowledgement(
                first,
                [second, third, None],
            ));
        }
        if let Some(ts) = s.timestamp {
            options.push(OptionKind::Timestamp(ts.value, ts.echo));
        }
        options
    }

    fn reference_tcp(packet: &TcpPacket) -> TcpHeader {
        let s = &packet.segment;
        let mut tcp = TcpHeader::new(
            packet.source.port(),
            packet.destination.port(),
            s.sequence,
            s.window,
        );
        tcp.syn = s.control == Control::Syn;
        tcp.fin = s.control == Control::Fin;
        tcp.rst = s.control == Control::Rst;
        tcp.psh = s.control == Control::None && !s.payload.is_empty();
        tcp.ack = s.acknowledgement.is_some();
        tcp.acknowledgment_number = s.acknowledgement.unwrap_or_default();
        tcp.ece = s.ece;
        tcp.cwr = s.cwr;
        tcp.set_options(&reference_options(s, false)).unwrap();
        // A suppressed SACK still reserves space in the header, filled with EndOfList.
        if s.sack_permitted || !tcp.ack {
            let mut raw = tcp.options.to_vec();
            raw.resize(s.header_len() - 20, 0);
            tcp.set_options_raw(&raw).unwrap();
        }
        tcp
    }

    struct Random(u64);
    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn chance(&mut self, percent: u64) -> bool {
            self.next() % 100 < percent
        }
    }

    fn random_packet(random: &mut Random) -> TcpPacket {
        let v6 = random.chance(50);
        let (source, destination): (SocketAddr, SocketAddr) = if v6 {
            (
                "[2001:db8::1]:40000".parse().unwrap(),
                "[2001:db8::2]:443".parse().unwrap(),
            )
        } else {
            (
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:443".parse().unwrap(),
            )
        };
        let mut segment = Segment {
            ecn: (random.next() % 4) as u8,
            ece: random.chance(20),
            cwr: random.chance(20),
            sequence: random.next() as u32,
            acknowledgement: random.chance(80).then(|| random.next() as u32),
            control: [Control::None, Control::Syn, Control::Fin, Control::Rst]
                [(random.next() % 4) as usize],
            window: random.next() as u16,
            max_segment_size: random.chance(30).then(|| random.next() as u16),
            window_scale: random.chance(30).then(|| (random.next() % 16) as u8),
            sack_permitted: random.chance(20),
            timestamp: random.chance(70).then(|| Timestamp {
                value: random.next() as u32,
                echo: random.next() as u32,
            }),
            payload: Bytes::from(vec![random.next() as u8; (random.next() % 1100) as usize]),
            ..Segment::default()
        };
        for block in segment.sacks.iter_mut().take((random.next() % 4) as usize) {
            *block = Some((random.next() as u32, random.next() as u32));
        }
        for index in (0..3).rev() {
            if segment.header_len() <= 60 {
                break;
            }
            segment.sacks[index] = None;
        }
        TcpPacket {
            source,
            destination,
            segment,
        }
    }

    #[test]
    fn segment_burst_matches_individual_encoding() {
        let mut random = Random(0x2545_f491_4f6c_dd1d);
        for _ in 0..2000 {
            let mut packet = random_packet(&mut random);
            packet.segment.control = Control::None;
            let segment = 1 + (random.next() % 1000) as usize;
            let count = 1 + (random.next() % 16) as usize;
            let payload: Vec<u8> = (0..segment * count).map(|_| random.next() as u8).collect();
            let mut burst = VecDeque::new();
            encode_tcp_segments(
                &packet,
                segment,
                count,
                1500,
                None,
                |index, buffer| buffer.extend_from_slice(&payload[index * segment..][..segment]),
                &mut burst,
            );
            assert_eq!(burst.len(), count);
            for (index, encoded) in burst.into_iter().enumerate() {
                let mut single = packet.clone();
                single.segment.sequence = packet
                    .segment
                    .sequence
                    .wrapping_add((index * segment) as u32);
                single.segment.payload =
                    Bytes::copy_from_slice(&payload[index * segment..][..segment]);
                assert_eq!(encoded.unwrap(), encode_tcp(&single, 1500).unwrap());
            }
        }
    }

    #[test]
    fn direct_codec_matches_etherparse() {
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20_000 {
            let mut packet = random_packet(&mut random);
            let encoded = encode_tcp(&packet, 1500).unwrap();
            let mut reference = Vec::new();
            PacketBuilder::ip(reference_ip(&packet))
                .tcp_header(reference_tcp(&packet))
                .write(&mut reference, &packet.segment.payload)
                .unwrap();
            assert_eq!(encoded, reference, "{packet:?}");
            let s = &mut packet.segment;
            if s.sack_permitted || s.acknowledgement.is_none() {
                s.sacks = [None; 3];
            }
            s.window_scale = s.window_scale.map(|v| v.min(14));
            assert_eq!(decode_tcp(&encoded).unwrap(), packet);
            assert_eq!(decode_tcp_bytes(Bytes::from(encoded)).unwrap(), packet);

            // Corrupt one covered bit in the TCP segment or the IP pseudo-header.
            let (start, end) = match (packet.source.is_ipv4(), random.chance(50)) {
                (true, true) => (12, 20),
                (false, true) => (8, 40),
                (true, false) => (20, reference.len()),
                (false, false) => (40, reference.len()),
            };
            reference[start + random.next() as usize % (end - start)] ^= 1 << (random.next() % 8);
            assert!(decode_tcp(&reference).is_err());
            assert!(decode_tcp_bytes(Bytes::from(reference)).is_err());
        }
    }

    #[test]
    fn option_validation_with_valid_checksums() {
        let mut random = Random(0x3133_7abc);
        for _ in 0..128 {
            let packet = random_packet(&mut random);
            for (options, valid) in [
                ([2, 3, 0, 0], false),
                ([3, 4, 0, 0], false),
                ([4, 1, 0, 0], false),
                ([5, 2, 0, 0], false),
                ([5, 10, 0, 0], false),
                ([8, 10, 0, 0], false),
                ([253, 0, 0, 0], false),
                ([253, 4, 1, 2], true),
                ([1, 1, 1, 2], false),
                ([0, 2, 1, 0], true),
            ] {
                let mut tcp = reference_tcp(&packet);
                tcp.set_options_raw(&options).unwrap();
                let mut wire = Vec::new();
                PacketBuilder::ip(reference_ip(&packet))
                    .tcp_header(tcp)
                    .write(&mut wire, &packet.segment.payload)
                    .unwrap();
                assert_eq!(decode_tcp(&wire).is_ok(), valid, "{options:?}");
                assert_eq!(decode_tcp_bytes(Bytes::from(wire)).is_ok(), valid);
            }
        }
    }

    #[test]
    fn header_len_matches_wire_representation() {
        for flags in 0..16u8 {
            for sacks in 0..=3 {
                let mut segment = Segment {
                    max_segment_size: (flags & 1 != 0).then_some(1460),
                    window_scale: (flags & 2 != 0).then_some(7),
                    sack_permitted: flags & 4 != 0,
                    timestamp: (flags & 8 != 0).then_some(Timestamp { value: 1, echo: 2 }),
                    ..Segment::default()
                };
                for block in &mut segment.sacks[..sacks] {
                    *block = Some((10, 20));
                }
                let options = reference_options(&segment, true);
                let len = match etherparse::TcpOptions::try_from_elements(&options) {
                    Ok(bytes) => bytes.len(),
                    Err(etherparse::TcpOptionWriteError::NotEnoughSpace(required)) => {
                        required.next_multiple_of(4)
                    }
                };
                assert_eq!(segment.header_len(), 20 + len);
            }
        }
    }
}
