//! TUIC v5 command header encoding. All fields are big-endian.

use outbound::Target;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::time::{Duration, Instant};

const VERSION: u8 = 0x05;
const AUTHENTICATE: u8 = 0x00;
const CONNECT: u8 = 0x01;
const PACKET: u8 = 0x02;
const DISSOCIATE: u8 = 0x03;
const HEARTBEAT: u8 = 0x04;

const ADDRESS_DOMAIN: u8 = 0x00;
const ADDRESS_IPV4: u8 = 0x01;
const ADDRESS_IPV6: u8 = 0x02;
const ADDRESS_NONE: u8 = 0xff;

/// Length of the fixed portion of a `Packet` command header (excluding the address).
const PACKET_HEADER: usize = 10;
/// How long incomplete fragmented packets are retained.
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
const REASSEMBLY_CAPACITY: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum CodecError {
    EmptyHost,
    HostTooLong,
    InvalidPort,
}

pub fn authenticate(uuid: [u8; 16], token: [u8; 32]) -> Vec<u8> {
    let mut command = vec![VERSION, AUTHENTICATE];
    command.extend_from_slice(&uuid);
    command.extend_from_slice(&token);
    command
}

/// Encodes `ADDR` (type, address, port).
pub fn address(host: &str, port: u16) -> Result<Vec<u8>, CodecError> {
    if host.is_empty() {
        return Err(CodecError::EmptyHost);
    }
    if port == 0 {
        return Err(CodecError::InvalidPort);
    }
    let mut bytes = Vec::new();
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            bytes.push(ADDRESS_IPV4);
            bytes.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            bytes.push(ADDRESS_IPV6);
            bytes.extend_from_slice(&address.octets());
        }
        Err(_) => {
            let length = u8::try_from(host.len()).map_err(|_| CodecError::HostTooLong)?;
            bytes.extend_from_slice(&[ADDRESS_DOMAIN, length]);
            bytes.extend_from_slice(host.as_bytes());
        }
    }
    bytes.extend_from_slice(&port.to_be_bytes());
    Ok(bytes)
}

pub fn connect(host: &str, port: u16) -> Result<Vec<u8>, CodecError> {
    let mut command = vec![VERSION, CONNECT];
    command.extend_from_slice(&address(host, port)?);
    Ok(command)
}

/// `Packet` command header. `address` is an encoded `ADDR`; pass `None` for non-first fragments.
pub fn packet(
    assoc_id: u16,
    packet_id: u16,
    total: u8,
    id: u8,
    size: u16,
    address: Option<&[u8]>,
) -> Vec<u8> {
    let mut command = vec![VERSION, PACKET];
    command.extend_from_slice(&assoc_id.to_be_bytes());
    command.extend_from_slice(&packet_id.to_be_bytes());
    command.extend_from_slice(&[total, id]);
    command.extend_from_slice(&size.to_be_bytes());
    match address {
        Some(address) => command.extend_from_slice(address),
        None => command.push(ADDRESS_NONE),
    }
    command
}

pub fn dissociate(assoc_id: u16) -> [u8; 4] {
    let id = assoc_id.to_be_bytes();
    [VERSION, DISSOCIATE, id[0], id[1]]
}

/// Splits a payload to fit datagram capacity. The first fragment carries the address and thus has less room; returns `None` if more than 255 fragments are needed or capacity is insufficient.
#[allow(
    clippy::single_range_in_vec_init,
    reason = "result is a list of fragment ranges; a single range means unfragmented"
)]
pub fn split(
    length: usize,
    max_datagram: usize,
    address_length: usize,
) -> Option<Vec<Range<usize>>> {
    let first = max_datagram.checked_sub(PACKET_HEADER + address_length)?;
    if length <= first {
        return Some(vec![0..length]);
    }
    let rest = max_datagram
        .checked_sub(PACKET_HEADER + 1)
        .filter(|room| *room > 0)?;
    let mut parts = vec![0..first];
    let mut start = first;
    while start < length {
        let end = (start + rest).min(length);
        parts.push(start..end);
        start = end;
    }
    (parts.len() <= usize::from(u8::MAX)).then_some(parts)
}

#[derive(Debug, PartialEq, Eq)]
pub struct PacketHeader {
    pub assoc_id: u16,
    pub packet_id: u16,
    pub total: u8,
    pub id: u8,
    pub size: u16,
    /// `None` for non-first fragments.
    pub address: Option<Target>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Packet(PacketHeader),
    Heartbeat,
    /// Other commands the client does not need to handle.
    Other,
}

/// Parses a command header, returning the command and bytes consumed; returns `None` if truncated or version mismatches.
pub fn parse(bytes: &[u8]) -> Option<(Command, usize)> {
    let [VERSION, kind, rest @ ..] = bytes else {
        return None;
    };
    match *kind {
        HEARTBEAT => Some((Command::Heartbeat, 2)),
        PACKET => {
            let fixed = rest.get(..PACKET_HEADER - 2)?;
            let (address, used) = parse_address(&rest[PACKET_HEADER - 2..])?;
            Some((
                Command::Packet(PacketHeader {
                    assoc_id: u16::from_be_bytes([fixed[0], fixed[1]]),
                    packet_id: u16::from_be_bytes([fixed[2], fixed[3]]),
                    total: fixed[4],
                    id: fixed[5],
                    size: u16::from_be_bytes([fixed[6], fixed[7]]),
                    address,
                }),
                PACKET_HEADER + used,
            ))
        }
        _ => Some((Command::Other, 2)),
    }
}

/// Returns the address (`None` when the address type is `None`) and bytes consumed.
pub(crate) fn parse_address(bytes: &[u8]) -> Option<(Option<Target>, usize)> {
    let (kind, rest) = bytes.split_first()?;
    let (host, length) = match *kind {
        ADDRESS_NONE => return Some((None, 1)),
        ADDRESS_IPV4 => (
            Ipv4Addr::from(<[u8; 4]>::try_from(rest.get(..4)?).ok()?).to_string(),
            4,
        ),
        ADDRESS_IPV6 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(rest.get(..16)?).ok()?).to_string(),
            16,
        ),
        ADDRESS_DOMAIN => {
            let length = usize::from(*rest.first()?);
            (
                String::from_utf8(rest.get(1..1 + length)?.to_vec()).ok()?,
                1 + length,
            )
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(rest.get(length..length + 2)?.try_into().ok()?);
    Some((Some(Target { host, port }), 1 + length + 2))
}

struct Partial {
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
    address: Option<Target>,
    started: Instant,
}

/// Reassembles fragmented datagrams. Fragments with different `packet_id`s may interleave; incomplete packets are dropped after timeout.
#[derive(Default)]
pub struct Reassembler {
    partial: HashMap<u16, Partial>,
}

impl Reassembler {
    /// Accepts one fragment and returns the source address and complete payload once reassembled.
    pub fn push(
        &mut self,
        header: PacketHeader,
        data: Vec<u8>,
        now: Instant,
    ) -> Option<(Target, Vec<u8>)> {
        if data.len() > usize::from(u16::MAX) || header.total == 0 || header.id >= header.total {
            return None;
        }
        if header.total == 1 {
            return header.address.map(|address| (address, data));
        }
        self.partial
            .retain(|_, partial| now.duration_since(partial.started) < REASSEMBLY_TIMEOUT);
        if !self.partial.contains_key(&header.packet_id)
            && self.partial.len() >= REASSEMBLY_CAPACITY
        {
            let oldest = *self
                .partial
                .iter()
                .min_by_key(|(_, partial)| partial.started)?
                .0;
            self.partial.remove(&oldest);
        }
        let partial = self
            .partial
            .entry(header.packet_id)
            .or_insert_with(|| Partial {
                total: header.total,
                parts: vec![None; usize::from(header.total)],
                received: 0,
                bytes: 0,
                address: None,
                started: now,
            });
        if partial.total != header.total {
            self.partial.remove(&header.packet_id);
            return None;
        }
        if partial.bytes + data.len() > usize::from(u16::MAX) {
            self.partial.remove(&header.packet_id);
            return None;
        }
        let slot = &mut partial.parts[usize::from(header.id)];
        if slot.is_some() {
            return None;
        }
        partial.bytes += data.len();
        *slot = Some(data);
        partial.received += 1;
        if header.id == 0 {
            partial.address = header.address;
        }
        if partial.received < usize::from(partial.total) {
            return None;
        }
        let partial = self.partial.remove(&header.packet_id)?;
        let address = partial.address?;
        Some((
            address,
            partial.parts.into_iter().flatten().flatten().collect(),
        ))
    }
}

pub fn heartbeat() -> [u8; 2] {
    [VERSION, HEARTBEAT]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_connect_for_each_address_type() {
        assert_eq!(
            connect("1.2.3.4", 443).unwrap(),
            [5, 1, 1, 1, 2, 3, 4, 1, 187]
        );
        let v6 = connect("::1", 80).unwrap();
        assert_eq!(&v6[..3], &[5, 1, 2]);
        assert_eq!(v6.len(), 3 + 16 + 2);
        assert_eq!(&v6[19..], &[0, 80]);
        assert_eq!(
            &connect("a.io", 8080).unwrap(),
            &[5, 1, 0, 4, b'a', b'.', b'i', b'o', 0x1f, 0x90]
        );
    }

    #[test]
    fn rejects_unencodable_targets() {
        assert_eq!(connect("", 80), Err(CodecError::EmptyHost));
        assert_eq!(connect("a.com", 0), Err(CodecError::InvalidPort));
        assert_eq!(connect(&"a".repeat(256), 80), Err(CodecError::HostTooLong));
        assert!(connect(&"a".repeat(255), 80).is_ok());
    }

    #[test]
    fn lays_out_authenticate_and_heartbeat() {
        let command = authenticate([1; 16], [2; 32]);
        assert_eq!(command.len(), 2 + 16 + 32);
        assert_eq!(&command[..2], &[5, 0]);
        assert_eq!(&command[2..18], &[1; 16]);
        assert_eq!(&command[18..], &[2; 32]);
        assert_eq!(heartbeat(), [5, 4]);
    }

    fn header(packet_id: u16, total: u8, id: u8, address: Option<Target>) -> PacketHeader {
        PacketHeader {
            assoc_id: 1,
            packet_id,
            total,
            id,
            size: 0,
            address,
        }
    }

    fn target(host: &str, port: u16) -> Target {
        Target {
            host: host.into(),
            port,
        }
    }

    #[test]
    fn packet_headers_round_trip_for_each_address_type() {
        for (host, port) in [("1.2.3.4", 443), ("example.com", 53), ("::1", 9)] {
            let address = address(host, port).unwrap();
            let mut bytes = packet(0x0102, 0x0304, 3, 1, 7, Some(&address));
            let length = bytes.len();
            bytes.extend_from_slice(b"payload");
            let (command, used) = parse(&bytes).unwrap();
            assert_eq!(used, length);
            assert_eq!(
                command,
                Command::Packet(PacketHeader {
                    assoc_id: 0x0102,
                    packet_id: 0x0304,
                    total: 3,
                    id: 1,
                    size: 7,
                    address: Some(target(host, port)),
                })
            );
        }
        let bytes = packet(1, 2, 2, 1, 0, None);
        assert_eq!(bytes[bytes.len() - 1], 0xff);
        assert!(matches!(
            parse(&bytes),
            Some((Command::Packet(PacketHeader { address: None, .. }), 11))
        ));
        assert_eq!(
            &packet(0x0102, 0x0304, 1, 0, 5, Some(&[1, 1, 2, 3, 4, 0, 80]))[..10],
            &[5, 2, 1, 2, 3, 4, 1, 0, 0, 5]
        );
    }

    #[test]
    fn parses_other_commands_and_rejects_malformed_input() {
        assert_eq!(parse(&heartbeat()), Some((Command::Heartbeat, 2)));
        assert_eq!(parse(&dissociate(9)), Some((Command::Other, 2)));
        assert_eq!(dissociate(0x0102), [5, 3, 1, 2]);
        assert_eq!(parse(&[4, 2, 0]), None);
        let full = packet(1, 1, 1, 0, 0, Some(&address("a.io", 80).unwrap()));
        for cut in [0, 1, 5, full.len() - 1] {
            assert_eq!(parse(&full[..cut]), None, "truncated at {cut}");
        }
        assert_eq!(parse(&[5, 2, 0, 0, 0, 0, 1, 0, 0, 0, 9]), None);
    }

    #[test]
    #[allow(
        clippy::single_range_in_vec_init,
        reason = "result is a list of fragment ranges; a single range means unfragmented"
    )]
    fn splits_payload_by_datagram_capacity() {
        // First fragment capacity is 100 - 10 - 7 = 83; subsequent fragments hold 89 each.
        assert_eq!(split(83, 100, 7), Some(vec![0..83]));
        assert_eq!(split(0, 100, 7), Some(vec![0..0]));
        assert_eq!(split(84, 100, 7), Some(vec![0..83, 83..84]));
        assert_eq!(
            split(83 + 89 * 2 + 1, 100, 7),
            Some(vec![0..83, 83..172, 172..261, 261..262])
        );
        assert_eq!(split(10, 16, 7), None, "insufficient capacity for header and address");
        assert!(split(83 + 89 * 254, 100, 7).is_some());
        assert_eq!(split(83 + 89 * 254 + 1, 100, 7), None, "exceeds 255 fragments");
    }

    #[test]
    fn reassembles_out_of_order_and_interleaved_fragments() {
        let now = Instant::now();
        let mut reassembler = Reassembler::default();
        assert_eq!(
            reassembler.push(header(5, 3, 2, None), b"cc".to_vec(), now),
            None
        );
        assert_eq!(
            reassembler.push(header(6, 2, 1, None), b"YY".to_vec(), now),
            None
        );
        assert_eq!(
            reassembler.push(header(5, 3, 1, None), b"bb".to_vec(), now),
            None
        );
        // Duplicate fragments are not counted.
        assert_eq!(
            reassembler.push(header(5, 3, 1, None), b"bb".to_vec(), now),
            None
        );
        let done = reassembler.push(
            header(5, 3, 0, Some(target("1.1.1.1", 53))),
            b"aa".to_vec(),
            now,
        );
        assert_eq!(done, Some((target("1.1.1.1", 53), b"aabbcc".to_vec())));
        let done = reassembler.push(
            header(6, 2, 0, Some(target("2.2.2.2", 53))),
            b"XX".to_vec(),
            now,
        );
        assert_eq!(done, Some((target("2.2.2.2", 53), b"XXYY".to_vec())));
        assert!(reassembler.partial.is_empty());
    }

    #[test]
    fn reassembly_handles_single_fragments_and_bad_headers() {
        let now = Instant::now();
        let mut reassembler = Reassembler::default();
        let done = reassembler.push(header(1, 1, 0, Some(target("a.io", 1))), b"x".to_vec(), now);
        assert_eq!(done, Some((target("a.io", 1), b"x".to_vec())));
        assert_eq!(
            reassembler.push(header(1, 1, 0, None), b"x".to_vec(), now),
            None,
            "missing address"
        );
        assert_eq!(
            reassembler.push(header(1, 0, 0, None), b"x".to_vec(), now),
            None
        );
        assert_eq!(
            reassembler.push(header(1, 2, 2, None), b"x".to_vec(), now),
            None
        );
    }

    #[test]
    fn reassembly_drops_stale_and_excess_packets() {
        let start = Instant::now();
        let mut reassembler = Reassembler::default();
        assert_eq!(
            reassembler.push(header(1, 2, 1, None), b"b".to_vec(), start),
            None
        );
        // After timeout, earlier fragments have been dropped so reassembly cannot complete.
        let later = start + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            reassembler.push(
                header(1, 2, 0, Some(target("a.io", 1))),
                b"a".to_vec(),
                later
            ),
            None
        );
        for id in 0..(REASSEMBLY_CAPACITY as u16 + 10) {
            reassembler.push(header(100 + id, 2, 1, None), b"b".to_vec(), later);
        }
        assert_eq!(reassembler.partial.len(), REASSEMBLY_CAPACITY);
    }
    #[test]
    fn reassembly_rejects_payload_larger_than_udp_limit() {
        let now = Instant::now();
        let mut reassembler = Reassembler::default();
        assert!(
            reassembler
                .push(
                    header(9, 2, 0, Some(target("a.io", 53))),
                    vec![0; 40_000],
                    now
                )
                .is_none()
        );
        assert!(
            reassembler
                .push(header(9, 2, 1, None), vec![0; 40_000], now)
                .is_none()
        );
        assert!(reassembler.partial.is_empty());
        assert!(
            reassembler
                .push(
                    header(10, 1, 0, Some(target("a.io", 53))),
                    vec![0; 65_536],
                    now
                )
                .is_none()
        );
    }
}
