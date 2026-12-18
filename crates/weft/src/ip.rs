//! IP fragmentation, on-demand bounded reassembly, and IPv6 extension-header normalization.
//! All timestamps are supplied by the caller; ordinary packets without extension headers borrow the input without copying the payload.

use crate::wire::{Ipv4Packet, Ipv6Packet};
use bytes::Bytes;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    time::Duration,
};

/// Used only for destination pre-filtering; does not imply the packet passed length or checksum validation.
pub fn destination(packet: &[u8]) -> Result<IpAddr, Error> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => Ok(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(packet.get(16..20).ok_or(Error::Malformed)?).unwrap(),
        )
        .into()),
        Some(6) => Ok(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(packet.get(24..40).ok_or(Error::Malformed)?).unwrap(),
        )
        .into()),
        _ => Err(Error::Malformed),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Unsupported,
    TooLarge,
    Overlap,
    Rejected,
    ResourceLimit,
    ClockWentBackwards,
    /// Internally distinguishes ordinary extension-header truncation from first-fragment header-chain truncation; converted to ICMP Parameter Problem at the entry point.
    HeaderChainIncomplete {
        pointer: u32,
    },
    /// Details for an ICMP Parameter Problem; pointer is relative to the original IP packet.
    ParameterProblem {
        code: u8,
        pointer: u32,
        allow_multicast: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendLayout {
    pub packets: usize,
    pub bytes: usize,
}

/// Fragmentation budget required for a complete upper-layer packet without IP options; does not allocate payload.
pub fn send_layout(transport_len: usize, ipv6: bool, mtu: usize) -> Result<SendLayout, Error> {
    let header = if ipv6 { 40 } else { 20 };
    let total = transport_len.checked_add(header).ok_or(Error::TooLarge)?;
    if transport_len > 65535 || (!ipv6 && total > 65535) {
        return Err(Error::TooLarge);
    }
    if total <= mtu {
        return Ok(SendLayout {
            packets: 1,
            bytes: total,
        });
    }
    let fragment_header = if ipv6 { 48 } else { 20 };
    let available = mtu.checked_sub(fragment_header).ok_or(Error::TooLarge)?;
    let capacity = available / 8 * 8;
    if capacity == 0 {
        return Err(Error::TooLarge);
    }
    let packets = 1 + (transport_len - available).div_ceil(capacity);
    Ok(SendLayout {
        packets,
        bytes: transport_len + packets * fragment_header,
    })
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub datagrams: usize,
    pub fragments: usize,
    pub fragments_per_datagram: usize,
    pub bytes: usize,
    pub timeout: Duration,
    pub extension_headers: usize,
    pub extension_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            datagrams: 1024,
            fragments: 16384,
            fragments_per_datagram: 8192,
            bytes: 8 << 20,
            timeout: Duration::from_secs(60),
            extension_headers: 16,
            extension_bytes: 2048,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Key {
    source: IpAddr,
    destination: IpAddr,
    identification: u32,
    // The IPv6 reassembly key excludes Next Header from the Fragment Header; conflicting values must invalidate the group.
    protocol: u8,
}

struct Piece {
    bytes: Bytes,
    more: bool,
}

struct Entry {
    deadline: Duration,
    rejected: bool,
    pieces: BTreeMap<usize, Piece>,
    bytes: usize,
    header: Option<Vec<u8>>,
    previous_next_header: usize,
    protocol: u8,
    end: Option<usize>,
    ecn: u8,
}

struct Fragment<'a> {
    key: Key,
    header: &'a [u8],
    previous_next_header: usize,
    protocol: u8,
    offset: usize,
    more: bool,
    data: &'a [u8],
    ecn: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct Diagnostics {
    pub datagrams: usize,
    pub fragments: usize,
    pub bytes: usize,
    pub timers: usize,
    pub completed: u64,
}

pub struct Reassembler {
    limits: Limits,
    entries: HashMap<Key, Entry>,
    timers: BTreeSet<(Duration, Key)>,
    bytes: usize,
    fragments: usize,
    now: Duration,
    completed: u64,
}

/// Expired reassembly entry that received its first fragment. Holds the original first-fragment header and shared payload without copying the full packet.
pub struct ExpiredFragment {
    header: Vec<u8>,
    payload: Bytes,
}

impl ExpiredFragment {
    /// Assembles the quoted packet only when an error reply is actually sent, preserving original lengths, extension headers, and the Fragment Header.
    pub fn into_packet(mut self) -> Vec<u8> {
        self.header.extend_from_slice(&self.payload);
        self.header
    }
}

impl Reassembler {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
            timers: BTreeSet::new(),
            bytes: 0,
            fragments: 0,
            now: Duration::ZERO,
            completed: 0,
        }
    }

    pub fn diagnostics(&self) -> Diagnostics {
        Diagnostics {
            datagrams: self.entries.len(),
            fragments: self.fragments,
            bytes: self.bytes,
            timers: self.timers.len(),
            completed: self.completed,
        }
    }
    pub fn deadline(&self) -> Option<Duration> {
        self.timers.first().map(|entry| entry.0)
    }

    fn remove(&mut self, key: &Key) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.timers.remove(&(entry.deadline, *key));
        self.bytes -= entry.bytes + entry.header.as_ref().map_or(0, Vec::len);
        self.fragments -= entry.pieces.len();
        Some(entry)
    }

    pub fn expire(&mut self, now: Duration) -> Result<(), Error> {
        while self.expire_one(now)?.is_some() {}
        Ok(())
    }

    /// Removes expired entries in deadline order, returning one first fragment suitable for error quoting per call.
    /// Entries without a first fragment or already rejected are simply reclaimed; callers must enforce error suppression, rate limiting, and output budgets.
    pub fn expire_one(&mut self, now: Duration) -> Result<Option<ExpiredFragment>, Error> {
        if now < self.now {
            return Err(Error::ClockWentBackwards);
        }
        self.now = now;
        while let Some(&(at, key)) = self.timers.first() {
            if at > now {
                break;
            }
            let mut entry = self.remove(&key).unwrap();
            if let Some(header) = entry.header.take()
                && let Some(first) = entry.pieces.remove(&0)
            {
                return Ok(Some(ExpiredFragment {
                    header,
                    payload: first.bytes,
                }));
            }
        }
        Ok(None)
    }

    fn reject(&mut self, key: &Key) {
        if let Some(entry) = self.entries.get_mut(key) {
            self.bytes -= entry.bytes + entry.header.as_ref().map_or(0, Vec::len);
            self.fragments -= entry.pieces.len();
            entry.pieces.clear();
            entry.header = None;
            entry.bytes = 0;
            entry.rejected = true;
        }
    }

    /// Outputs a complete IP packet ready for the transport layer. `None` indicates reassembly is still pending or No Next Header.
    pub fn ingest<'a>(
        &mut self,
        now: Duration,
        packet: &'a [u8],
    ) -> Result<Option<Cow<'a, [u8]>>, Error> {
        self.expire(now)?;
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => self.ipv4(packet),
            Some(6) => self.ipv6(packet),
            _ => Err(Error::Malformed),
        }
    }

    fn ipv4<'a>(&mut self, packet: &'a [u8]) -> Result<Option<Cow<'a, [u8]>>, Error> {
        let ip = checked_v4(packet)?;
        let length = ip.total_len() as usize;
        let header = ip.header_len() as usize;
        check_v4_options(&packet[20..header])?;
        if !ip.more_frags() && ip.frag_offset() == 0 {
            return Ok(Some(Cow::Borrowed(&packet[..length])));
        }
        if ip.dont_frag() {
            return Err(Error::Malformed);
        }
        let fragment = Fragment {
            key: Key {
                source: ip.src_addr().into(),
                destination: ip.dst_addr().into(),
                identification: ip.ident() as u32,
                protocol: ip.next_header(),
            },
            header: &packet[..header],
            previous_next_header: 9,
            protocol: ip.next_header(),
            offset: ip.frag_offset() as usize,
            more: ip.more_frags(),
            data: &packet[header..length],
            ecn: ip.ecn(),
        };
        self.insert(fragment).map(|packet| packet.map(Cow::Owned))
    }

    fn ipv6<'a>(&mut self, packet: &'a [u8]) -> Result<Option<Cow<'a, [u8]>>, Error> {
        let ip = Ipv6Packet::new_checked(packet).map_err(|_| Error::Malformed)?;
        if ip.version() != 6 {
            return Err(Error::Malformed);
        }
        let packet = &packet[..ip.total_len()];
        match scan_v6(packet, &self.limits, false).map_err(parameter_from_incomplete)? {
            Scan::Upper {
                protocol, offset, ..
            } => normalize_v6(Cow::Borrowed(packet), protocol, offset),
            Scan::None => Ok(None),
            Scan::Fragment {
                offset,
                previous,
                repr,
                protocol,
            } => {
                let data = &packet[offset + 8..];
                let key = Key {
                    source: ip.src_addr().into(),
                    destination: ip.dst_addr().into(),
                    identification: repr.ident,
                    protocol: 0,
                };
                if repr.frag_offset == 0 && !repr.more_frags {
                    // RFC 6946: atomic fragments must not query or modify cached or rejected state for the same identification.
                    let mut output = packet[..offset].to_vec();
                    output.extend_from_slice(data);
                    output[previous] = protocol;
                    let len = output.len() - 40;
                    output[4..6].copy_from_slice(&(len as u16).to_be_bytes());
                    return normalize_complete_v6(output, &self.limits);
                }
                let first_check = if repr.frag_offset == 0 {
                    if repr.more_frags && !data.len().is_multiple_of(8) {
                        Err(Error::Malformed)
                    } else {
                        check_first_v6_fragment(packet, offset, &self.limits)
                    }
                } else {
                    Ok(())
                };
                if let Err(error) = first_check {
                    // Insert a zero-payload invalid entry to record rejection, preventing later fragments from reassembling with an invalid first fragment.
                    let fragment = Fragment {
                        key,
                        header: &packet[..offset + 8],
                        previous_next_header: previous,
                        protocol,
                        offset: 0,
                        more: true,
                        data: &[],
                        ecn: v6_ecn(packet),
                    };
                    let _ = self.insert(fragment);
                    return Err(error);
                }
                let fragment = Fragment {
                    key,
                    header: &packet[..offset + 8],
                    previous_next_header: previous,
                    protocol,
                    offset: repr.frag_offset as usize * 8,
                    more: repr.more_frags,
                    data,
                    ecn: v6_ecn(packet),
                };
                match self.insert(fragment)? {
                    Some(output) => normalize_complete_v6(output, &self.limits),
                    None => Ok(None),
                }
            }
        }
    }

    fn insert(&mut self, fragment: Fragment<'_>) -> Result<Option<Vec<u8>>, Error> {
        let Fragment {
            key,
            header,
            previous_next_header,
            protocol,
            offset,
            more,
            data,
            ecn,
        } = fragment;
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.limits.datagrams {
                return Err(Error::ResourceLimit);
            }
            let deadline = self
                .now
                .checked_add(self.limits.timeout)
                .ok_or(Error::Malformed)?;
            self.entries.insert(
                key,
                Entry {
                    deadline,
                    rejected: false,
                    pieces: BTreeMap::new(),
                    bytes: 0,
                    header: None,
                    previous_next_header: 0,
                    protocol,
                    end: None,
                    ecn: 0,
                },
            );
            self.timers.insert((deadline, key));
        }
        let entry = self.entries.get(&key).unwrap();
        if entry.rejected {
            return Err(Error::Rejected);
        }
        let end = offset.checked_add(data.len()).ok_or(Error::TooLarge)?;
        let invalid = data.is_empty()
            || (more && !data.len().is_multiple_of(8))
            || end > 65535
            || entry.protocol != protocol
            || entry
                .end
                .is_some_and(|last| end > last || (more && end >= last))
            || (!more
                && (entry.end.is_some_and(|last| last != end)
                    || entry
                        .pieces
                        .last_key_value()
                        .is_some_and(|(&s, p)| s + p.bytes.len() > end)))
            || entry
                .header
                .as_ref()
                .is_some_and(|head| end > maximum_payload(head))
            || (offset == 0
                && entry
                    .pieces
                    .last_key_value()
                    .is_some_and(|(&s, p)| s + p.bytes.len() > maximum_payload(header)))
            || (offset == 0 && end > maximum_payload(header));
        if invalid {
            self.reject(&key);
            return Err(Error::Malformed);
        }
        let ecn_mask = entry.ecn | (1 << ecn);
        if ecn_mask & 1 != 0 && ecn_mask != 1 {
            self.reject(&key);
            return Err(Error::Malformed);
        }
        let duplicate = entry
            .pieces
            .get(&offset)
            .is_some_and(|piece| piece.bytes.as_ref() == data && piece.more == more);
        if duplicate {
            self.entries.get_mut(&key).unwrap().ecn = ecn_mask;
            return Ok(None);
        }
        let overlap = entry
            .pieces
            .range(..end)
            .next_back()
            .is_some_and(|(&start, piece)| start + piece.bytes.len() > offset);
        if overlap {
            self.reject(&key);
            return Err(Error::Overlap);
        }
        let header_bytes = if offset == 0 && entry.header.is_none() {
            header.len()
        } else {
            0
        };
        if self.fragments >= self.limits.fragments
            || entry.pieces.len() >= self.limits.fragments_per_datagram
            || data.len() + header_bytes > self.limits.bytes.saturating_sub(self.bytes)
        {
            self.reject(&key);
            return Err(Error::ResourceLimit);
        }
        let entry = self.entries.get_mut(&key).unwrap();
        if header_bytes > 0 {
            // Preserve the original first-fragment header; timeout error quotes must not use a normalized header.
            entry.header = Some(header.to_vec());
            entry.previous_next_header = previous_next_header;
        }
        entry.ecn = ecn_mask;
        entry.bytes += data.len();
        entry.pieces.insert(
            offset,
            Piece {
                bytes: Bytes::copy_from_slice(data),
                more,
            },
        );
        self.bytes += data.len() + header_bytes;
        self.fragments += 1;
        if !more {
            entry.end = Some(end);
        }
        if entry.header.is_none() || entry.end != Some(entry.bytes) {
            return Ok(None);
        }
        // All overlaps are rejected; starting at zero with total bytes equal to the end is necessary and sufficient for full coverage.
        if !entry.pieces.contains_key(&0) {
            return Ok(None);
        }
        let entry = self.remove(&key).unwrap();
        let mut output = entry.header.unwrap();
        if output[0] >> 4 == 6 {
            output.truncate(output.len() - 8);
            output[entry.previous_next_header] = entry.protocol;
        }
        let ecn = if ecn_mask & 8 != 0 {
            3
        } else if ecn_mask & 4 != 0 {
            2
        } else if ecn_mask & 2 != 0 {
            1
        } else {
            0
        };
        for piece in entry.pieces.into_values() {
            output.extend_from_slice(&piece.bytes);
        }
        if output[0] >> 4 == 4 {
            let length = output.len() as u16;
            let mut ip = Ipv4Packet::new_unchecked(&mut output[..]);
            ip.set_total_len(length);
            ip.set_more_frags(false);
            ip.set_frag_offset(0);
            ip.set_ecn(ecn);
            ip.fill_checksum();
        } else {
            let length = output.len() - 40;
            output[4..6].copy_from_slice(&(length as u16).to_be_bytes());
            output[1] = (output[1] & !0x30) | (ecn << 4);
        }
        self.completed = self.completed.saturating_add(1);
        Ok(Some(output))
    }
}

fn maximum_payload(header: &[u8]) -> usize {
    if header[0] >> 4 == 4 {
        65535 - header.len()
    } else {
        // The cached first-fragment header includes the 8-byte Fragment Header, which is excluded from the reassembled payload length.
        65535 - (header.len() - 48)
    }
}

fn checked_v4(packet: &[u8]) -> Result<Ipv4Packet<&[u8]>, Error> {
    let ip = Ipv4Packet::new_checked(packet).map_err(|_| Error::Malformed)?;
    if ip.version() != 4 || ip.header_len() < 20 || !ip.verify_checksum() {
        return Err(Error::Malformed);
    }
    Ok(ip)
}

fn check_v4_options(mut data: &[u8]) -> Result<Vec<u8>, Error> {
    let total = data.len();
    let mut copied = Vec::new();
    while let Some(&kind) = data.first() {
        if kind == 0 {
            break;
        }
        if kind == 1 {
            data = &data[1..];
            continue;
        }
        let offset = 20 + total - data.len();
        let length = *data.get(1).ok_or_else(|| parameter(0, offset, false))? as usize;
        if length < 2 || length > data.len() {
            return Err(parameter(0, offset + 1, false));
        }
        if kind & 0x80 != 0 {
            copied.extend_from_slice(&data[..length]);
        }
        data = &data[length..];
    }
    while !copied.len().is_multiple_of(4) {
        copied.push(0);
    }
    Ok(copied)
}

fn v6_ecn(packet: &[u8]) -> u8 {
    (packet[1] >> 4) & 3
}

struct FragmentHeader {
    frag_offset: u16,
    more_frags: bool,
    ident: u32,
}

enum Scan {
    Upper {
        protocol: u8,
        offset: usize,
        unfragmentable: usize,
        previous: usize,
    },
    Fragment {
        offset: usize,
        previous: usize,
        repr: FragmentHeader,
        protocol: u8,
    },
    None,
}

fn parameter(code: u8, pointer: usize, allow_multicast: bool) -> Error {
    Error::ParameterProblem {
        code,
        pointer: pointer as u32,
        allow_multicast,
    }
}

fn parameter_from_incomplete(error: Error) -> Error {
    if let Error::HeaderChainIncomplete { pointer } = error {
        parameter(0, pointer as usize, false)
    } else {
        error
    }
}

fn check_options(data: &[u8], base: usize) -> Result<(), Error> {
    let mut offset = 0;
    while offset < data.len() {
        // Pad1 has no length field; for other TLVs, an out-of-bounds length points at the actual length byte.
        if data[offset] != 0 && data.get(offset + 1).is_none() {
            return Err(parameter(0, base + offset, false));
        }
        let kind = data[offset];
        let length = if kind == 0 {
            1
        } else {
            2 + usize::from(data[offset + 1])
        };
        if length > data.len() - offset {
            return Err(parameter(0, base + offset + 1, false));
        }
        // Pad1, PadN, and 2-byte Router Alert are recognized options; unknown options follow their top two action bits.
        if kind == 5 && length != 4 {
            return Err(parameter(0, base + offset, false));
        }
        if !matches!(kind, 0 | 1 | 5) {
            match kind >> 6 {
                0 => (),
                1 => return Err(Error::Unsupported),
                action => return Err(parameter(2, base + offset, action == 2)),
            }
        }
        offset += length;
    }
    Ok(())
}

fn scan_v6(packet: &[u8], limits: &Limits, fragment_removed: bool) -> Result<Scan, Error> {
    if packet.len() < 40 {
        return Err(Error::Malformed);
    }
    let mut next = packet[6];
    let mut offset = 40;
    let mut previous = 6;
    let mut unfragmentable = 40;
    let mut unfragmentable_previous = 6;
    let mut headers = usize::from(fragment_removed);
    let mut bytes = headers * 8;
    loop {
        match next {
            0 | 43 | 60 => {
                if next == 0 && offset != 40 {
                    return Err(parameter(1, previous, false));
                }
                let incomplete = || Error::HeaderChainIncomplete {
                    pointer: if packet.get(offset + 1).is_some() {
                        (offset + 1) as u32
                    } else {
                        previous as u32
                    },
                };
                let prefix = packet.get(offset..offset + 2).ok_or_else(incomplete)?;
                let length = (usize::from(prefix[1]) + 1) * 8;
                if packet.len() - offset < length {
                    return Err(incomplete());
                }
                headers += 1;
                bytes += length;
                if headers > limits.extension_headers || bytes > limits.extension_bytes {
                    return Err(Error::ResourceLimit);
                }
                if next == 43 {
                    if packet[offset + 3] != 0 {
                        return Err(parameter(0, offset + 2, false));
                    }
                } else {
                    check_options(&packet[offset + 2..offset + length], offset + 2)?;
                }
                if next == 0 || next == 43 {
                    unfragmentable = offset + length;
                    unfragmentable_previous = offset;
                }
                next = packet[offset];
                previous = offset;
                offset += length;
            }
            44 => {
                if fragment_removed {
                    return Err(Error::Malformed);
                }
                if headers + 1 > limits.extension_headers || bytes + 8 > limits.extension_bytes {
                    return Err(Error::ResourceLimit);
                }
                let data = packet
                    .get(offset..offset + 8)
                    .ok_or(Error::HeaderChainIncomplete {
                        pointer: previous as u32,
                    })?;
                let field = u16::from_be_bytes([data[2], data[3]]);
                let repr = FragmentHeader {
                    frag_offset: field >> 3,
                    more_frags: field & 1 != 0,
                    ident: u32::from_be_bytes(data[4..8].try_into().unwrap()),
                };
                return Ok(Scan::Fragment {
                    offset,
                    previous,
                    repr,
                    protocol: data[0],
                });
            }
            59 => return Ok(Scan::None),
            6 | 17 | 58 => {
                return Ok(Scan::Upper {
                    protocol: next,
                    offset,
                    unfragmentable,
                    previous: unfragmentable_previous,
                });
            }
            _ => return Err(parameter(1, previous, false)),
        }
    }
}

fn upper_header_len(protocol: u8, payload: &[u8]) -> Result<usize, Error> {
    let length = match protocol {
        6 => {
            if payload.len() < 20 {
                return Err(Error::Malformed);
            }
            let length = (payload[12] >> 4) as usize * 4;
            if length < 20 {
                return Err(Error::Malformed);
            }
            length
        }
        17 | 58 => 8,
        _ => return Err(Error::Unsupported),
    };
    if length > payload.len() {
        return Err(Error::Malformed);
    }
    Ok(length)
}

fn check_first_v6_fragment(
    packet: &[u8],
    fragment_at: usize,
    limits: &Limits,
) -> Result<(), Error> {
    let mut unfragmented = packet[..fragment_at].to_vec();
    let scan = scan_v6(packet, limits, false)?;
    let Scan::Fragment {
        previous, protocol, ..
    } = scan
    else {
        return Err(Error::Malformed);
    };
    unfragmented[previous] = protocol;
    unfragmented.extend_from_slice(&packet[fragment_at + 8..]);
    let scan = scan_v6(&unfragmented, limits, true).map_err(|error| match error {
        Error::HeaderChainIncomplete { .. } => parameter(3, 0, false),
        Error::ParameterProblem {
            code,
            pointer,
            allow_multicast,
        } => {
            let pointer = if code == 1 && pointer as usize == previous {
                fragment_at as u32
            } else if pointer as usize >= fragment_at {
                pointer + 8
            } else {
                pointer
            };
            Error::ParameterProblem {
                code,
                pointer,
                allow_multicast,
            }
        }
        error => error,
    })?;
    let (protocol, offset) = match scan {
        Scan::Upper {
            protocol, offset, ..
        } => (protocol, offset),
        Scan::None => return Ok(()),
        _ => return Err(Error::Malformed),
    };
    let payload = &unfragmented[offset..];
    let incomplete = match protocol {
        6 => payload.len() < 20 || usize::from(payload[12] >> 4) * 4 > payload.len(),
        17 | 58 => payload.len() < 8,
        _ => false,
    };
    if incomplete {
        return Err(parameter(3, 0, false));
    }
    upper_header_len(protocol, payload)?;
    Ok(())
}

fn normalize_v6<'a>(
    packet: Cow<'a, [u8]>,
    protocol: u8,
    offset: usize,
) -> Result<Option<Cow<'a, [u8]>>, Error> {
    if offset == 40 {
        return Ok(Some(packet));
    }
    let mut output = packet[..40].to_vec();
    output[6] = protocol;
    output.extend_from_slice(&packet[offset..]);
    let length = output.len() - 40;
    output[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    Ok(Some(Cow::Owned(output)))
}

fn normalize_complete_v6(
    packet: Vec<u8>,
    limits: &Limits,
) -> Result<Option<Cow<'static, [u8]>>, Error> {
    match scan_v6(&packet, limits, true).map_err(parameter_from_incomplete)? {
        Scan::Upper {
            protocol, offset, ..
        } => normalize_v6(Cow::Owned(packet), protocol, offset),
        Scan::None => Ok(None),
        Scan::Fragment { .. } => Err(Error::Malformed),
    }
}

/// Source-side fragmentation; the IPv4 DF bit must be set by the caller according to transport semantics and is never silently cleared here.
pub fn fragment(packet: Vec<u8>, mtu: usize, identification: u32) -> Result<Vec<Vec<u8>>, Error> {
    fragment_pooled(packet, mtu, identification, None)
}

pub(crate) fn fragment_pooled(
    mut packet: Vec<u8>,
    mtu: usize,
    identification: u32,
    pool: Option<&crate::packet_pool::PacketPool>,
) -> Result<Vec<Vec<u8>>, Error> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => {
            let ip = checked_v4(&packet)?;
            let header = ip.header_len() as usize;
            let total = ip.total_len() as usize;
            if ip.more_frags() || ip.frag_offset() != 0 {
                return Err(Error::Malformed);
            }
            let copied = check_v4_options(&packet[20..header])?;
            if total <= mtu {
                packet.truncate(total);
                return Ok(vec![packet]);
            }
            if ip.dont_frag() {
                return Err(Error::TooLarge);
            }
            if total == header {
                return Err(Error::TooLarge);
            }
            let mut later_header = packet[..20].to_vec();
            later_header.extend_from_slice(&copied);
            let mut output = Vec::new();
            let mut offset = 0;
            while offset < total - header {
                let prefix = if offset == 0 {
                    &packet[..header]
                } else {
                    &later_header
                };
                let available = mtu.checked_sub(prefix.len()).ok_or(Error::TooLarge)?;
                let capacity = available / 8 * 8;
                if capacity == 0 {
                    return Err(Error::TooLarge);
                }
                let remaining = total - header - offset;
                let length = if remaining <= available {
                    remaining
                } else {
                    capacity
                };
                let length_with_header = prefix.len() + length;
                let mut fragment = pool.map_or_else(
                    || Vec::with_capacity(length_with_header),
                    |pool| pool.acquire(length_with_header),
                );
                fragment.extend_from_slice(prefix);
                fragment.extend_from_slice(&packet[header + offset..header + offset + length]);
                let total_len = fragment.len() as u16;
                let mut ip = Ipv4Packet::new_unchecked(&mut fragment[..]);
                ip.set_header_len(prefix.len() as u8);
                ip.set_total_len(total_len);
                ip.set_ident(identification as u16);
                ip.set_dont_frag(false);
                ip.set_more_frags(offset + length < total - header);
                ip.set_frag_offset(offset as u16);
                ip.fill_checksum();
                output.push(fragment);
                offset += length;
            }
            Ok(output)
        }
        Some(6) => {
            let ip = Ipv6Packet::new_checked(&packet[..]).map_err(|_| Error::Malformed)?;
            let total = ip.total_len();
            packet.truncate(total);
            let Scan::Upper {
                protocol,
                offset: upper_at,
                unfragmentable,
                previous,
            } = scan_v6(&packet, &Limits::default(), false)?
            else {
                return Err(Error::Unsupported);
            };
            if total <= mtu {
                return Ok(vec![packet]);
            }
            let available = mtu.checked_sub(unfragmentable + 8).ok_or(Error::TooLarge)?;
            let capacity = available / 8 * 8;
            if capacity == 0
                || capacity
                    < upper_at - unfragmentable + upper_header_len(protocol, &packet[upper_at..])?
            {
                return Err(Error::TooLarge);
            }
            let protocol = packet[previous];
            let mut output = Vec::new();
            let mut start = unfragmentable;
            while start < total {
                let remaining = total - start;
                let end = start
                    + if remaining <= available {
                        remaining
                    } else {
                        capacity
                    };
                let length_with_header = unfragmentable + 8 + end - start;
                let mut fragment = pool.map_or_else(
                    || Vec::with_capacity(length_with_header),
                    |pool| pool.acquire(length_with_header),
                );
                fragment.extend_from_slice(&packet[..unfragmentable]);
                fragment[previous] = 44;
                fragment.extend_from_slice(&[protocol, 0, 0, 0, 0, 0, 0, 0]);
                fragment.extend_from_slice(&packet[start..end]);
                let length = fragment.len() - 40;
                fragment[4..6].copy_from_slice(&(length as u16).to_be_bytes());
                let field = ((start - unfragmentable) as u16 & 0xfff8) | u16::from(end < total);
                fragment[unfragmentable + 2..unfragmentable + 4]
                    .copy_from_slice(&field.to_be_bytes());
                fragment[unfragmentable + 4..unfragmentable + 8]
                    .copy_from_slice(&identification.to_be_bytes());
                output.push(fragment);
                start = end;
            }
            Ok(output)
        }
        _ => Err(Error::Malformed),
    }
}
