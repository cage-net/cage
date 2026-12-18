//! virtio-net header and segmentation offload for Linux TUN.
//!
//! With `IFF_VNET_HDR` and `TUNSETOFFLOAD` enabled, the kernel delivers oversized local TCP/UDP
//! segments (up to ~64 KiB) with partial checksums in a single read instead of segmenting and
//! checksumming per packet in-kernel; on writes, consecutive TCP segments for the same connection
//! can be coalesced into one large segment that the kernel receives as a single packet. The stack
//! still only handles MTU-sized packets: reads split frames by GSO size and complete checksums,
//! while writes coalesce segments here without changing the stack interface.
//!
//! Splitting matches the kernel's `tcp_gso_segment` and `__udp_gso_segment` rules: sequence numbers
//! advance per segment, IPv4 IDs increment by one per segment, CWR stays only on the first segment,
//! and FIN/PSH stay only on the last segment. PSH does not end coalescing: the stack may set PSH on
//! every data segment as a delivery hint, and preserving it on the coalesced segment keeps delivery
//! semantics unchanged.

use std::io::{self, IoSlice};
use std::os::fd::AsRawFd;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

const HEADER_LEN: usize = 10;
/// Read buffer size: header plus IPv6 fixed header and max payload length, also covering max IPv4 total length.
pub const READ_BUFFER: usize = HEADER_LEN + 40 + 0xffff;
/// Maximum number of packets collected from the stack before a write batch.
pub const BATCH: usize = 64;

const F_NEEDS_CSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_UDP_L4: u8 = 5;
const GSO_ECN: u8 = 0x80;

const TUN_F_CSUM: libc::c_uint = 0x01;
const TUN_F_TSO4: libc::c_uint = 0x02;
const TUN_F_TSO6: libc::c_uint = 0x04;
const TUN_F_TSO_ECN: libc::c_uint = 0x08;
const TUN_F_USO4: libc::c_uint = 0x20;
const TUN_F_USO6: libc::c_uint = 0x40;
const TCP_OFFLOAD: libc::c_uint = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
const UDP_OFFLOAD: libc::c_uint = TUN_F_USO4 | TUN_F_USO6;
/// `_IOW('T', 208, unsigned int)`
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_CWR: u8 = 0x80;
const TCP_ACK_PSH: u8 = TCP_ACK | TCP_PSH;

/// `struct virtio_net_hdr`; uses host byte order unless `TUNSETVNETLE`/`TUNSETVNETBE` is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Header {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

impl Header {
    fn decode(frame: &[u8]) -> Option<Self> {
        let field = |at: usize| u16::from_ne_bytes([frame[at], frame[at + 1]]);
        (frame.len() >= HEADER_LEN).then(|| Self {
            flags: frame[0],
            gso_type: frame[1],
            hdr_len: field(2),
            gso_size: field(4),
            csum_start: field(6),
            csum_offset: field(8),
        })
    }

    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0; HEADER_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        for (at, value) in [
            (2, self.hdr_len),
            (4, self.gso_size),
            (6, self.csum_start),
            (8, self.csum_offset),
        ] {
            out[at..at + 2].copy_from_slice(&value.to_ne_bytes());
        }
        out
    }
}

/// TUN device with virtio-net headers; reads and writes whole frames.
pub struct Device {
    io: AsyncFd<tun2::Device>,
    offload: libc::c_uint,
}

impl Device {
    /// Tries TCP+UDP GSO offload, then TCP-only offload, then no offload. UDP GSO offload requires Linux 6.2+.
    pub fn new(device: tun2::Device) -> io::Result<Self> {
        device.set_nonblock()?;
        let mut failure = None;
        for offload in [TCP_OFFLOAD | UDP_OFFLOAD, TCP_OFFLOAD, 0] {
            // SAFETY: TUNSETOFFLOAD takes an integer value and touches no user memory.
            if unsafe { libc::ioctl(device.as_raw_fd(), TUNSETOFFLOAD as _, offload) } == 0 {
                return Ok(Self {
                    io: AsyncFd::new(device)?,
                    offload,
                });
            }
            failure = Some(io::Error::last_os_error());
        }
        Err(failure.expect("at least one offload attempt"))
    }

    /// Segmentation offload scope accepted by the kernel, for logging.
    pub fn offload(&self) -> &'static str {
        match self.offload {
            0 => "none",
            TCP_OFFLOAD => "TCP",
            _ => "TCP, UDP",
        }
    }

    /// Reads one frame into `frame` and returns its length.
    pub async fn recv(&self, frame: &mut [u8]) -> io::Result<usize> {
        self.io
            .async_io(Interest::READABLE, |device| device.recv(frame))
            .await
    }

    /// Coalesces consecutive TCP segments of the same connection and writes frame by frame; other packets are written as-is.
    pub async fn send(&self, packets: &mut [Vec<u8>]) -> io::Result<()> {
        for frame in coalesce(packets) {
            let slices: Vec<_> = frame.slices(packets).collect();
            self.io
                .async_io(Interest::WRITABLE, |device| {
                    // SAFETY: IoSlice has the same ABI layout as iovec on Unix and the slices remain valid for the syscall.
                    let written = unsafe {
                        libc::writev(
                            device.as_raw_fd(),
                            slices.as_ptr().cast(),
                            slices.len() as libc::c_int,
                        )
                    };
                    if written < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                })
                .await?;
        }
        Ok(())
    }
}

/// Splits a received frame into segments no larger than the GSO size, completes checksums, and appends them to `out`.
pub fn split(
    frame: &[u8],
    out: &mut Vec<Vec<u8>>,
    pool: Option<&packet::PacketPool>,
) -> Result<(), &'static str> {
    let header = Header::decode(frame).ok_or("Incomplete packet header")?;
    let packet = &frame[HEADER_LEN..];
    let start = usize::from(header.csum_start);
    let needs_checksum = header.flags & F_NEEDS_CSUM != 0;
    let gso = header.gso_type & !GSO_ECN;
    if gso == GSO_NONE {
        let mut packet = pool.map_or_else(|| packet.to_vec(), |pool| pool.copy_from_slice(packet));
        if needs_checksum {
            let field = start + usize::from(header.csum_offset);
            if field + 2 > packet.len() {
                return Err("Checksum offset out of bounds");
            }
            // The checksum field already holds the partial pseudo-header sum; include it in the total.
            let checksum = finish(sum(&packet[start..], 0));
            packet[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
        }
        out.push(packet);
        return Ok(());
    }
    if !needs_checksum {
        return Err("Segmented packet is missing checksum offset");
    }
    let v6 = match (gso, packet.first().map(|byte| byte >> 4)) {
        (GSO_TCPV4 | GSO_UDP_L4, Some(4)) => false,
        (GSO_TCPV6 | GSO_UDP_L4, Some(6)) => true,
        _ => return Err("Segmentation type does not match IP version"),
    };
    let udp = gso == GSO_UDP_L4;
    if start < if v6 { 40 } else { 20 } || packet.len() < start + if udp { 8 } else { 20 } {
        return Err("Incomplete segmented packet header");
    }
    let headers = start
        + if udp {
            8
        } else {
            usize::from(packet[start + 12] >> 4) * 4
        };
    let size = usize::from(header.gso_size);
    if size == 0 || headers >= packet.len() {
        return Err("Segmented packet has no payload");
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let payload = &packet[headers..];
    let count = payload.len().div_ceil(size);
    for (index, chunk) in payload.chunks(size).enumerate() {
        let length = headers + chunk.len();
        let mut segment =
            pool.map_or_else(|| Vec::with_capacity(length), |pool| pool.acquire(length));
        segment.extend_from_slice(&packet[..headers]);
        segment.extend_from_slice(chunk);
        let len = segment.len();
        if v6 {
            put(&mut segment, 4, (len - 40) as u16);
        } else {
            put(&mut segment, 2, len as u16);
            let id = u16::from_be_bytes([segment[4], segment[5]]).wrapping_add(index as u16);
            put(&mut segment, 4, id);
            put(&mut segment, 10, 0);
            let checksum = !fold(sum(&segment[..ihl], 0));
            put(&mut segment, 10, checksum);
        }
        let field = if udp {
            put(&mut segment, start + 4, (len - start) as u16);
            start + 6
        } else {
            let seq = u32::from_be_bytes(segment[start + 4..start + 8].try_into().unwrap())
                .wrapping_add((index * size) as u32);
            segment[start + 4..start + 8].copy_from_slice(&seq.to_be_bytes());
            if index > 0 {
                segment[start + 13] &= !TCP_CWR;
            }
            if index + 1 < count {
                segment[start + 13] &= !(TCP_FIN | TCP_PSH);
            }
            start + 16
        };
        put(&mut segment, field, 0);
        let pseudo = pseudo_header(&segment, v6, if udp { 17 } else { 6 }, len - start);
        let checksum = finish(sum(&segment[start..], pseudo));
        put(&mut segment, field, checksum);
        out.push(segment);
    }
    Ok(())
}

/// Contents of one write: header, first packet, and payloads of subsequent coalesced packets.
#[derive(Debug)]
struct Frame {
    header: [u8; HEADER_LEN],
    head: usize,
    members: Vec<usize>,
    /// Combined IP and TCP header length in the coalesced packet; payload follows immediately.
    payload: usize,
}

impl Frame {
    fn slices<'a>(&'a self, packets: &'a [Vec<u8>]) -> impl Iterator<Item = IoSlice<'a>> {
        [&self.header[..], &packets[self.head][..]]
            .into_iter()
            .chain(self.members.iter().map(|&m| &packets[m][self.payload..]))
            .map(IoSlice::new)
    }
}

/// Coalesceable TCP segment; IPv4 packets with options/fragments and IPv6 packets with extension headers are skipped.
#[derive(Clone, Copy)]
struct Segment {
    v6: bool,
    ip_len: usize,
    tcp_len: usize,
    payload: usize,
    flags: u8,
    seq: u32,
}

impl Segment {
    fn parse(packet: &[u8]) -> Option<Self> {
        let v6 = match packet.first()? >> 4 {
            4 => {
                let unfragmented = packet.len() >= 20 && packet[6] & 0x3f == 0 && packet[7] == 0;
                let plain = packet[0] & 0x0f == 5 && packet[9] == 6 && unfragmented;
                (plain && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len())
                    .then_some(false)?
            }
            6 => {
                let plain = packet.len() >= 40 && packet[6] == 6;
                (plain
                    && usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 == packet.len())
                .then_some(true)?
            }
            _ => return None,
        };
        let ip_len = if v6 { 40 } else { 20 };
        let tcp_len = usize::from(*packet.get(ip_len + 12)? >> 4) * 4;
        if tcp_len < 20 || ip_len + tcp_len > packet.len() {
            return None;
        }
        Some(Self {
            v6,
            ip_len,
            tcp_len,
            payload: packet.len() - ip_len - tcp_len,
            flags: packet[ip_len + 13],
            seq: u32::from_be_bytes(packet[ip_len + 4..ip_len + 8].try_into().unwrap()),
        })
    }

    fn same_flow(&self, packet: &[u8], other: &Self, other_packet: &[u8]) -> bool {
        let addresses = if self.v6 { 8..40 } else { 12..20 };
        let ports = self.ip_len..self.ip_len + 4;
        self.v6 == other.v6
            && packet[addresses.clone()] == other_packet[addresses]
            && packet[ports.clone()] == other_packet[ports]
    }
}

struct Group {
    head: usize,
    members: Vec<usize>,
    segment: Option<Segment>,
    open: bool,
    len: usize,
    next_seq: u32,
    window: [u8; 2],
    psh: bool,
}

impl Group {
    fn new(head: usize, packet: &[u8], segment: Option<Segment>) -> Self {
        let open =
            segment.is_some_and(|s| matches!(s.flags, TCP_ACK | TCP_ACK_PSH) && s.payload > 0);
        let seq = segment.map_or(0, |s| s.seq.wrapping_add(s.payload as u32));
        let window = segment.map_or([0; 2], |s| [packet[s.ip_len + 14], packet[s.ip_len + 15]]);
        Self {
            head,
            members: Vec::new(),
            segment,
            open,
            len: packet.len(),
            next_seq: seq,
            window,
            psh: false,
        }
    }

    /// Headers must match except length, ID, checksum, and window; sequence must be contiguous and payload no larger than the first segment.
    fn accepts(&self, head: &[u8], packet: &[u8], segment: &Segment) -> bool {
        let first = self.segment.expect("coalesceable group always has a TCP segment");
        let ip_same = if first.v6 {
            head[..4] == packet[..4] && head[7] == packet[7]
        } else {
            head[1] == packet[1] && head[6] == packet[6] && head[8] == packet[8]
        };
        let tcp = first.ip_len;
        let options = tcp + 20..tcp + first.tcp_len;
        self.open
            && ip_same
            && segment.tcp_len == first.tcp_len
            && head[tcp + 8..tcp + 12] == packet[tcp + 8..tcp + 12]
            && head[options.clone()] == packet[options]
            && matches!(segment.flags, TCP_ACK | TCP_ACK_PSH)
            && segment.seq == self.next_seq
            && (1..=first.payload).contains(&segment.payload)
            && self.len + segment.payload <= if first.v6 { 40 + 0xffff } else { 0xffff }
    }
}

/// Coalesces consecutive TCP segments per connection and updates the head packet's length and checksum, preserving per-connection order.
fn coalesce(packets: &mut [Vec<u8>]) -> Vec<Frame> {
    let mut groups: Vec<Group> = Vec::new();
    for (index, packet) in packets.iter().enumerate() {
        let segment = Segment::parse(packet);
        if let Some(segment) = &segment {
            let latest = groups.iter_mut().rev().find(|group| {
                group
                    .segment
                    .is_some_and(|first| first.same_flow(&packets[group.head], segment, packet))
            });
            if let Some(group) = latest.filter(|g| g.accepts(&packets[g.head], packet, segment)) {
                let first = group.segment.unwrap();
                group.members.push(index);
                group.len += segment.payload;
                group.next_seq = segment.seq.wrapping_add(segment.payload as u32);
                group.window = [packet[first.ip_len + 14], packet[first.ip_len + 15]];
                group.psh |= segment.flags & TCP_PSH != 0;
                group.open = segment.payload == first.payload;
                continue;
            }
        }
        groups.push(Group::new(index, packet, segment));
    }
    groups
        .into_iter()
        .map(|group| {
            let Some(first) = group.segment.filter(|_| !group.members.is_empty()) else {
                return Frame {
                    header: [0; HEADER_LEN],
                    head: group.head,
                    members: group.members,
                    payload: 0,
                };
            };
            let head = &mut packets[group.head];
            let tcp = first.ip_len;
            if first.v6 {
                put(head, 4, (group.len - 40) as u16);
            } else {
                put(head, 2, group.len as u16);
                put(head, 10, 0);
                let checksum = !fold(sum(&head[..20], 0));
                put(head, 10, checksum);
            }
            head[tcp + 14..tcp + 16].copy_from_slice(&group.window);
            if group.psh {
                head[tcp + 13] |= TCP_PSH;
            }
            // With NEEDS_CSUM, the kernel expects only the partial pseudo-header sum in the checksum field and treats it as validated on receive.
            let pseudo = pseudo_header(head, first.v6, 6, group.len - tcp);
            put(head, tcp + 16, fold(pseudo));
            let header = Header {
                flags: F_NEEDS_CSUM,
                gso_type: if first.v6 { GSO_TCPV6 } else { GSO_TCPV4 },
                hdr_len: (tcp + first.tcp_len) as u16,
                gso_size: first.payload as u16,
                csum_start: tcp as u16,
                csum_offset: 16,
            };
            Frame {
                header: header.encode(),
                head: group.head,
                members: group.members,
                payload: tcp + first.tcp_len,
            }
        })
        .collect()
}

fn put(packet: &mut [u8], at: usize, value: u16) {
    packet[at..at + 2].copy_from_slice(&value.to_be_bytes());
}

fn pseudo_header(packet: &[u8], v6: bool, protocol: u8, len: usize) -> u64 {
    let addresses = if v6 { &packet[8..40] } else { &packet[12..20] };
    sum(addresses, u64::from(protocol) + len as u64)
}

/// One's-complement sum: accumulates 32-bit big-endian words, which folds equivalently to 16-bit accumulation.
fn sum(data: &[u8], mut acc: u64) -> u64 {
    let (words, rest) = data.as_chunks::<4>();
    for word in words {
        acc += u64::from(u32::from_be_bytes(*word));
    }
    let mut tail = [0; 4];
    tail[..rest.len()].copy_from_slice(rest);
    acc + u64::from(u32::from_be_bytes(tail))
}

fn fold(mut acc: u64) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// Final checksum to write into the field; 0 is encoded as 0xffff (equivalent in one's complement, while 0 means omitted in UDP).
fn finish(acc: u64) -> u16 {
    match !fold(acc) {
        0 => 0xffff,
        checksum => checksum,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: ([u8; 4], [u8; 4]) = ([198, 18, 0, 2], [198, 19, 0, 1]);
    const V6: [u8; 32] = [
        0xfd, 0, 0x72, 0x72, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0xfd, 0, 0x72, 0x72, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 1,
    ];

    /// Complete TCP segment matching stack output: includes timestamp option and computed checksums.
    fn tcp(v6: bool, id: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let ip_len = if v6 { 40 } else { 20 };
        let mut packet = vec![0; ip_len + 32];
        if v6 {
            packet[0] = 0x60;
            packet[6] = 6;
            packet[7] = 64;
            packet[8..40].copy_from_slice(&V6);
        } else {
            packet[0] = 0x45;
            put(&mut packet, 4, id);
            packet[6] = 0x40;
            packet[8] = 64;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&V4.0);
            packet[16..20].copy_from_slice(&V4.1);
        }
        let t = ip_len;
        put(&mut packet, t, 443);
        put(&mut packet, t + 2, 50000);
        packet[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        packet[t + 8..t + 12].copy_from_slice(&7u32.to_be_bytes());
        packet[t + 12] = 8 << 4;
        packet[t + 13] = flags;
        put(&mut packet, t + 14, 512);
        packet[t + 20..t + 32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 3]);
        packet.extend_from_slice(payload);
        let len = packet.len();
        if v6 {
            put(&mut packet, 4, (len - 40) as u16);
        } else {
            put(&mut packet, 2, len as u16);
            let checksum = !fold(sum(&packet[..20], 0));
            put(&mut packet, 10, checksum);
        }
        let pseudo = pseudo_header(&packet, v6, 6, len - t);
        let checksum = finish(sum(&packet[t..], pseudo));
        put(&mut packet, t + 16, checksum);
        packet
    }

    fn assemble(packets: &[Vec<u8>], frame: &Frame) -> Vec<u8> {
        frame
            .slices(packets)
            .flat_map(|slice| slice.to_vec())
            .collect()
    }

    fn payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31) ^ seed)
            .collect()
    }

    /// Coalescing followed by splitting (matching kernel segmentation rules) must reconstruct the original stack packets byte-for-byte.
    #[test]
    fn coalesced_segments_split_back_to_the_original_packets() {
        for v6 in [false, true] {
            let mss = 1448;
            let mut seq = u32::MAX - 2000;
            let mut original = Vec::new();
            for index in 0..30u16 {
                let len = if index == 29 { 300 } else { mss };
                let flags = if index == 29 {
                    TCP_ACK | TCP_PSH
                } else {
                    TCP_ACK
                };
                original.push(tcp(v6, 100 + index, seq, flags, &payload(len, index as u8)));
                seq = seq.wrapping_add(len as u32);
            }
            let mut packets = original.clone();
            let frames = coalesce(&mut packets);
            assert_eq!(frames.len(), 1);
            let merged = assemble(&packets, &frames[0]);
            let mut restored = Vec::new();
            split(&merged, &mut restored, None).unwrap();
            assert!(restored == original, "v6={v6}");

            let pool = packet::PacketPool::new(1520, 64);
            for _ in &original {
                pool.recycle(Vec::with_capacity(1520));
            }
            restored.clear();
            split(&merged, &mut restored, Some(&pool)).unwrap();
            assert_eq!(restored, original);
            assert_eq!(pool.statistics().hits, original.len() as u64);

            // Completing the checksum per NEEDS_CSUM during kernel forwarding or software segmentation must yield a valid result.
            let header = Header {
                gso_type: GSO_NONE,
                ..Header::decode(&merged).unwrap()
            };
            let mut frame = header.encode().to_vec();
            frame.extend_from_slice(&merged[HEADER_LEN..]);
            let mut out = Vec::new();
            split(&frame, &mut out, None).unwrap();
            let t = if v6 { 40 } else { 20 };
            let packet = &out[0];
            let pseudo = pseudo_header(packet, v6, 6, packet.len() - t);
            assert_eq!(fold(sum(&packet[t..], pseudo)), 0xffff);
            if !v6 {
                assert_eq!(fold(sum(&packet[..20], 0)), 0xffff);
            }
        }
    }

    #[test]
    fn coalescing_respects_flow_order_and_segment_boundaries() {
        let a = |seq, flags, len| tcp(false, 1, seq, flags, &payload(len, 1));
        let mut other = tcp(false, 1, 0, TCP_ACK, &payload(1000, 2));
        other[20] ^= 1; // Different source port
        let mut packets = vec![
            a(0, TCP_ACK, 1000),
            other.clone(),
            a(1000, TCP_ACK, 1000),
            a(2000, TCP_ACK, 0), // Pure ACK does not coalesce and prevents later data from joining the prior group
            a(2000, TCP_ACK, 1000),
            a(3000, TCP_ACK, 600), // Short segment terminates the group
            a(3600, TCP_ACK, 1000),
            a(5000, TCP_ACK, 1000), // Non-contiguous sequence number
            a(6000, TCP_ACK | TCP_PSH, 1000), // PSH does not end coalescing
            a(7000, TCP_ACK, 1000),
            a(8000, TCP_ACK | TCP_FIN, 1000), // FIN does not coalesce
        ];
        let groups: Vec<_> = coalesce(&mut packets)
            .into_iter()
            .map(|frame| (frame.head, frame.members))
            .collect();
        assert_eq!(
            groups,
            [
                (0, vec![2]),
                (1, vec![]),
                (3, vec![]),
                (4, vec![5]),
                (6, vec![]),
                (7, vec![8, 9]),
                (10, vec![]),
            ]
        );
        assert_ne!(packets[7][33] & TCP_PSH, 0, "coalesced segment preserves PSH");
    }

    #[test]
    fn split_completes_udp_segments_and_partial_checksums() {
        let mut packet = vec![0; 48];
        packet[0] = 0x60;
        packet[6] = 17;
        packet[7] = 64;
        packet[8..40].copy_from_slice(&V6);
        put(&mut packet, 40, 5353);
        put(&mut packet, 42, 443);
        packet.extend_from_slice(&payload(2500, 3));
        let len = packet.len();
        put(&mut packet, 4, (len - 40) as u16);
        // Segmented packet delivered by the kernel: checksum field holds only the full-segment partial pseudo-header sum.
        let partial = fold(pseudo_header(&packet, true, 17, len - 40));
        put(&mut packet, 46, partial);
        let header = Header {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_UDP_L4,
            hdr_len: 48,
            gso_size: 1200,
            csum_start: 40,
            csum_offset: 6,
        };
        let mut frame = header.encode().to_vec();
        frame.extend_from_slice(&packet);
        let mut out = Vec::new();
        split(&frame, &mut out, None).unwrap();
        assert_eq!(
            out.iter().map(Vec::len).collect::<Vec<_>>(),
            [1248, 1248, 148]
        );
        for segment in &out {
            let udp_len = usize::from(u16::from_be_bytes([segment[44], segment[45]]));
            assert_eq!(udp_len, segment.len() - 40);
            let pseudo = pseudo_header(segment, true, 17, udp_len);
            assert_eq!(fold(sum(&segment[40..], pseudo)), 0xffff);
        }
        let joined: Vec<u8> = out.iter().flat_map(|s| s[48..].to_vec()).collect();
        assert_eq!(joined, packet[48..]);

        // Unsegmented packet only needs checksum completion.
        let mut single = tcp(false, 9, 1, TCP_ACK, b"abc");
        let partial = fold(pseudo_header(&single, false, 6, single.len() - 20));
        let expected = single.clone();
        put(&mut single, 36, partial);
        let header = Header {
            flags: F_NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 16,
            ..Header::default()
        };
        let mut frame = header.encode().to_vec();
        frame.extend_from_slice(&single);
        let mut out = Vec::new();
        split(&frame, &mut out, None).unwrap();
        assert_eq!(out, [expected]);
    }
}
