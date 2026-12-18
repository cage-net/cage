//! UDP demultiplexing over raw IP packets. Queues bound packet count and payload bytes independently; empty datagrams still occupy one packet slot.

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use crate::{
    packet_pool::PacketPool,
    wire::{Ipv4Packet, checksum, emit_ip, parse_ip},
};
use bytes::Bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpError {
    InvalidPacket,
    UnsupportedProtocol,
    AddressFamily,
    MessageTooLarge,
    AddressInUse,
    InvalidAddress,
    SocketLimit,
    InvalidSocket,
    QueueFull,
    NoSocket,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: Bytes,
}

/// Parses an unfragmented IPv4/IPv6 UDP packet; fragments and extension headers must be normalized in the IP layer first.
pub fn decode(packet: &[u8]) -> Result<Datagram, UdpError> {
    let (source, destination, payload) = decode_slice(packet)?;
    Ok(Datagram {
        source,
        destination,
        payload: Bytes::copy_from_slice(payload),
    })
}

/// Consumes the raw packet and shares the backing allocation for the validated payload; trailing padding is excluded from the UDP payload.
/// Copies the payload when the original allocation exceeds the payload by more than 256 bytes so small datagrams do not retain large input buffers.
pub fn decode_owned(packet: Vec<u8>) -> Result<Datagram, UdpError> {
    decode_with_quote(packet).map(|(datagram, _)| datagram)
}

/// Retains the original packet quote for the driver so unbound ports can emit ICMP errors quoting the original IP header.
pub(crate) fn decode_with_quote(packet: Vec<u8>) -> Result<(Datagram, Bytes), UdpError> {
    let (source, destination, payload) = decode_slice(&packet)?;
    let start = payload.as_ptr() as usize - packet.as_ptr() as usize;
    let end = start + payload.len();
    if packet.capacity() > payload.len().saturating_add(256) {
        let datagram = Datagram {
            source,
            destination,
            payload: Bytes::copy_from_slice(payload),
        };
        return Ok((datagram, Bytes::from(packet)));
    }
    let quote = Bytes::from(packet);
    Ok((
        Datagram {
            source,
            destination,
            payload: quote.slice(start..end),
        },
        quote,
    ))
}

fn decode_slice(packet: &[u8]) -> Result<(SocketAddr, SocketAddr, &[u8]), UdpError> {
    let (source, destination, protocol, payload) =
        parse_ip(packet).map_err(|_| UdpError::InvalidPacket)?;
    if protocol != 17 {
        return Err(UdpError::UnsupportedProtocol);
    }
    if payload.len() < 8 {
        return Err(UdpError::InvalidPacket);
    }
    let length = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
    if length < 8 || length > payload.len() {
        return Err(UdpError::InvalidPacket);
    }
    let udp = &payload[..length];
    let value = u16::from_be_bytes([udp[6], udp[7]]);
    if (value == 0 && source.is_ipv6())
        || (value != 0
            && checksum::combine(&[
                checksum::pseudo_header(source, destination, 17, length),
                checksum::data(udp),
            ]) != 0xffff)
    {
        return Err(UdpError::InvalidPacket);
    }
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    if destination_port == 0 {
        return Err(UdpError::InvalidPacket);
    }
    Ok((
        SocketAddr::new(source, source_port),
        SocketAddr::new(destination, destination_port),
        &udp[8..],
    ))
}

pub fn encode(datagram: &Datagram, mtu: usize) -> Result<Vec<u8>, UdpError> {
    encode_slice(
        datagram.source,
        datagram.destination,
        &datagram.payload,
        mtu,
    )
}

pub(crate) fn encode_slice(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<u8>, UdpError> {
    encode_slice_pooled(source, destination, payload, mtu, None)
}

pub(crate) fn encode_slice_pooled(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
    pool: Option<&PacketPool>,
) -> Result<Vec<u8>, UdpError> {
    if destination.port() == 0 {
        return Err(UdpError::InvalidAddress);
    }
    let header = match (source, destination) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => 20,
        (SocketAddr::V6(_), SocketAddr::V6(_)) => 40,
        _ => return Err(UdpError::AddressFamily),
    };
    let len = payload
        .len()
        .checked_add(header + 8)
        .ok_or(UdpError::MessageTooLarge)?;
    if len > mtu || len - header > u16::MAX as usize || (header == 20 && len > u16::MAX as usize) {
        return Err(UdpError::MessageTooLarge);
    }
    let mut packet = pool.map_or_else(|| Vec::with_capacity(len), |pool| pool.acquire(len));
    packet.resize(len, 0);
    emit_ip(&mut packet, source.ip(), destination.ip(), 17);
    let udp = &mut packet[header..];
    udp[..2].copy_from_slice(&source.port().to_be_bytes());
    udp[2..4].copy_from_slice(&destination.port().to_be_bytes());
    udp[4..6].copy_from_slice(&((len - header) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let value = !checksum::combine(&[
        checksum::pseudo_header(source.ip(), destination.ip(), 17, len - header),
        checksum::data(udp),
    ]);
    udp[6..8].copy_from_slice(&if value == 0 { 0xffff } else { value }.to_be_bytes());
    Ok(packet)
}

pub use crate::ip::SendLayout;

/// Transmit budget needed for an optionless UDP packet under a given MTU, without allocating payload.
pub fn send_layout(payload_len: usize, ipv6: bool, mtu: usize) -> Result<SendLayout, UdpError> {
    let transport_len = payload_len
        .checked_add(8)
        .ok_or(UdpError::MessageTooLarge)?;
    crate::ip::send_layout(transport_len, ipv6, mtu).map_err(|_| UdpError::MessageTooLarge)
}

pub fn encode_fragments(
    datagram: &Datagram,
    mtu: usize,
    identification: u32,
) -> Result<Vec<Vec<u8>>, UdpError> {
    encode_fragments_slice(
        datagram.source,
        datagram.destination,
        &datagram.payload,
        mtu,
        identification,
    )
}

pub(crate) fn encode_fragments_slice(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
    identification: u32,
) -> Result<Vec<Vec<u8>>, UdpError> {
    encode_fragments_slice_pooled(source, destination, payload, mtu, identification, None)
}

pub(crate) fn encode_fragments_slice_pooled(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
    identification: u32,
    pool: Option<&PacketPool>,
) -> Result<Vec<Vec<u8>>, UdpError> {
    let mut packet = encode_slice(source, destination, payload, 65575)?;
    if packet.len() > mtu && source.is_ipv4() {
        let mut ip = Ipv4Packet::new_unchecked(&mut packet[..]);
        ip.set_dont_frag(false);
        ip.fill_checksum();
    }
    crate::ip::fragment_pooled(packet, mtu, identification, pool)
        .map_err(|_| UdpError::MessageTooLarge)
}

/// Monotonically allocated IDs are never reused, so a closed ID can never alias a newly created socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketId(u64);

struct Socket {
    local: SocketAddr,
    peer: Option<SocketAddr>,
    queue: VecDeque<Datagram>,
    bytes: usize,
}

pub struct UdpTable {
    sockets: HashMap<SocketId, Socket>,
    bindings: HashMap<SocketAddr, SocketId>,
    next_id: u64,
    max_sockets: usize,
    max_packets: usize,
    max_bytes: usize,
    total_limit: usize,
    total_bytes: usize,
}

impl UdpTable {
    pub fn new(max_sockets: usize, max_packets: usize, max_bytes: usize) -> Self {
        Self {
            sockets: HashMap::new(),
            bindings: HashMap::new(),
            next_id: 0,
            max_sockets,
            max_packets,
            max_bytes,
            total_limit: max_bytes.saturating_mul(max_sockets),
            total_bytes: 0,
        }
    }

    /// Lowering the limit retains already-queued datagrams; empty datagrams are still accepted when the byte budget is exhausted, subject to the packet-count limit.
    pub fn with_global_limit(mut self, bytes: usize) -> Self {
        self.total_limit = bytes;
        self
    }

    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Port zero is handled by the upper-layer port allocator; only resolved non-zero ports are accepted here.
    pub fn bind(&mut self, local: SocketAddr) -> Result<SocketId, UdpError> {
        if local.port() == 0 {
            return Err(UdpError::InvalidAddress);
        }
        if self.bindings.contains_key(&local) {
            return Err(UdpError::AddressInUse);
        }
        if self.sockets.len() >= self.max_sockets {
            return Err(UdpError::SocketLimit);
        }
        self.next_id = self.next_id.checked_add(1).ok_or(UdpError::SocketLimit)?;
        let id = SocketId(self.next_id);
        self.sockets.insert(
            id,
            Socket {
                local,
                peer: None,
                queue: VecDeque::new(),
                bytes: 0,
            },
        );
        self.bindings.insert(local, id);
        Ok(id)
    }

    pub fn connect(&mut self, id: SocketId, peer: Option<SocketAddr>) -> Result<(), UdpError> {
        let socket = self.sockets.get_mut(&id).ok_or(UdpError::InvalidSocket)?;
        if let Some(peer) = peer {
            if peer.is_ipv4() != socket.local.is_ipv4() {
                return Err(UdpError::AddressFamily);
            }
            if peer.port() == 0 {
                return Err(UdpError::InvalidAddress);
            }
        }
        socket.peer = peer;
        // Packets already queued from an old peer must not bypass the updated peer filter after reconnect.
        socket
            .queue
            .retain(|d| peer.is_none_or(|peer| d.source == peer));
        self.total_bytes -= socket.bytes;
        socket.bytes = socket.queue.iter().map(|d| d.payload.len()).sum();
        self.total_bytes += socket.bytes;
        Ok(())
    }

    /// Registers a transmit owner without claiming a receive binding; transparent sessions remain demultiplexed by the capture channel.
    pub(crate) fn sender(
        &mut self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> Result<SocketId, UdpError> {
        if local.port() == 0 || peer.port() == 0 || local.is_ipv4() != peer.is_ipv4() {
            return Err(UdpError::InvalidAddress);
        }
        if self.sockets.len() >= self.max_sockets {
            return Err(UdpError::SocketLimit);
        }
        self.next_id = self.next_id.checked_add(1).ok_or(UdpError::SocketLimit)?;
        let id = SocketId(self.next_id);
        self.sockets.insert(
            id,
            Socket {
                local,
                peer: Some(peer),
                queue: VecDeque::new(),
                bytes: 0,
            },
        );
        Ok(id)
    }

    pub fn close(&mut self, id: SocketId) -> Result<(), UdpError> {
        let socket = self.sockets.remove(&id).ok_or(UdpError::InvalidSocket)?;
        if self.bindings.get(&socket.local) == Some(&id) {
            self.bindings.remove(&socket.local);
        }
        self.total_bytes -= socket.bytes;
        Ok(())
    }

    pub fn receive_packet(&mut self, packet: &[u8]) -> Result<SocketId, UdpError> {
        self.deliver(decode(packet)?)
    }

    pub fn deliver(&mut self, datagram: Datagram) -> Result<SocketId, UdpError> {
        self.deliver_or_return(datagram).map_err(|(error, _)| error)
    }

    pub(crate) fn deliver_or_return(
        &mut self,
        datagram: Datagram,
    ) -> Result<SocketId, (UdpError, Datagram)> {
        if datagram.source.is_ipv4() != datagram.destination.is_ipv4() {
            return Err((UdpError::AddressFamily, datagram));
        }
        let wildcard = SocketAddr::new(
            match datagram.destination.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            },
            datagram.destination.port(),
        );
        let Some(&id) = self
            .bindings
            .get(&datagram.destination)
            .or_else(|| self.bindings.get(&wildcard))
        else {
            return Err((UdpError::NoSocket, datagram));
        };
        let socket = self.sockets.get_mut(&id).unwrap();
        if socket.peer.is_some_and(|peer| peer != datagram.source) {
            return Err((UdpError::NoSocket, datagram));
        }
        if socket.queue.len() >= self.max_packets
            || datagram.payload.len() > self.max_bytes - socket.bytes
            || datagram.payload.len() > self.total_limit.saturating_sub(self.total_bytes)
        {
            return Err((UdpError::QueueFull, datagram));
        }
        socket.bytes += datagram.payload.len();
        self.total_bytes += datagram.payload.len();
        socket.queue.push_back(datagram);
        Ok(id)
    }

    pub fn recv(&mut self, id: SocketId) -> Result<Option<Datagram>, UdpError> {
        let socket = self.sockets.get_mut(&id).ok_or(UdpError::InvalidSocket)?;
        let datagram = socket.queue.pop_front();
        if let Some(datagram) = &datagram {
            socket.bytes -= datagram.payload.len();
            self.total_bytes -= datagram.payload.len();
        }
        Ok(datagram)
    }
}
