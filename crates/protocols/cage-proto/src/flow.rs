//! Shared flow modes (`FlowMode`), open request/response flags, and pre-open budget constants for Cage Wire and Cage Cable.

use std::io;

/// Maximum payload bytes allowed to be sent per flow before receiving `OPEN_OK` (64 KiB).
pub const MAX_PRE_OPEN_BYTES: usize = 64 * 1024;
/// Maximum discrete payload units allowed to be sent per flow before receiving `OPEN_OK` (16).
pub const MAX_PRE_OPEN_UNITS: usize = 16;
/// Maximum single UDP datagram payload length (65,507 B).
pub const MAX_DATAGRAM_LEN: usize = 65_507;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Read and validate the two-byte UDP payload length.
pub fn datagram_payload_len(bytes: &[u8]) -> io::Result<usize> {
    let header = bytes
        .first_chunk::<2>()
        .ok_or_else(|| invalid("truncated UDP length"))?;
    let len = usize::from(u16::from_be_bytes(*header));
    if len > MAX_DATAGRAM_LEN {
        return Err(invalid("UDP payload exceeds limit"));
    }
    Ok(len)
}

/// Wire frames and Cable batch entries share this prefix. Callers check payload availability.
pub fn datagram_frame_len(bytes: &[u8], multi: bool) -> io::Result<usize> {
    let payload = datagram_payload_len(bytes)?;
    let target_len = if multi {
        let (target, _) = crate::target::TargetBlock::decode_prefix(&bytes[2..])?;
        target.encoded_len()
    } else {
        0
    };
    Ok(2 + target_len + payload)
}

/// Unified 1-byte flow mode across the protocol family (`OpenRequest.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowMode {
    /// Chunked TCP (supports initial-segment padding, bidirectional logical `FIN`, mid-stream `RAW_SWITCH` upgrade, and sequential carrier reuse; Wire only).
    TcpChunked = 0x00,
    /// Standard/raw TCP (immediate `TCP_RAW` stream in Wire; standard TCP stream in Cable).
    Tcp = 0x01,
    /// Fixed-target UDP association (binds a single `TargetBlock` on flow open).
    UdpFixed = 0x02,
    /// Multi-target UDP association (omits `TargetBlock` on open; each datagram carries its own target address).
    UdpMulti = 0x03,
}

impl FlowMode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x00 => Some(Self::TcpChunked),
            0x01 => Some(Self::Tcp),
            0x02 => Some(Self::UdpFixed),
            0x03 => Some(Self::UdpMulti),
            _ => None,
        }
    }

    pub const fn is_tcp(self) -> bool {
        matches!(self, Self::TcpChunked | Self::Tcp)
    }

    pub const fn is_udp(self) -> bool {
        matches!(self, Self::UdpFixed | Self::UdpMulti)
    }

    pub const fn is_multi_udp(self) -> bool {
        matches!(self, Self::UdpMulti)
    }

    pub const fn requires_target(self) -> bool {
        !self.is_multi_udp()
    }
}

/// Address family selected for the target, carried in `response_flags` bits 0..=1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ResolvedFamily {
    #[default]
    Unknown = 0,
    Ipv4 = 1,
    Ipv6 = 2,
}

impl ResolvedFamily {
    pub fn from_bits(bits: u8) -> io::Result<Self> {
        match bits {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Ipv4),
            2 => Ok(Self::Ipv6),
            _ => Err(invalid("reserved resolved_family bits (3)")),
        }
    }

    pub const fn to_bits(self) -> u8 {
        self as u8
    }
}

// --- Unified 16-bit `open_flags` partitioning and allocation table ---

/// Low 8 bits of `open_flags` (`0x00FF`): optional per-flow requests. Receivers must ignore unknown or inapplicable optional bits and must not acknowledge them.
pub const OPEN_OPTIONAL_MASK: u16 = 0x00FF;
/// High 8 bits of `open_flags` (`0xFF00`): required per-flow requests. Unknown or unsupported required bits must be rejected with `STATUS_UNSUPPORTED` + `RESP_NO_TARGET_ATTEMPT` before any target operation.
pub const OPEN_REQUIRED_MASK: u16 = 0xFF00;

/// Optional bit 0 (`0x0001`, Cable Direct H3): requests carrying UDP over HTTP/3 Datagrams (RFC 9297).
pub const OPEN_H3_DATAGRAM: u16 = 0x0001;
/// Optional bit 1 (`0x0002`, Wire `TcpChunked`): requests end-of-flow TCP transport statistics TLVs on downlink logical `FIN`.
pub const OPEN_FLOW_TRAILER: u16 = 0x0002;
/// Required bit 8 (`0x0100`, Wire `TcpChunked`): forbids reusing the carrier after this flow finishes.
pub const OPEN_NO_REUSE: u16 = 0x0100;

// --- Unified 16-bit `response_flags` partitioning and allocation table ---

/// Bits 0..=1 (`0x0003`): final address family selected for the target (`0` = unknown/N/A, `1` = IPv4, `2` = IPv6, `3` = reserved/invalid).
pub const RESP_RESOLVED_FAMILY_MASK: u16 = 0x0003;
/// Bit 2 (`0x0004`, Wire): confirms granting the downlink end-of-flow TCP stats extension for this `TcpChunked` flow (valid on `OPEN_OK` only).
pub const RESP_FLOW_TRAILER_ACK: u16 = 0x0004;
/// Bit 3 (`0x0008`, Wire & Cable): server is draining and will not accept new flows.
pub const RESP_DRAINING: u16 = 0x0008;
/// Bit 4 (`0x0010`, Wire fixed response header): indicates `OpenResponse.load_hint` carries a valid value.
pub const RESP_LOAD_VALID: u16 = 0x0010;
/// Bit 5 (`0x0020`, Wire & Cable): server guarantees no DNS lookup, dial, or packet transmission was attempted toward the target (valid on `OPEN_ERROR` only).
pub const RESP_NO_TARGET_ATTEMPT: u16 = 0x0020;
/// Bit 6 (`0x0040`, Cable Direct H3): confirms granting HTTP/3 Datagram transport for this UDP flow (valid on `OPEN_OK` only).
pub const RESP_H3_DATAGRAM_ACK: u16 = 0x0040;
/// Bits 7..=11 (`0x0F80`): unassigned critical extension response bits (unknown set bits must be treated as a protocol error).
pub const RESP_CRITICAL_RESERVED_MASK: u16 = 0x0F80;
/// Bits 12..=15 (`0xF000`): non-critical advisory response bits (receivers must ignore unknown set bits).
pub const RESP_ADVISORY_HINT_MASK: u16 = 0xF000;

/// Validates common protocol-family invariants on `OpenResponse.response_flags`, returning the effective flags (with unknown advisory bits masked off) and parsed `ResolvedFamily`.
pub fn validate_response_flags(
    status: u8,
    raw_flags: u16,
    allowed_grants_and_profile_bits: u16,
) -> io::Result<(u16, ResolvedFamily)> {
    let family = ResolvedFamily::from_bits((raw_flags & RESP_RESOLVED_FAMILY_MASK) as u8)?;
    let flags = raw_flags & !RESP_ADVISORY_HINT_MASK;
    let permitted = RESP_RESOLVED_FAMILY_MASK
        | RESP_DRAINING
        | RESP_NO_TARGET_ATTEMPT
        | allowed_grants_and_profile_bits;
    if flags & !permitted != 0 || flags & RESP_CRITICAL_RESERVED_MASK != 0 {
        return Err(invalid(
            "OpenResponse contains unknown critical response_flags",
        ));
    }
    if status == 0 && flags & RESP_NO_TARGET_ATTEMPT != 0 {
        return Err(invalid("NO_TARGET_ATTEMPT set on OPEN_OK"));
    }
    Ok((flags, family))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_mode_and_response_flags_share_unified_semantics() {
        assert_eq!(FlowMode::from_u8(0), Some(FlowMode::TcpChunked));
        assert_eq!(FlowMode::from_u8(1), Some(FlowMode::Tcp));
        assert_eq!(FlowMode::from_u8(2), Some(FlowMode::UdpFixed));
        assert_eq!(FlowMode::from_u8(3), Some(FlowMode::UdpMulti));
        assert_eq!(FlowMode::from_u8(4), None);

        assert!(FlowMode::TcpChunked.is_tcp());
        assert!(FlowMode::Tcp.is_tcp());
        assert!(FlowMode::UdpFixed.is_udp());
        assert!(FlowMode::UdpMulti.is_multi_udp());
        assert!(FlowMode::UdpFixed.requires_target());
        assert!(!FlowMode::UdpMulti.requires_target());

        // Advisory bits (0xF000) are stripped; family=3 and NO_TARGET_ATTEMPT on status=0 fail.
        let (clean, fam) =
            validate_response_flags(0, 0xF000 | RESP_DRAINING | 0x0002, RESP_H3_DATAGRAM_ACK)
                .unwrap();
        assert_eq!(fam, ResolvedFamily::Ipv6);
        assert_eq!(clean, RESP_DRAINING | 0x0002);
        assert!(validate_response_flags(0, 0x0003, 0).is_err());
        assert!(validate_response_flags(0, RESP_NO_TARGET_ATTEMPT, 0).is_err());
        assert!(validate_response_flags(0x40, RESP_NO_TARGET_ATTEMPT, 0).is_ok());
        assert!(validate_response_flags(0, 0x0080, 0).is_err());
    }
}
