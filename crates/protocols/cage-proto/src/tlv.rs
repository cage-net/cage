//! Shared canonical QUIC varint (RFC 9000 §16) and bounded TLV extension codec for Cage Wire and Cage Cable.
//!
//! Unified TLV format: `ext_type(1B) || ext_len(canonical qvarint) || value(ext_len)`.
//! - `ext_type == 0x00`: reserved/invalid; receiving it is a protocol error.
//! - `0x01..=0x7F`: optional skippable extensions; unknown types are safely skipped by declared length.
//! - `0x80..=0xFF`: critical required extensions (`TLV_CRITICAL_BIT`); unknown types must be rejected.
//! - Duplicate `ext_type` values within a single TLV sequence are forbidden (`O(1)` detection via 256-bit bitmap).
//! - `ext_len` uses canonical shortest-width QUIC varint: `0..=63` takes `1 B`, `64..=16,383` takes `2 B`.

use std::io;

pub const TLV_CRITICAL_BIT: u8 = 0x80;

// --- Unified TLV type registry (shared conflict-free namespace for Wire and Cable) ---

/// Wire end-of-flow TCP stats: server downlink sent-segments delta (`u32_be`, 4 B).
pub const TLV_TCP_SENT_DELTA: u8 = 0x01;
/// Wire end-of-flow TCP stats: server downlink retransmitted-segments delta (`u32_be`, 4 B).
pub const TLV_TCP_RETRANS_DELTA: u8 = 0x02;
/// Wire end-of-flow TCP stats: server downlink delivery rate in bytes/s (`u64_be`, 8 B).
pub const TLV_TCP_DELIVERY_RATE: u8 = 0x03;
/// Wire end-of-flow TCP stats: server downlink smoothed RTT in microseconds (`u32_be`, 4 B).
pub const TLV_TCP_SRTT_US: u8 = 0x04;
/// Wire end-of-flow TCP stats: sample attribute flags (`u8`, 1 B).
pub const TLV_TCP_SAMPLE_FLAGS: u8 = 0x05;

/// Server active-slot load hint (`u8`, `0..=255`, 1 B).
pub const TLV_LOAD_HINT: u8 = 0x10;
/// Remote flow-open and first-packet timing summary (`TimingSummary`).
pub const TLV_TIMING: u8 = 0x11;
/// Random padding for initial-segment shaping and length obfuscation (`0..=4,096` B).
pub const TLV_PADDING: u8 = 0x7F;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Returns the canonical RFC 9000 §16 QUIC varint byte width (`1`, `2`, `4`, or `8`) for `v`.
pub fn qvarint_len(v: u64) -> io::Result<usize> {
    if v <= 63 {
        Ok(1)
    } else if v <= 16_383 {
        Ok(2)
    } else if v <= 1_073_741_823 {
        Ok(4)
    } else if v <= 4_611_686_018_427_387_903 {
        Ok(8)
    } else {
        Err(invalid("QUIC varint exceeds 62-bit range"))
    }
}

/// Writes a canonical shortest-width RFC 9000 §16 QUIC varint.
pub fn put_canonical_qvarint(out: &mut Vec<u8>, v: u64) -> io::Result<()> {
    match qvarint_len(v)? {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&((0b01u16 << 14) | (v as u16)).to_be_bytes()),
        4 => out.extend_from_slice(&((0b10u32 << 30) | (v as u32)).to_be_bytes()),
        8 => out.extend_from_slice(&((0b11u64 << 62) | v).to_be_bytes()),
        _ => unreachable!(),
    }
    Ok(())
}

/// Reads and strictly validates a canonical shortest-width RFC 9000 §16 QUIC varint (rejecting overlong encodings).
pub fn take_canonical_qvarint(input: &[u8]) -> io::Result<(u64, &[u8])> {
    let first = *input
        .first()
        .ok_or_else(|| invalid("truncated QUIC varint"))?;
    let prefix = first >> 6;
    let width = 1usize << prefix;
    if input.len() < width {
        return Err(invalid("truncated QUIC varint"));
    }
    let val = match width {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first & 0x3f, input[1]])),
        4 => u64::from(u32::from_be_bytes([
            first & 0x3f,
            input[1],
            input[2],
            input[3],
        ])),
        8 => u64::from_be_bytes([
            first & 0x3f,
            input[1],
            input[2],
            input[3],
            input[4],
            input[5],
            input[6],
            input[7],
        ]),
        _ => unreachable!(),
    };
    let min_allowed = match width {
        1 => 0,
        2 => 64,
        4 => 16_384,
        8 => 1_073_741_824,
        _ => unreachable!(),
    };
    if val < min_allowed {
        return Err(invalid("non-canonical QUIC varint width"));
    }
    Ok((val, &input[width..]))
}

/// Encodes a single bounded TLV: `ext_type(1B) || canonical_qvarint(len) || value`.
pub fn put_tlv(out: &mut Vec<u8>, ext_type: u8, value: &[u8]) -> io::Result<()> {
    if ext_type == 0 {
        return Err(invalid("TLV type 0x00 is reserved"));
    }
    let len = u64::try_from(value.len()).map_err(|_| invalid("TLV length overflow"))?;
    out.reserve(1 + qvarint_len(len)? + value.len());
    out.push(ext_type);
    put_canonical_qvarint(out, len)?;
    out.extend_from_slice(value);
    Ok(())
}

pub const fn is_critical_tlv(ext_type: u8) -> bool {
    ext_type & TLV_CRITICAL_BIT != 0
}

/// Single-pass bounded TLV scanner enforcing `ext_type != 0`, canonical `qvarint` length, bounds/truncation checks, and 256-bit duplicate detection.
pub struct TlvScanner<'a> {
    rest: &'a [u8],
    seen: [u64; 4],
}

impl<'a> TlvScanner<'a> {
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            rest: input,
            seen: [0; 4],
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn next_tlv(&mut self) -> io::Result<Option<(u8, &'a [u8])>> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let ext_type = self.rest[0];
        if ext_type == 0 {
            return Err(invalid("TLV type 0x00 is reserved"));
        }
        let slot = usize::from(ext_type >> 6);
        let mask = 1u64 << (ext_type & 63);
        if self.seen[slot] & mask != 0 {
            return Err(invalid("duplicate TLV type"));
        }
        self.seen[slot] |= mask;
        let (raw_len, after_len) = take_canonical_qvarint(&self.rest[1..])?;
        let len = usize::try_from(raw_len).map_err(|_| invalid("TLV length overflow"))?;
        let Some((value, next)) = after_len.split_at_checked(len) else {
            return Err(invalid("truncated TLV value"));
        };
        self.rest = next;
        Ok(Some((ext_type, value)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qvarint_and_tlv_preserve_1byte_short_lengths_and_reject_noncanonical_or_duplicates() {
        let mut buf = Vec::new();
        put_tlv(&mut buf, TLV_TCP_SENT_DELTA, &[0xff, 0xff, 0xff, 0xff]).unwrap();
        put_tlv(&mut buf, TLV_TCP_SAMPLE_FLAGS, &[13]).unwrap();
        // Exact byte-for-byte match with Wire's existing 1-byte length trailer encoding!
        assert_eq!(buf, [1, 4, 255, 255, 255, 255, 5, 1, 13]);

        // 2-byte qvarint length (e.g. 200 B padding)
        let mut pad = Vec::new();
        put_tlv(&mut pad, TLV_PADDING, &[0xaa; 200]).unwrap();
        assert_eq!(pad.len(), 1 + 2 + 200);

        let mut scan = TlvScanner::new(&buf);
        assert_eq!(
            scan.next_tlv().unwrap(),
            Some((TLV_TCP_SENT_DELTA, &[0xff; 4][..]))
        );
        assert_eq!(
            scan.next_tlv().unwrap(),
            Some((TLV_TCP_SAMPLE_FLAGS, &[13][..]))
        );
        assert_eq!(scan.next_tlv().unwrap(), None);

        // Duplicate type rejected
        let mut dup = buf.clone();
        put_tlv(&mut dup, TLV_TCP_SAMPLE_FLAGS, &[1]).unwrap();
        let mut scan = TlvScanner::new(&dup);
        assert!(scan.next_tlv().unwrap().is_some());
        assert!(scan.next_tlv().unwrap().is_some());
        assert!(scan.next_tlv().is_err());

        // Non-canonical 2-byte qvarint for length=1 (`0x40, 0x01`) rejected!
        assert!(
            TlvScanner::new(&[TLV_LOAD_HINT, 0x40, 0x01, 0x05])
                .next_tlv()
                .is_err()
        );
        // Type 0 rejected!
        assert!(TlvScanner::new(&[0x00, 0x00]).next_tlv().is_err());
    }
}
