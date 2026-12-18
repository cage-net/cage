//! Maps 32-bit TCP sequence numbers to monotonic connection offsets. The active window must stay smaller than half the sequence space.

/// Maps a wire sequence number to a connection offset near `checkpoint`.
///
/// `origin` is the wire sequence number at offset zero. Values exactly 2³¹ apart have ambiguous ordering and are rejected.
/// Sequence numbers before connection establishment or outside the internal counter range are also rejected.
pub fn unwrap(sequence: u32, origin: u32, checkpoint: u64) -> Option<u64> {
    let expected = origin.wrapping_add(checkpoint as u32);
    let distance = sequence.wrapping_sub(expected);
    if distance == 1 << 31 {
        return None;
    }
    checkpoint.checked_add_signed(i64::from(distance as i32))
}

/// Converts a connection offset back to a wire sequence number, wrapping naturally across multiple cycles.
pub fn wrap(origin: u32, offset: u64) -> u32 {
    origin.wrapping_add(offset as u32)
}
