use std::{collections::VecDeque, ops::Range};

use bytes::{Buf, Bytes};

use crate::{VarInt, range_set::RangeSet};

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "send_buffer_bench.rs"]
mod bench;

/// Buffer of outgoing retransmittable stream data
#[derive(Default, Debug)]
pub(super) struct SendBuffer {
    /// Data queued by the application but not yet acknowledged. May or may not have been sent.
    unacked_segments: VecDeque<Bytes>,
    /// Total size of `unacked_segments`
    unacked_len: usize,
    /// Acknowledged bytes removed from the first segment's view but still held by its allocation
    front_trimmed: usize,
    /// The first offset that hasn't been written by the application, i.e. the offset past the end of `unacked`
    offset: u64,
    /// The first offset that hasn't been sent
    ///
    /// Always lies in (offset - unacked.len())..offset
    unsent: u64,
    /// Acknowledged ranges which couldn't be discarded yet as they don't include the earliest
    /// offset in `unacked`
    // TODO: Recover storage from these by compacting (#700)
    acks: RangeSet,
    /// Previously transmitted ranges deemed lost
    retransmits: RangeSet,
}

impl SendBuffer {
    /// Construct an empty buffer at the initial offset
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Append application data to the end of the stream
    pub(super) fn write(&mut self, data: Bytes) {
        self.unacked_len += data.len();
        self.offset += data.len() as u64;
        self.unacked_segments.push_back(data);
    }

    /// Discard a range of acknowledged stream data
    pub(super) fn ack(&mut self, mut range: Range<u64>) {
        // Clamp the range to data which is still tracked
        let base_offset = self.offset - self.unacked_len as u64;
        range.start = base_offset.max(range.start);
        range.end = base_offset.max(range.end);

        // PTO can copy in-flight STREAM data without declaring the original
        // lost. An ACK for either copy cancels any queued retransmission.
        if !self.retransmits.is_empty() {
            self.retransmits.remove(range.clone());
        }
        self.acks.insert(range);

        while self.acks.min() == Some(self.offset - self.unacked_len as u64) {
            let prefix = self.acks.pop_min().unwrap();
            let mut to_advance = (prefix.end - prefix.start) as usize;

            self.unacked_len -= to_advance;
            while to_advance > 0 {
                let front = self
                    .unacked_segments
                    .front_mut()
                    .expect("Expected buffered data");

                if front.len() <= to_advance {
                    to_advance -= front.len();
                    self.unacked_segments.pop_front();
                    self.front_trimmed = 0;

                    if self.unacked_segments.len() * 4 < self.unacked_segments.capacity() {
                        self.unacked_segments.shrink_to_fit();
                    }
                } else {
                    front.advance(to_advance);
                    self.front_trimmed += to_advance;
                    to_advance = 0;
                }
            }
        }
    }

    /// Compute the next range to transmit on this stream and update state to account for that
    /// transmission.
    ///
    /// `max_len` here includes the space which is available to transmit the
    /// offset and length of the data to send. The caller has to guarantee that
    /// there is at least enough space available to write maximum-sized metadata
    /// (8 byte offset + 8 byte length).
    ///
    /// The method returns a tuple:
    /// - The first return value indicates the range of data to send
    /// - The second return value indicates whether the length needs to be encoded
    ///   in the STREAM frames metadata (`true`), or whether it can be omitted
    ///   since the selected range will fill the whole packet.
    /// - The third return value is the number of PADDING bytes to write
    ///   **before** a lengthless STREAM frame, when the entire range fits
    ///   but its explicit LEN field does not.
    pub(super) fn poll_transmit(&mut self, max_len: usize) -> (Range<u64>, bool, usize) {
        debug_assert!(max_len >= 8 + 8);

        if let Some(range) = self.retransmits.pop_min() {
            let end = range.end;
            let result = Self::fit_range(range, max_len);
            if result.0.end != end {
                self.retransmits.insert(result.0.end..end);
            }
            return result;
        }

        let result = Self::fit_range(self.unsent..self.offset, max_len);
        self.unsent = result.0.end;
        result
    }

    /// Pack a contiguous range against the actual QUIC varint widths.
    /// Never split it merely to reserve a worst-case LEN field.
    fn fit_range(range: Range<u64>, mut max_len: usize) -> (Range<u64>, bool, usize) {
        if range.start != 0 {
            max_len -= VarInt::size(unsafe { VarInt::from_u64_unchecked(range.start) });
        }
        let remaining = range.end - range.start;
        if remaining >= max_len as u64 {
            // Fill the remaining packet without a LEN field. This is also
            // the common, full-sized bulk data path.
            return (range.start..range.start + max_len as u64, false, 0);
        }

        // The conversion is safe even on 32-bit targets: remaining is
        // strictly smaller than the available usize packet capacity.
        let gap = max_len - remaining as usize;
        let len_size = VarInt::size(unsafe { VarInt::from_u64_unchecked(remaining) });
        if gap >= len_size {
            return (range, true, 0);
        }
        // The stream itself fits. Spend the tiny gap on padding *before*
        // a lengthless final frame rather than creating a second fragment.
        (range, false, gap)
    }

    /// Returns data which is associated with a range
    ///
    /// This function can return a subset of the range, if the data is stored
    /// in noncontiguous fashion in the send buffer. In this case callers
    /// should call the function again with an incremented start offset to
    /// retrieve more data.
    pub(super) fn get(&self, offsets: Range<u64>) -> &[u8] {
        let base_offset = self.offset - self.unacked_len as u64;

        let mut segment_offset = base_offset;
        for segment in self.unacked_segments.iter() {
            if offsets.start >= segment_offset
                && offsets.start < segment_offset + segment.len() as u64
            {
                let start = (offsets.start - segment_offset) as usize;
                let end = (offsets.end - segment_offset) as usize;

                return &segment[start..end.min(segment.len())];
            }
            segment_offset += segment.len() as u64;
        }

        &[]
    }

    /// Release abandoned data while preserving the final offset for RESET_STREAM
    pub(super) fn discard(&mut self) {
        *self = Self {
            offset: self.offset,
            unsent: self.offset,
            ..Self::default()
        };
    }

    /// Queue a range of sent but unacknowledged data to be retransmitted
    pub(super) fn retransmit(&mut self, range: Range<u64>) {
        debug_assert!(range.end <= self.unsent, "unsent data can't be lost");
        // A packet can be declared lost after another copy of its STREAM data
        // was acknowledged. Never requeue discarded prefixes or noncontiguous
        // acknowledged ranges.
        let base = self.offset - self.unacked_len as u64;
        let mut start = range.start.max(base);
        if start >= range.end {
            return;
        }
        for acked in self.acks.intersections(start..range.end) {
            if start < acked.start {
                self.retransmits.insert(start..acked.start);
            }
            start = acked.end;
        }
        if start < range.end {
            self.retransmits.insert(start..range.end);
        }
    }

    pub(super) fn retransmit_all_for_0rtt(&mut self) {
        debug_assert_eq!(self.offset, self.unacked_len as u64);
        self.unsent = 0;
    }

    /// Cancel the unsent part of a speculative, one-packet PTO copy. Keep
    /// the bytes buffered: none of them have been acknowledged by this operation.
    pub(super) fn cancel_retransmit(&mut self, range: Range<u64>) {
        if !self.retransmits.is_empty() {
            self.retransmits.remove(range);
        }
    }

    /// First stream offset unwritten by the application, i.e. the offset that the next write will
    /// begin at
    pub(super) fn offset(&self) -> u64 {
        self.offset
    }

    /// Whether all sent data has been acknowledged
    pub(super) fn is_fully_acked(&self) -> bool {
        self.unacked_len == 0
    }

    /// Whether there's data to send
    ///
    /// There may be sent unacknowledged data even when this is false.
    pub(super) fn has_unsent_data(&self) -> bool {
        self.unsent != self.offset || !self.retransmits.is_empty()
    }

    /// Bytes written by the application but not yet transmitted for the first time
    pub(super) fn unsent_len(&self) -> u64 {
        self.offset - self.unsent
    }

    /// Bytes still retained from application writes, including acknowledged data
    pub(super) fn buffered(&self) -> u64 {
        (self.unacked_len + self.front_trimmed) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_packing_does_not_split_encodable_range() {
        for capacity in [1294, 1295] {
            let mut buf = SendBuffer::new();
            buf.write(Bytes::from_static(&[42; 1293]));
            let expected = (0..1293, capacity == 1295, usize::from(capacity == 1294));
            assert_eq!(buf.poll_transmit(capacity), expected);
            assert!(!buf.has_unsent_data());
            buf.retransmit(0..1293);
            assert_eq!(buf.poll_transmit(capacity), expected);
            assert!(!buf.has_unsent_data());
        }
    }

    #[test]
    fn stream_packing_respects_actual_varint_boundaries() {
        // Include every offset/length width transition, even widths larger
        // than a real UDP-sized frame, without allocating those buffers.
        let boundaries = [0, 1, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30];
        for offset in boundaries {
            let off_size = if offset == 0 {
                0
            } else {
                VarInt::from_u64(offset).unwrap().size()
            };
            for length in boundaries {
                let len_size = VarInt::from_u64(length).unwrap().size();
                for gap in 0..=8 {
                    let capacity = off_size + length as usize + gap;
                    if capacity < 16 {
                        continue;
                    }
                    let range = offset..offset + length;
                    let (selected, encode_len, padding) =
                        SendBuffer::fit_range(range.clone(), capacity);
                    assert_eq!(selected, range);
                    assert_eq!(encode_len, gap >= len_size);
                    if encode_len {
                        assert_eq!(padding, 0);
                        assert!(off_size + length as usize + len_size <= capacity);
                    } else {
                        assert_eq!(padding, gap);
                        assert_eq!(off_size + length as usize + padding, capacity);
                    }
                }
            }
            let (selected, encode_len, padding) =
                SendBuffer::fit_range(offset..offset + 20, off_size + 16);
            assert_eq!(selected, offset..offset + 16);
            assert!(!encode_len);
            assert_eq!(padding, 0);
        }
    }

    #[test]
    fn fragment_with_length() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        buf.write(MSG.into());
        // 0-byte offset, 13-byte data and a one-byte LEN fit in 19 bytes.
        assert_eq!(buf.poll_transmit(19), (0..MSG.len() as u64, true, 0));
        assert!(!buf.has_unsent_data());
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true, 0)
        );
    }

    #[test]
    fn fragment_without_length() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with some extra data!";
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => can be filled by 34 bytes payload
        assert_eq!(buf.poll_transmit(19), (0..19, false, 0));
        assert_eq!(
            buf.poll_transmit(MSG.len() - 19 + 1),
            (19..MSG.len() as u64, false, 0)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true, 0)
        );
    }

    #[test]
    fn reserves_encoded_offset() {
        let mut buf = SendBuffer::new();

        // Pretend we have more than 1 GB of data in the buffer
        let chunk: Bytes = Bytes::from_static(&[0; 1024 * 1024]);
        for _ in 0..1025 {
            buf.write(chunk.clone());
        }

        const SIZE1: u64 = 64;
        const SIZE2: u64 = 16 * 1024;
        const SIZE3: u64 = 1024 * 1024 * 1024;

        // Offset 0 requires no space
        assert_eq!(buf.poll_transmit(16), (0..16, false, 0));
        buf.retransmit(0..16);
        assert_eq!(buf.poll_transmit(16), (0..16, false, 0));
        let mut transmitted = 16u64;

        // Offset 16 requires 1 byte
        assert_eq!(
            buf.poll_transmit((SIZE1 - transmitted + 1) as usize),
            (transmitted..SIZE1, false, 0)
        );
        buf.retransmit(transmitted..SIZE1);
        assert_eq!(
            buf.poll_transmit((SIZE1 - transmitted + 1) as usize),
            (transmitted..SIZE1, false, 0)
        );
        transmitted = SIZE1;

        // Offset 64 requires 2 bytes
        assert_eq!(
            buf.poll_transmit((SIZE2 - transmitted + 2) as usize),
            (transmitted..SIZE2, false, 0)
        );
        buf.retransmit(transmitted..SIZE2);
        assert_eq!(
            buf.poll_transmit((SIZE2 - transmitted + 2) as usize),
            (transmitted..SIZE2, false, 0)
        );
        transmitted = SIZE2;

        // Offset 16384 requires requires 4 bytes
        assert_eq!(
            buf.poll_transmit((SIZE3 - transmitted + 4) as usize),
            (transmitted..SIZE3, false, 0)
        );
        buf.retransmit(transmitted..SIZE3);
        assert_eq!(
            buf.poll_transmit((SIZE3 - transmitted + 4) as usize),
            (transmitted..SIZE3, false, 0)
        );
        transmitted = SIZE3;

        // Offset 1GB requires 8 bytes
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false, 0)
        );
        buf.retransmit(transmitted..transmitted + chunk.len() as u64);
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false, 0)
        );
    }

    #[test]
    fn multiple_segments() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        const MSG_LEN: u64 = MSG.len() as u64;

        const SEG1: &[u8] = b"He";
        buf.write(SEG1.into());
        const SEG2: &[u8] = b"llo,";
        buf.write(SEG2.into());
        const SEG3: &[u8] = b" w";
        buf.write(SEG3.into());
        const SEG4: &[u8] = b"o";
        buf.write(SEG4.into());
        const SEG5: &[u8] = b"rld!";
        buf.write(SEG5.into());

        assert_eq!(aggregate_unacked(&buf), MSG);

        assert_eq!(buf.poll_transmit(16), (0..MSG_LEN, true, 0));
        assert_eq!(buf.get(0..5), SEG1);
        assert_eq!(buf.get(2..8), SEG2);
        assert_eq!(buf.get(6..8), SEG3);

        assert_eq!(buf.get(8..MSG_LEN), SEG4);
        assert_eq!(buf.get(9..MSG_LEN), SEG5);

        assert_eq!(buf.poll_transmit(42), (MSG_LEN..MSG_LEN, true, 0));

        // Now drain the segments
        buf.ack(0..1);
        assert_eq!(aggregate_unacked(&buf), &MSG[1..]);
        buf.ack(0..3);
        assert_eq!(aggregate_unacked(&buf), &MSG[3..]);
        buf.ack(3..5);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(7..9);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(4..7);
        assert_eq!(aggregate_unacked(&buf), &MSG[9..]);
        buf.ack(0..MSG_LEN);
        assert_eq!(aggregate_unacked(&buf), &[] as &[u8]);
    }

    #[test]
    fn retransmit() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with extra data and a tail!";
        buf.write(MSG.into());
        // Transmit two frames
        assert_eq!(buf.poll_transmit(16), (0..16, false, 0));
        assert_eq!(buf.poll_transmit(16), (16..31, false, 0));
        // Lose the first, but not the second
        buf.retransmit(0..16);
        // Ensure we only retransmit the lost frame, then continue sending fresh data
        assert_eq!(buf.poll_transmit(16), (0..16, false, 0));
        assert_eq!(buf.poll_transmit(16), (31..MSG.len() as u64, true, 0));
        // Lose the second frame
        buf.retransmit(16..31);
        assert_eq!(buf.poll_transmit(16), (16..31, false, 0));
    }

    #[test]
    fn copied_stream_ranges_are_cancelled_by_either_ack() {
        let mut buf = SendBuffer::new();
        buf.write(Bytes::from_static(&[42; 64]));
        assert_eq!(buf.poll_transmit(128).0, 0..64);
        // Queue a PTO copy before the original has been acknowledged.
        buf.retransmit(0..64);
        // Either copy may be acknowledged first. Both a prefix and a gap
        // must disappear from the pending range.
        buf.ack(0..20);
        buf.ack(30..40);
        assert_eq!(
            buf.retransmits.iter().collect::<Vec<_>>(),
            vec![20..30, 40..64]
        );
        // A late loss of the other packet may only requeue missing bytes.
        buf.retransmit(0..64);
        assert_eq!(
            buf.retransmits.iter().collect::<Vec<_>>(),
            vec![20..30, 40..64]
        );
        assert_eq!(buf.poll_transmit(128).0, 20..30);
        assert_eq!(buf.poll_transmit(128).0, 40..64);
        buf.ack(0..64);
        buf.retransmit(0..64);
        assert!(buf.retransmits.is_empty());
        assert!(buf.is_fully_acked());
        assert!(!buf.has_unsent_data());
    }

    #[test]
    fn ack() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..MSG.len() as u64, true, 0));
        buf.ack(0..8);
        assert_eq!(aggregate_unacked(&buf), &MSG[8..]);
    }

    #[test]
    fn reordered_ack() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with extra data and a tail!";
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..16, false, 0));
        assert_eq!(buf.poll_transmit(16), (16..31, false, 0));
        buf.ack(16..31);
        assert_eq!(aggregate_unacked(&buf), MSG);
        buf.ack(0..16);
        assert_eq!(aggregate_unacked(&buf), &MSG[31..]);
        assert!(buf.acks.is_empty());
    }

    fn aggregate_unacked(buf: &SendBuffer) -> Vec<u8> {
        let mut result = Vec::new();
        for segment in buf.unacked_segments.iter() {
            result.extend_from_slice(&segment[..]);
        }
        result
    }
}
