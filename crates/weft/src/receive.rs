//! On-demand receive buffer with bounded out-of-order reassembly. Overlapping bytes retain the first-received data.

use std::{
    collections::{BTreeMap, VecDeque},
    time::Duration,
};

use bytes::Bytes;

use crate::{send::CapacityWindow, sequence};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveError {
    InvalidCapacity,
    OutsideWindow,
    TooManyGaps,
    AfterFin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// Bytes by which the contiguous ACK point advanced, including the 1 sequence number consumed by FIN.
    pub advanced: u64,
    /// Whether the incoming segment contained already-received data.
    pub duplicate: bool,
    pub finished: bool,
}

/// `origin` should be the peer's ISN + 1. The receive window bounds logical capacity without pre-allocating large buffers.
#[derive(Debug)]
pub struct ReceiveBuffer {
    origin: u32,
    capacity: usize,
    max_gaps: usize,
    next: u64,
    ready: VecDeque<u8>,
    window: CapacityWindow,
    gaps: BTreeMap<u64, Bytes>,
    pending_fin: Option<u64>,
    finished: bool,
    recent: Option<u64>,
}

impl ReceiveBuffer {
    pub fn new(origin: u32, capacity: usize, max_gaps: usize) -> Result<Self, ReceiveError> {
        if capacity == 0 || capacity >= (1 << 30) || max_gaps == 0 {
            return Err(ReceiveError::InvalidCapacity);
        }
        Ok(Self {
            origin,
            capacity,
            max_gaps,
            next: 0,
            ready: VecDeque::new(),
            window: CapacityWindow::default(),
            gaps: BTreeMap::new(),
            pending_fin: None,
            finished: false,
            recent: None,
        })
    }

    pub fn ack(&self) -> u32 {
        sequence::wrap(self.origin, self.next)
    }

    /// Out-of-order bytes already reside within this window and must not be subtracted from the right edge again, or gap-filling segments would be rejected.
    pub fn window(&self) -> usize {
        if self.finished {
            0
        } else {
            self.capacity - self.ready.len()
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.ready.len() + self.gaps.values().map(Bytes::len).sum::<usize>()
    }

    pub fn readable_len(&self) -> usize {
        self.ready.len()
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn read(&mut self, output: &mut [u8]) -> usize {
        let n = output.len().min(self.ready.len());
        let (first, second) = self.ready.as_slices();
        let first_len = n.min(first.len());
        output[..first_len].copy_from_slice(&first[..first_len]);
        output[first_len..n].copy_from_slice(&second[..n - first_len]);
        self.ready.drain(..n);
        if self.finished && self.ready.is_empty() && self.ready.capacity() > 0 {
            self.ready = VecDeque::new();
        }
        n
    }

    /// Shrinks readable buffer capacity on a time window; called by the connection upon receiving data.
    pub(crate) fn trim_capacity(&mut self, now: Duration) {
        self.window.trim(&mut self.ready, now);
    }

    /// Releases all readable buffer capacity when idle; leaves it unchanged if data remains.
    pub(crate) fn release_idle_capacity(&mut self) {
        if self.ready.is_empty() {
            self.ready = VecDeque::new();
        }
    }

    /// The first SACK block covers the most recently received out-of-order segment; remaining blocks follow in descending sequence order.
    pub fn sack_ranges(&self) -> [Option<(u32, u32)>; 3] {
        let recent = self.recent.and_then(|position| {
            self.gaps
                .range(..=position)
                .next_back()
                .filter(|(start, data)| position < **start + data.len() as u64)
                .map(|(&start, data)| (start, start + data.len() as u64))
        });
        let others = self
            .gaps
            .iter()
            .rev()
            .map(|(&start, data)| (start, start + data.len() as u64))
            .filter(|&range| Some(range) != recent);
        let mut result = [None; 3];
        for (dst, (start, end)) in result.iter_mut().zip(recent.into_iter().chain(others)) {
            *dst = Some((
                sequence::wrap(self.origin, start),
                sequence::wrap(self.origin, end),
            ));
        }
        result
    }

    /// Matches the number of blocks returned by `sack_ranges`: one per out-of-order interval, up to three.
    pub fn sack_count(&self) -> usize {
        self.gaps.len().min(3)
    }

    pub fn insert(&mut self, seq: u32, data: &[u8], fin: bool) -> Result<Received, ReceiveError> {
        if self.finished {
            return Err(ReceiveError::AfterFin);
        }
        let original_start = match sequence::unwrap(seq, self.origin, self.next) {
            Some(position) => position,
            None => {
                // A segment may straddle origin; an old prefix must not cause in-window new bytes to be dropped too.
                let distance = seq.wrapping_sub(self.ack()) as i32;
                if distance == i32::MIN {
                    return Err(ReceiveError::OutsideWindow);
                }
                let position = i128::from(self.next) + i128::from(distance);
                if position >= 0 {
                    return Err(ReceiveError::OutsideWindow);
                }
                let trim = usize::try_from(-position).map_err(|_| ReceiveError::OutsideWindow)?;
                if trim > data.len() {
                    return Ok(Received {
                        advanced: 0,
                        duplicate: true,
                        finished: false,
                    });
                }
                let mut received = self.insert(self.origin, &data[trim..], fin)?;
                received.duplicate = true;
                return Ok(received);
            }
        };
        let original_end = original_start
            .checked_add(data.len() as u64)
            .ok_or(ReceiveError::OutsideWindow)?;
        let right = self.next + self.window() as u64;
        if original_start > right || (original_start == right && (!data.is_empty() || fin)) {
            return Err(ReceiveError::OutsideWindow);
        }
        if original_end < self.next {
            // Already-acknowledged data elicits a current ACK from the caller without mutating the buffer.
            return Ok(Received {
                advanced: 0,
                duplicate: true,
                finished: false,
            });
        }
        let start = original_start.max(self.next);
        let end = original_end
            .min(right)
            .min(self.pending_fin.unwrap_or(u64::MAX));
        let old_next = self.next;
        // Fast path for contiguous in-order input: skip gap table lookups and temporary interval merging.
        if start == self.next && self.gaps.is_empty() {
            let offset = (start - original_start) as usize;
            self.ready
                .extend(&data[offset..offset + (end - start) as usize]);
            if fin
                && original_end >= self.next
                && original_end < right
                && self.pending_fin.is_none()
            {
                self.pending_fin = Some(original_end);
            }
            self.next = end;
            if self.pending_fin == Some(self.next) {
                self.next += 1;
                self.finished = true;
            }
            self.window.grown(&self.ready);
            return Ok(Received {
                advanced: self.next - old_next,
                duplicate: end - start < data.len() as u64,
                finished: self.finished,
            });
        }
        let mut holes = Vec::new();
        let mut cursor = start;
        for (&position, bytes) in self.gaps.range(..end) {
            let tail = position + bytes.len() as u64;
            if tail <= cursor {
                continue;
            }
            if position > cursor {
                holes.push((cursor, position.min(end)));
            }
            cursor = cursor.max(tail).min(end);
            if cursor == end {
                break;
            }
        }
        if cursor < end {
            holes.push((cursor, end));
        }

        // Check final interval count before allocating payload. Adjacent segments merge, and contiguous data does not consume gap quota.
        let mut intervals: Vec<(u64, u64)> = self
            .gaps
            .iter()
            .map(|(&s, b)| (s, s + b.len() as u64))
            .chain(holes.iter().copied())
            .collect();
        intervals.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (s, e) in intervals {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        let gap_count =
            merged.len() - usize::from(merged.first().is_some_and(|r| r.0 == self.next));
        if gap_count > self.max_gaps {
            return Err(ReceiveError::TooManyGaps);
        }
        let duplicate = holes.iter().map(|(s, e)| e - s).sum::<u64>() < data.len() as u64;
        for (s, e) in holes {
            let offset = (s - original_start) as usize;
            self.gaps.insert(
                s,
                Bytes::copy_from_slice(&data[offset..offset + (e - s) as usize]),
            );
        }
        if start < end {
            self.recent = Some(start);
        }
        // Accept FIN only when FIN itself lies within the window; a FIN with truncated payload waits for retransmission.
        if fin && original_end >= self.next && original_end < right && self.pending_fin.is_none() {
            self.pending_fin = Some(original_end);
            self.gaps.retain(|&s, _| s < original_end);
            if let Some((&s, bytes)) = self.gaps.last_key_value()
                && s + bytes.len() as u64 > original_end
            {
                let trimmed = bytes.slice(..(original_end - s) as usize);
                self.gaps.insert(s, trimmed);
            }
        }
        // Drain contiguous data first, then coalesce remaining gaps to bound metadata overhead and SACK block count.
        while let Some(bytes) = self.gaps.remove(&self.next) {
            self.next += bytes.len() as u64;
            self.ready.extend(bytes.as_ref());
        }
        let old = std::mem::take(&mut self.gaps);
        for (s, bytes) in old {
            if let Some((&previous, data)) = self.gaps.last_key_value()
                && previous + data.len() as u64 == s
            {
                let mut joined = Vec::with_capacity(data.len() + bytes.len());
                joined.extend_from_slice(data);
                joined.extend_from_slice(&bytes);
                self.gaps.insert(previous, Bytes::from(joined));
            } else {
                self.gaps.insert(s, bytes);
            }
        }
        if self.pending_fin == Some(self.next) {
            self.next += 1;
            self.finished = true;
        }
        self.window.grown(&self.ready);
        Ok(Received {
            advanced: self.next - old_next,
            duplicate,
            finished: self.finished,
        })
    }
}
