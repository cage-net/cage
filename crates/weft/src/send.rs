//! Send buffer, SACK scoreboard, and retransmission timing. Only cumulative ACKs release data; SACK only guides retransmission selection.

use std::{collections::VecDeque, time::Duration};

use bytes::Bytes;

use crate::{rack::Rack, sequence};

const INITIAL_RTO: Duration = Duration::from_secs(1);
const MIN_RTO: Duration = Duration::from_secs(1);
const MAX_RTO: Duration = Duration::from_secs(60);
const MAX_SACK_BLOCKS: usize = 128;
const MAX_FLIGHTS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    InvalidCapacity,
    InvalidAck,
    ClockWentBackwards,
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn capacity_shrinks_only_after_a_time_window_of_low_occupancy() {
        let ms = Duration::from_millis;
        let mut data = VecDeque::new();
        let mut window = CapacityWindow::default();
        window.trim(&mut data, ms(0));
        data.extend(std::iter::repeat_n(0, 100_000));
        window.grown(&data);
        let peak_capacity = data.capacity();
        // High occupancy occurred during the window; do not shrink at expiry even if currently empty.
        data.clear();
        window.trim(&mut data, ms(1000));
        assert_eq!(data.capacity(), peak_capacity);
        // Only small bursts in the new window; drained bytes exceed capacity, but do not shrink before the window completes.
        for t in 1001..2000 {
            data.extend([0; 1000]);
            window.grown(&data);
            data.clear();
            window.trim(&mut data, ms(t));
        }
        assert_eq!(data.capacity(), peak_capacity);
        // Low occupancy throughout the entire window; shrink to roughly twice the recent peak.
        window.trim(&mut data, ms(2000));
        assert!(data.capacity() < 8192);
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::*;
    #[test]
    fn pto_falls_back_to_existing_segment_when_new_flight_has_no_metadata_credit() {
        let mut tx = SendBuffer::new(0, 128).unwrap();
        tx.record_rtt(Duration::from_millis(100));
        tx.set_metadata_limit(1);
        tx.write(b"abcdefgh");
        tx.transmit(Duration::ZERO, 4).unwrap().unwrap();
        assert_eq!(tx.metadata_records(), 1);
        let probe = tx.probe(Duration::from_millis(400), 4, 4).unwrap().unwrap();
        assert!(probe.retransmission);
        assert_eq!(probe.sequence, 0);
        assert_eq!(probe.payload.as_ref(), b"abcd");
        assert_eq!(tx.metadata_records(), 1);
        tx.acknowledge(Duration::from_millis(500), 4, &[None; 3])
            .unwrap();
        assert_eq!(tx.metadata_records(), 0);
        tx.set_metadata_limit(1);
        assert_eq!(
            tx.transmit(Duration::from_millis(500), 4)
                .unwrap()
                .unwrap()
                .payload
                .as_ref(),
            b"efgh"
        );
    }
}

#[cfg(test)]
mod flight_tests {
    use super::*;

    #[test]
    fn merged_flights_keep_segment_boundaries_for_feedback_and_partial_ack() {
        let mut tx = SendBuffer::new(0, 1 << 16).unwrap();
        tx.write(&[0; 10_000]);
        let send = |tx: &mut SendBuffer, now| {
            let span = tx.transmit_span(now, 1000).unwrap().unwrap();
            tx.record_wire_len(tx.span_sequence(&span), 1052);
        };
        for _ in 0..3 {
            send(&mut tx, Duration::ZERO);
        }
        assert_eq!(tx.flights.len(), 1);
        for seq in [0, 1000, 2000] {
            assert_eq!(tx.flight_len(seq), Some(1000));
            assert_eq!(tx.flight_wire_len(seq), Some(1052));
        }
        assert_eq!(tx.flight_len(500), None);
        // Segments with different transmit timestamps are not coalesced.
        send(&mut tx, Duration::from_millis(1));
        assert_eq!(tx.flights.len(), 2);
        // Partial intra-segment ACK: the remainder becomes its own segment with unknown wire length; later segments stay intact.
        tx.acknowledge(Duration::from_millis(2), 1500, &[None; 3])
            .unwrap();
        assert_eq!(tx.flight_len(1500), Some(500));
        assert_eq!(tx.flight_wire_len(1500), None);
        assert_eq!(tx.flight_len(2000), Some(1000));
        assert_eq!(tx.flight_wire_len(2000), Some(1052));
        assert_eq!(tx.flight_len(3000), Some(1000));
        tx.acknowledge(Duration::from_millis(3), 4000, &[None; 3])
            .unwrap();
        assert!(tx.flights.is_empty());
    }
}

/// Time window for capacity shrink evaluation. When readers briefly lag, occupancy swings between empty and megabytes of backlog;
/// shrinking by bytes drained would churn every few milliseconds on high-speed flows, putting re-expansion page faults on the driver hot path.
/// Evaluating by time shrinks at most once per window while still reclaiming excess capacity from slow flows after about one window.
const CAPACITY_WINDOW: Duration = Duration::from_secs(1);

/// Shrinks a byte buffer based on recent peak occupancy: if occupancy stayed below a quarter of capacity for a full window,
/// shrink to twice the window peak. Idle connections are released separately at keepalive time.
#[derive(Debug, Default)]
pub(crate) struct CapacityWindow {
    peak: usize,
    start: Option<Duration>,
}

impl CapacityWindow {
    pub(crate) fn grown(&mut self, data: &VecDeque<u8>) {
        self.peak = self.peak.max(data.len());
    }

    pub(crate) fn trim(&mut self, data: &mut VecDeque<u8>, now: Duration) {
        let start = *self.start.get_or_insert(now);
        if now.saturating_sub(start) < CAPACITY_WINDOW {
            return;
        }
        if data.capacity() > 4096 && self.peak < data.capacity() / 4 {
            data.shrink_to((self.peak * 2).max(4096));
        }
        self.peak = data.len();
        self.start = Some(now);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmission {
    pub sequence: u32,
    pub payload: Bytes,
    pub retransmission: bool,
}

/// Pending transmit span. Payload remains in the send buffer; the caller must serialize it in the same poll turn
/// without processing ACKs or writing new data in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    start: u64,
    end: u64,
    pub(crate) retransmission: bool,
}

impl Span {
    pub(crate) fn len(&self) -> usize {
        (self.end - self.start) as usize
    }

    /// Sub-span starting at `offset` with length `len`.
    pub(crate) fn slice(&self, offset: usize, len: usize) -> Span {
        let start = self.start + offset as u64;
        Span {
            start,
            end: (start + len as u64).min(self.end),
            retransmission: self.retransmission,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Acknowledged {
    pub bytes: usize,
    /// Union of newly cumulatively ACKed and newly SACKed bytes; bytes promoted from SACK to cumulative ACK are not double-counted.
    pub delivered: usize,
    pub duplicate: bool,
    pub sack_progress: bool,
}

/// Transmit flight record. Consecutive new segments sent at the same timestamp with identical payload and wire lengths coalesce into one entry,
/// with segment boundaries at `start + k * segment`; `wire_len` is the per-segment wire length (0 if unknown).
#[derive(Debug)]
struct Flight {
    start: u64,
    end: u64,
    segment: u64,
    sent: Duration,
    retransmitted: bool,
    wire_len: u16,
}

impl Flight {
    /// Returns the segment length if `start` falls exactly on a segment boundary within this record.
    fn segment_at(&self, start: u64) -> Option<u64> {
        (start >= self.start
            && start < self.end
            && (start - self.start).is_multiple_of(self.segment))
        .then(|| self.segment.min(self.end - start))
    }
}

/// Timestamps are durations from an arbitrary fixed origin on the caller's clock.
///
/// This type does not perform congestion control or peer window checks. Callers must enforce send budgets before requesting the next segment.
#[derive(Debug)]
pub struct SendBuffer {
    metadata_limit: usize,
    metadata_blocked: bool,
    origin: u32,
    capacity: usize,
    data: VecDeque<u8>,
    window: CapacityWindow,
    acked: u64,
    sent: u64,
    flights: VecDeque<Flight>,
    sacks: Vec<(u64, u64)>,
    duplicate_acks: u32,
    recovery_cursor: u64,
    recovery_end: Option<u64>,
    recovery_initial: bool,
    rescue_rxt: Option<u64>,
    rescue_segment: Option<(u64, u64)>,
    last_clock: Duration,
    timer: Option<Duration>,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    probe_armed: Option<Duration>,
    probe: Option<(u64, u64, bool)>,
    rtt_since_probe: bool,
    rto_recovery: Option<u64>,
    rack: Rack,
    pmtu_repair: Option<(u64, u64, u64)>,
}

impl SendBuffer {
    pub fn new(origin: u32, capacity: usize) -> Result<Self, SendError> {
        if capacity == 0 || capacity >= 1 << 30 {
            return Err(SendError::InvalidCapacity);
        }
        Ok(Self {
            metadata_limit: MAX_FLIGHTS * 2 + MAX_SACK_BLOCKS,
            metadata_blocked: false,
            origin,
            capacity,
            data: VecDeque::new(),
            window: CapacityWindow::default(),
            acked: 0,
            sent: 0,
            flights: VecDeque::new(),
            sacks: Vec::new(),
            duplicate_acks: 0,
            recovery_cursor: 0,
            recovery_end: None,
            recovery_initial: false,
            rescue_rxt: None,
            rescue_segment: None,
            last_clock: Duration::ZERO,
            timer: None,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: INITIAL_RTO,
            probe_armed: None,
            probe: None,
            rtt_since_probe: false,
            rto_recovery: None,
            rack: Rack::default(),
            pmtu_repair: None,
        })
    }

    pub fn write(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.capacity - self.data.len());
        self.data.extend(&data[..n]);
        self.window.grown(&self.data);
        n
    }

    /// Releases all buffer capacity when idle; leaves it unchanged if data remains.
    pub(crate) fn release_idle_capacity(&mut self) {
        if self.data.is_empty() {
            self.data = VecDeque::new();
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.data.len()
    }

    pub(crate) fn discard(&mut self) {
        self.data = VecDeque::new();
        self.flights = VecDeque::new();
        self.sacks = Vec::new();
        self.acked = self.sent;
        self.rack = Rack::default();
        self.pmtu_repair = None;
        self.timer = None;
        self.recovery_end = None;
        self.recovery_initial = false;
        self.rto_recovery = None;
        self.rescue_rxt = None;
        self.rescue_segment = None;
        self.reset_probe();
        self.metadata_blocked = false;
    }

    pub fn metadata_records(&self) -> usize {
        self.flights.len() + self.rack.metadata_records() + self.sacks.len()
    }
    pub(crate) fn set_metadata_limit(&mut self, limit: usize) {
        self.metadata_limit = limit;
        self.metadata_blocked = false;
        self.rack
            .set_limit(limit.saturating_sub(self.flights.len() + self.sacks.len()));
    }
    pub(crate) fn metadata_blocked(&self) -> bool {
        self.metadata_blocked
    }

    fn bound_metadata(&mut self) {
        if self.metadata_records() > self.metadata_limit {
            self.rack.discard_tracking();
        }
        self.sacks.truncate(
            self.metadata_limit
                .saturating_sub(self.flights.len() + self.rack.metadata_records()),
        );
    }

    pub fn available(&self) -> usize {
        self.capacity - self.data.len()
    }

    pub fn bytes_in_flight(&self) -> usize {
        (self.sent - self.acked) as usize
    }

    pub fn unsent_len(&self) -> usize {
        self.data.len() - self.bytes_in_flight()
    }

    pub fn next_sequence(&self) -> u32 {
        sequence::wrap(self.origin, self.sent)
    }

    pub fn oldest_sequence(&self) -> u32 {
        sequence::wrap(self.origin, self.acked)
    }

    pub fn retransmission_timeout(&self) -> Duration {
        self.rto
    }

    pub fn deadline(&self) -> Option<Duration> {
        self.timer
    }

    pub fn smoothed_rtt(&self) -> Option<Duration> {
        self.srtt
    }

    pub(crate) fn record_rtt(&mut self, sample: Duration) {
        self.rack.seed_rtt(sample);
        self.update_rtt(sample.max(Duration::from_micros(1)));
        self.rtt_since_probe = true;
    }

    /// PTO shares the driver's deadline index with RTO; TLP is not armed during SACK, fast recovery, or RTO recovery.
    pub fn probe_deadline(&self, mss: usize) -> Option<Duration> {
        if mss == 0
            || !self.rtt_since_probe
            || self.probe.is_some()
            || self.in_recovery()
            || self.rto_recovery.is_some()
            || !self.sacks.is_empty()
            || self.sent == self.acked
        {
            return None;
        }
        let delay = (self.srtt? * 2
            + if self.bytes_in_flight() <= mss {
                Duration::from_millis(200)
            } else {
                Duration::ZERO
            })
        .max(Duration::from_millis(10));
        Some((self.probe_armed? + delay).min(self.timer?))
    }

    /// Each PTO sends at most one segment: new data if a full segment fits in the peer window, otherwise retransmits the highest-sequence segment.
    /// After probing, only RTO remains armed, and no further probe is sent until a fresh unambiguous RTT sample arrives.
    pub fn probe(
        &mut self,
        now: Duration,
        mss: usize,
        window: usize,
    ) -> Result<Option<Transmission>, SendError> {
        Ok(self
            .probe_span(now, mss, window)?
            .map(|span| self.payload(span)))
    }

    pub(crate) fn probe_span(
        &mut self,
        now: Duration,
        mss: usize,
        window: usize,
    ) -> Result<Option<Span>, SendError> {
        self.clock(now)?;
        if self.timer.is_some_and(|at| now >= at)
            || !self.probe_deadline(mss).is_some_and(|at| now >= at)
        {
            return Ok(None);
        }
        let n = self.unsent_len().min(mss);
        let fresh = if n > 0 && n <= window {
            self.transmit_span(now, n)?
        } else {
            None
        };
        let span = if let Some(fresh) = fresh {
            fresh
        } else {
            let last = self.flights.back().unwrap();
            let start = last
                .start
                .max(self.acked)
                .max(self.sent.saturating_sub(mss as u64));
            for flight in &mut self.flights {
                if flight.end > start {
                    flight.retransmitted = true;
                }
            }
            self.rack.transmit(start, self.sent, now, true);
            Span {
                start,
                end: self.sent,
                retransmission: true,
            }
        };
        self.probe = Some((span.start, span.end, span.retransmission));
        self.probe_armed = None;
        self.rtt_since_probe = false;
        self.timer = Some(now + self.rto);
        Ok(Some(span))
    }

    /// RFC 8985 §7.4.2: retain the first cumulative ACK equal to the probe end and wait for DSACK, a duplicate ACK,
    /// or a subsequent ACK advancing past the end. Returns true when a congestion response is required.
    pub fn process_probe_ack(
        &mut self,
        ack: u32,
        duplicate: bool,
        sacks: &[Option<(u32, u32)>; 3],
    ) -> bool {
        let Some((start, end, retransmitted)) = self.probe else {
            return false;
        };
        let Some(cumulative) = sequence::unwrap(ack, self.origin, self.acked) else {
            return false;
        };
        if cumulative < end || cumulative > self.sent + 1 {
            return false;
        }
        let dsack = sacks
            .first()
            .copied()
            .flatten()
            .is_some_and(|(left, right)| {
                let Some(left) = sequence::unwrap(left, self.origin, cumulative) else {
                    return false;
                };
                let Some(right) = sequence::unwrap(right, self.origin, cumulative) else {
                    return false;
                };
                left <= start && right >= end && right <= cumulative
            });
        let loss = retransmitted && !dsack && cumulative > end;
        if !retransmitted || dsack || loss || (duplicate && sacks.iter().all(Option::is_none)) {
            self.probe = None;
        }
        loss
    }

    fn reset_probe(&mut self) {
        self.probe = None;
        self.probe_armed = None;
    }

    pub fn in_recovery(&self) -> bool {
        self.recovery_end.is_some() || self.pmtu_repair.is_some()
    }

    /// Flight record containing a previously sent segment starting at `seq`.
    fn flight_at(&self, seq: u32) -> Option<(&Flight, u64)> {
        let start = sequence::unwrap(seq, self.origin, self.acked)?;
        if start < self.acked {
            return None;
        }
        let index = match self
            .flights
            .binary_search_by_key(&start, |flight| flight.start)
        {
            Ok(index) => index,
            Err(index) => index.checked_sub(1)?,
        };
        let flight = &self.flights[index];
        Some((flight, flight.segment_at(start)?))
    }

    pub(crate) fn flight_len(&self, seq: u32) -> Option<usize> {
        self.flight_at(seq).map(|(_, length)| length as usize)
    }

    pub(crate) fn flight_wire_len(&self, seq: u32) -> Option<usize> {
        let (flight, _) = self.flight_at(seq)?;
        (flight.wire_len != 0).then_some(usize::from(flight.wire_len))
    }

    /// Records the wire length of the just-sent segment and merges it with the previous same-time, same-length new-data record.
    pub(crate) fn record_wire_len(&mut self, seq: u32, length: usize) {
        let Some(start) = sequence::unwrap(seq, self.origin, self.acked) else {
            return;
        };
        let length = u16::try_from(length).unwrap_or(0);
        let Some(last) = self.flights.back_mut() else {
            return;
        };
        if last.start != start {
            // Retransmissions and probes reuse the original record; only single-segment records may record a wire length.
            if let Ok(index) = self
                .flights
                .binary_search_by_key(&start, |flight| flight.start)
                && self.flights[index].segment == self.flights[index].end - start
            {
                self.flights[index].wire_len = length;
            }
            return;
        }
        last.wire_len = length;
        let count = self.flights.len();
        if count >= 2 && length != 0 {
            let (previous, last) = (&self.flights[count - 2], &self.flights[count - 1]);
            if previous.end == last.start
                && previous.sent == last.sent
                && !previous.retransmitted
                && !last.retransmitted
                && previous.segment == last.segment
                && previous.wire_len == length
            {
                let end = last.end;
                self.flights.pop_back();
                self.flights.back_mut().unwrap().end = end;
            }
        }
    }

    pub(crate) fn resegment_timeout(&mut self, now: Duration) {
        self.rto = (self.rto * 2).min(MAX_RTO);
        self.timer = Some(now + self.rto);
    }

    /// PMTU feedback confirmed the original segment cannot be delivered; resend it under the new MSS without triggering a congestion response.
    pub(crate) fn resegment(&mut self, seq: u32, mss: usize) {
        let Some(start) = sequence::unwrap(seq, self.origin, self.acked) else {
            return;
        };
        let Some(segment_end) = self
            .flights
            .iter()
            .find_map(|flight| flight.segment_at(start).map(|length| start + length))
        else {
            return;
        };
        let (mut start, mut end) = self.pmtu_repair.map_or((start, segment_end), |(s, e, _)| {
            (s.min(start), e.max(segment_end))
        });
        for flight in &self.flights {
            if flight.segment > mss as u64 {
                start = start.min(flight.start);
                end = end.max(flight.end);
            }
        }
        self.pmtu_repair = Some((start, end, start.max(self.acked)));
        self.sacks.clear();
        self.recovery_end = None;
        self.recovery_initial = false;
        self.rto_recovery = None;
        self.rescue_rxt = None;
        self.rescue_segment = None;
        self.rack.discard_tracking();
        self.duplicate_acks = 0;
        self.reset_probe();
    }

    pub fn recovery_sending(&self) -> bool {
        self.in_recovery() || self.rto_recovery.is_some()
    }

    pub fn rack_deadline(&self) -> Option<Duration> {
        self.rack.deadline()
    }
    pub(crate) fn note_congestion(&mut self) {
        self.rack.note_congestion();
    }

    /// Returns whether recovery was newly entered and whether an unaddressed retransmission loss was detected; the caller applies congestion control accordingly.
    pub fn detect_time_loss(&mut self, now: Duration) -> Result<(bool, bool), SendError> {
        self.clock(now)?;
        let losses = self.rack.detect(
            now,
            self.srtt.unwrap_or(INITIAL_RTO),
            self.recovery_sending(),
        );
        let entered = losses.any && !self.recovery_sending();
        if entered {
            self.begin_recovery();
        }
        Ok((entered, losses.retransmission))
    }

    pub fn needs_initial_retransmission(&self) -> bool {
        self.in_recovery() && self.recovery_initial
    }

    fn begin_recovery(&mut self) {
        self.recovery_end = Some(self.sent);
        self.recovery_cursor = self.acked;
        self.recovery_initial = true;
        self.rescue_rxt = None;
        self.rescue_segment = None;
        self.reset_probe();
    }

    /// NextSeg (1)/(3): lowest un-SACKed hole; uses original SMSS rather than remaining send allowance to judge loss.
    fn sack_hole(
        &self,
        lower: u64,
        size: usize,
        smss: usize,
        lost_only: bool,
    ) -> Option<(u64, u64)> {
        let mut cursor = lower.max(self.acked);
        let mut higher_bytes: u64 = self.sacks.iter().map(|(s, e)| e - s).sum();
        for (index, &(start, end)) in self.sacks.iter().enumerate() {
            if start > cursor
                && (!lost_only
                    || self.sacks.len() - index >= 3
                    || higher_bytes > smss.saturating_mul(2) as u64)
            {
                return Some((cursor, start.min(cursor.saturating_add(size as u64))));
            }
            cursor = cursor.max(end);
            higher_bytes -= end - start;
        }
        None
    }

    /// RFC 6675 SetPipe: discounts SACKed and lost bytes only during fast recovery.
    /// Unlost originals and retransmitted copies must be counted separately rather than simply taking FlightSize minus SACK.
    pub fn pipe(&self, mss: usize) -> usize {
        if let Some((_, end, cursor)) = self.pmtu_repair {
            return self
                .bytes_in_flight()
                .saturating_sub(end.saturating_sub(cursor.max(self.acked)) as usize);
        }
        if !self.recovery_sending() || mss == 0 {
            return self.bytes_in_flight();
        }
        let mut pipe = 0u64;
        let mut cursor = self.sent;
        let mut blocks = 0;
        let mut bytes = 0u64;
        let mut account = |start: u64, end: u64, blocks: usize, bytes: u64| {
            if start >= end {
                return;
            }
            let lost = blocks >= 3 || bytes > mss.saturating_mul(2) as u64;
            if !lost {
                pipe += end - start - self.rack.lost_bytes(start, end, true);
            }
            let high = end.min(self.recovery_cursor).max(start);
            pipe += high - start - self.rack.lost_bytes(start, high, false);
        };
        for &(start, end) in self.sacks.iter().rev() {
            account(end, cursor, blocks, bytes);
            bytes += end - start;
            blocks += 1;
            cursor = start;
        }
        account(self.acked, cursor, blocks, bytes);
        if let Some((start, end)) = self.rescue_segment {
            let start = start.max(self.acked);
            let mut extra = end.saturating_sub(start);
            for &(s, e) in &self.sacks {
                extra = extra.saturating_sub(e.min(end).saturating_sub(s.max(start)));
            }
            pipe += extra.saturating_sub(self.rack.lost_bytes(start, end, false));
        }
        pipe as usize
    }

    /// RFC 6675 §4: SACK evidence of higher-sequence deliveries can declare a hole lost
    /// without requiring an unchanged cumulative ACK, empty payload, or unchanged receive window.
    pub fn detect_sack_loss(&mut self, mss: usize) -> bool {
        if mss == 0 || self.recovery_sending() {
            return false;
        }
        let mut hole = self.acked;
        let mut blocks = 0;
        let mut bytes = 0u64;
        for &(start, end) in &self.sacks {
            if start <= hole {
                hole = hole.max(end);
            } else {
                blocks += 1;
                bytes += end - start;
            }
        }
        if blocks >= 3 || bytes > mss.saturating_mul(2) as u64 {
            self.begin_recovery();
            true
        } else {
            false
        }
    }

    fn clock(&mut self, now: Duration) -> Result<(), SendError> {
        if now < self.last_clock {
            return Err(SendError::ClockWentBackwards);
        }
        self.last_clock = now;
        Ok(())
    }

    pub(crate) fn span_sequence(&self, span: &Span) -> u32 {
        sequence::wrap(self.origin, span.start)
    }

    /// Appends payload directly from the send buffer's two ring slices without an intermediate copy.
    pub(crate) fn write_span(&self, span: &Span, output: &mut Vec<u8>) {
        let (from, to) = (
            (span.start - self.acked) as usize,
            (span.end - self.acked) as usize,
        );
        let (first, second) = self.data.as_slices();
        output.extend_from_slice(&first[from.min(first.len())..to.min(first.len())]);
        output.extend_from_slice(
            &second[from.saturating_sub(first.len())..to.saturating_sub(first.len())],
        );
    }

    fn payload(&self, span: Span) -> Transmission {
        let mut bytes = Vec::with_capacity(span.len());
        self.write_span(&span, &mut bytes);
        Transmission {
            sequence: self.span_sequence(&span),
            payload: Bytes::from(bytes),
            retransmission: span.retransmission,
        }
    }

    pub fn transmit(
        &mut self,
        now: Duration,
        budget: usize,
    ) -> Result<Option<Transmission>, SendError> {
        Ok(self
            .transmit_span(now, budget)?
            .map(|span| self.payload(span)))
    }

    pub(crate) fn transmit_span(
        &mut self,
        now: Duration,
        budget: usize,
    ) -> Result<Option<Span>, SendError> {
        self.clock(now)?;
        let n = self.unsent_len().min(budget);
        if n == 0 || self.flights.len() >= MAX_FLIGHTS {
            return Ok(None);
        }
        if self.flights.len() >= self.metadata_limit {
            self.metadata_blocked = true;
            return Ok(None);
        }
        // A new Flight must have quota; RACK can be disabled under pressure and must not crowd out active budget.
        self.rack.set_limit(
            self.metadata_limit
                .saturating_sub(self.flights.len() + 1 + self.sacks.len()),
        );
        if self.metadata_records() + 1 > self.metadata_limit {
            self.metadata_blocked = true;
            return Ok(None);
        }
        let start = self.sent;
        self.sent += n as u64;
        self.flights.push_back(Flight {
            wire_len: 0,
            start,
            end: self.sent,
            segment: n as u64,
            sent: now,
            retransmitted: false,
        });
        if self.timer.is_none() {
            self.timer = Some(now + self.rto);
        }
        self.probe_armed = Some(now);
        self.rack.transmit(start, self.sent, now, false);
        Ok(Some(Span {
            start,
            end: self.sent,
            retransmission: false,
        }))
    }

    /// Appends `bytes` of full new segments immediately after `span` at the same timestamp, coalescing into the last flight record.
    /// Valid only when `span` is the latest new-data transmission and `bytes` is a multiple of the record's segment size.
    pub(crate) fn extend_span(&mut self, now: Duration, span: &mut Span, bytes: usize) -> bool {
        let unsent = self.unsent_len();
        let Some(last) = self.flights.back_mut() else {
            return false;
        };
        if span.retransmission
            || span.end != self.sent
            || last.end != self.sent
            || last.sent != now
            || last.retransmitted
            || bytes == 0
            || bytes > unsent
            || !(bytes as u64).is_multiple_of(last.segment)
        {
            return false;
        }
        let start = self.sent;
        self.sent += bytes as u64;
        last.end = self.sent;
        span.end = self.sent;
        self.rack.transmit_segments(start, self.sent, now);
        true
    }

    /// Processes an ACK and up to three wire SACK blocks. An invalid cumulative ACK must not mutate any state.
    /// SACK blocks are validated individually before merging so forged blocks cannot pollute the scoreboard.
    pub fn acknowledge(
        &mut self,
        now: Duration,
        ack: u32,
        sacks: &[Option<(u32, u32)>; 3],
    ) -> Result<Acknowledged, SendError> {
        self.acknowledge_eligible(now, ack, sacks, true)
    }

    /// Only pure ACKs carrying no data and no window change while unacknowledged data is in flight count as duplicate ACKs.
    pub fn acknowledge_eligible(
        &mut self,
        now: Duration,
        ack: u32,
        sacks: &[Option<(u32, u32)>; 3],
        eligible_duplicate: bool,
    ) -> Result<Acknowledged, SendError> {
        let cumulative =
            sequence::unwrap(ack, self.origin, self.acked).ok_or(SendError::InvalidAck)?;
        if cumulative < self.acked || cumulative > self.sent {
            return Err(SendError::InvalidAck);
        }
        self.clock(now)?;
        let n = (cumulative - self.acked) as usize;
        self.rack.begin_ack();
        self.rack.acknowledge(0, cumulative, now, true);
        let was_recovering = self.recovery_sending();
        let dsack = sacks[0].is_some_and(|(start, end)| {
            let Some(start) = sequence::unwrap(start, self.origin, cumulative) else { return false; };
            let Some(end) = sequence::unwrap(end, self.origin, cumulative) else { return false; };
            if start >= end || end > self.sent { return false; }
            end <= cumulative || sacks[1].is_some_and(|(left, right)| {
                let left = sequence::unwrap(left, self.origin, cumulative);
                let right = sequence::unwrap(right, self.origin, cumulative);
                matches!((left, right), (Some(l), Some(r)) if l <= start && r >= end && r <= self.sent)
            })
        });
        if dsack {
            self.rack.dsack();
        }
        let old_sacked: u64 = self.sacks.iter().map(|(s, e)| e - s).sum();
        for &(start, end) in sacks.iter().flatten() {
            let Some(start) = sequence::unwrap(start, self.origin, cumulative) else {
                continue;
            };
            let Some(end) = sequence::unwrap(end, self.origin, cumulative) else {
                continue;
            };
            if start < cumulative || end > self.sent || start >= end {
                continue;
            }
            self.rack.acknowledge(start, end, now, false);
            // A single ACK adds at most three blocks; total block count is bounded separately by a hard cap.
            self.sacks.push((start, end));
        }
        self.sacks.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (s, e) in self.sacks.drain(..) {
            if e <= cumulative {
                continue;
            }
            let s = s.max(cumulative);
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
            } else if merged.len() < MAX_SACK_BLOCKS {
                merged.push((s, e));
            }
        }
        self.sacks = merged;
        self.bound_metadata();
        let sack_progress = self.sacks.iter().map(|(s, e)| e - s).sum::<u64>() > old_sacked;
        if n == 0 {
            if self.sent > self.acked && eligible_duplicate {
                self.duplicate_acks = self.duplicate_acks.saturating_add(1);
            } else if !eligible_duplicate {
                self.duplicate_acks = 0;
            }
            if self.duplicate_acks == 3 && !self.recovery_sending() {
                self.begin_recovery();
            }
        } else {
            // Karn's algorithm: skip RTT sampling when a cumulative ACK covers retransmitted segments so retransmission delay is not mistaken for RTT.
            let ambiguous = self
                .flights
                .iter()
                .take_while(|f| f.start < cumulative)
                .any(|f| f.retransmitted);
            let mut sample = None;
            while self.flights.front().is_some_and(|f| f.end <= cumulative) {
                let flight = self.flights.pop_front().unwrap();
                sample = Some(now - flight.sent);
            }
            if !ambiguous && let Some(sample) = sample {
                self.record_rtt(sample);
            }
            if let Some(first) = self.flights.front_mut()
                && cumulative > first.start
            {
                let offset = (cumulative - first.start) % first.segment;
                if offset == 0 {
                    // ACK landed on a segment boundary; remaining segments stay whole.
                    first.start = cumulative;
                } else {
                    // Partial intra-segment ACK: remainder becomes a standalone segment with unknown wire length; following segments keep the original record.
                    let boundary = (cumulative - offset + first.segment).min(first.end);
                    let partial = Flight {
                        start: cumulative,
                        end: boundary,
                        segment: boundary - cumulative,
                        sent: first.sent,
                        retransmitted: first.retransmitted,
                        wire_len: 0,
                    };
                    first.start = boundary;
                    if first.start == first.end {
                        self.flights.pop_front();
                    }
                    self.flights.push_front(partial);
                }
            }
            self.data.drain(..n);
            self.acked = cumulative;
            if self
                .pmtu_repair
                .is_some_and(|(_, end, _)| cumulative >= end)
            {
                self.pmtu_repair = None;
            }
            self.duplicate_acks = 0;
            self.recovery_cursor = self.recovery_cursor.max(cumulative);
            if self.recovery_end.is_some_and(|end| cumulative >= end) {
                self.recovery_end = None;
                self.rescue_rxt = None;
                self.rescue_segment = None;
            }
            self.timer = (self.sent > self.acked).then_some(now + self.rto);
            self.probe_armed = (self.sent > self.acked).then_some(now);
            if self.rto_recovery.is_some_and(|end| cumulative >= end) {
                self.rto_recovery = None;
            }
            self.window.trim(&mut self.data, now);
        }
        if was_recovering && !self.recovery_sending() {
            self.rack.recovery_exited(dsack);
        }
        Ok(Acknowledged {
            bytes: n,
            delivered: (n as u64 + self.sacks.iter().map(|(s, e)| e - s).sum::<u64>())
                .saturating_sub(old_sacked) as usize,
            duplicate: n == 0,
            sack_progress,
        })
    }

    fn update_rtt(&mut self, sample: Duration) {
        if let Some(srtt) = self.srtt {
            self.rttvar = (self.rttvar * 3 + srtt.abs_diff(sample)) / 4;
            self.srtt = Some((srtt * 7 + sample) / 8);
        } else {
            self.srtt = Some(sample);
            self.rttvar = sample / 2;
        }
        self.rto = (self.srtt.unwrap() + (self.rttvar * 4).max(Duration::from_millis(1)))
            .clamp(MIN_RTO, MAX_RTO);
    }

    /// Returns the next hole to retransmit in fast recovery. Data beyond SACK blocks without loss evidence is not proactively resent.
    /// Without SACK negotiated, each fast recovery round retransmits only the oldest unacknowledged segment.
    pub fn retransmit(
        &mut self,
        now: Duration,
        mss: usize,
    ) -> Result<Option<Transmission>, SendError> {
        Ok(self
            .retransmit_span(now, mss, mss)?
            .map(|span| self.payload(span)))
    }

    pub(crate) fn retransmit_span(
        &mut self,
        now: Duration,
        size: usize,
        smss: usize,
    ) -> Result<Option<Span>, SendError> {
        self.clock(now)?;
        let mss = size;
        if mss == 0 {
            return Ok(None);
        }
        let timed_out = self.timer.is_some_and(|deadline| now >= deadline);
        let (start, end) = if timed_out {
            self.pmtu_repair = None;
            // Clear SACK on RTO to allow the receiver to drop out-of-order data; do not rewind the new-data send pointer.
            self.sacks.clear();
            self.recovery_end = None;
            self.recovery_initial = false;
            self.rescue_rxt = None;
            self.rescue_segment = None;
            self.reset_probe();
            self.rto_recovery = Some(self.sent);
            self.recovery_cursor = self.acked;
            self.rack
                .on_rto(now, self.acked, self.srtt.unwrap_or(INITIAL_RTO));
            self.duplicate_acks = 0;
            self.rto = (self.rto * 2).min(MAX_RTO);
            self.timer = Some(now + self.rto);
            (self.acked, self.sent.min(self.acked + mss as u64))
        } else if let Some((lower, upper, cursor)) = self.pmtu_repair {
            let start = cursor.max(self.acked);
            let end = upper.min(start + mss as u64);
            if start >= end {
                self.pmtu_repair = None;
                return Ok(None);
            }
            self.pmtu_repair = (end < upper).then_some((lower, upper, end));
            (start, end)
        } else if let Some((start, end)) = self.rack.next_lost() {
            (start, end.min(start + mss as u64))
        } else if self.recovery_end.is_some() {
            if self.recovery_initial {
                let range = self.sack_hole(self.acked, mss, smss, false).or_else(|| {
                    let start = self
                        .sacks
                        .last()
                        .map_or(self.acked, |r| r.1.max(self.acked));
                    (start < self.sent)
                        .then_some((start, self.sent.min(start.saturating_add(mss as u64))))
                });
                let Some(range) = range else {
                    return Ok(None);
                };
                range
            } else if let Some(range) = self.sack_hole(self.recovery_cursor, mss, smss, true) {
                range
            } else {
                return Ok(None);
            }
        } else {
            return Ok(None);
        };
        if start >= end {
            return Ok(None);
        }
        if self.recovery_initial {
            self.rescue_rxt = Some(end);
        }
        self.recovery_initial = false;
        self.recovery_cursor = self.recovery_cursor.max(end);
        self.rack.transmit(start, end, now, true);
        for flight in &mut self.flights {
            if flight.start < end && flight.end > start {
                flight.retransmitted = true;
            }
        }
        Ok(Some(Span {
            start,
            end,
            retransmission: true,
        }))
    }

    /// NextSeg (3)/(4): called only after new data could not be sent due to empty buffer or receive-window limits.
    pub fn retransmit_fallback(
        &mut self,
        now: Duration,
        size: usize,
    ) -> Result<Option<Transmission>, SendError> {
        Ok(self
            .fallback_span(now, size)?
            .map(|span| self.payload(span)))
    }

    pub(crate) fn fallback_span(
        &mut self,
        now: Duration,
        size: usize,
    ) -> Result<Option<Span>, SendError> {
        self.clock(now)?;
        let Some(recovery_end) = self.recovery_end else {
            return Ok(None);
        };
        if size == 0 || self.sacks.is_empty() {
            return Ok(None);
        }
        let (start, end, rescue) =
            if let Some((start, end)) = self.sack_hole(self.recovery_cursor, size, size, false) {
                (start, end, false)
            } else {
                if self.rescue_rxt.is_some_and(|rxt| self.acked < rxt) {
                    return Ok(None);
                }
                let mut end = self.sent;
                for &(left, right) in self.sacks.iter().rev() {
                    if right < end {
                        break;
                    }
                    end = end.min(left);
                }
                let lower = self
                    .sacks
                    .iter()
                    .rev()
                    .find(|(_, right)| *right < end)
                    .map_or(self.acked, |(_, right)| (*right).max(self.acked));
                let start = lower.max(end.saturating_sub(size as u64));
                if start >= end {
                    return Ok(None);
                }
                self.rescue_rxt = Some(recovery_end);
                self.rescue_segment = Some((start, end));
                (start, end, true)
            };
        if !rescue {
            self.recovery_cursor = self.recovery_cursor.max(end);
        }
        self.rack.transmit(start, end, now, true);
        for flight in &mut self.flights {
            if flight.start < end && flight.end > start {
                flight.retransmitted = true;
            }
        }
        Ok(Some(Span {
            start,
            end,
            retransmission: true,
        }))
    }
}
