//! RACK records indexed by transmit time. SACK only removes entries from the time index; cumulative ACK frees records.
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Duration,
};

const MAX_RECORDS: usize = 8192;

#[derive(Debug, Clone, Copy)]
struct Record {
    end: u64,
    sent: Duration,
    wire_end: u64,
    retransmitted: bool,
    original_lost: bool,
    lost: bool,
    sacked: bool,
    /// Coalesced from multiple consecutive new data segments sent at the same timestamp.
    merged: bool,
}

impl Record {
    fn key(self, start: u64) -> (Duration, u64, u64) {
        (self.sent, self.wire_end, start)
    }
    /// Slices the prefix `..at`. For a merged record, each segment's wire end equals its own sequence end,
    /// so the prefix shortens `wire_end` to match per-segment send ordering; a single segment must not invent intra-segment order.
    fn head(mut self, at: u64) -> Self {
        if self.merged && !self.retransmitted {
            self.wire_end = at;
        }
        self.end = at;
        self
    }
    fn indexed(self) -> bool {
        !self.lost && !self.sacked
    }
}

#[derive(Debug, Default)]
pub(crate) struct Rack {
    record_limit: Option<usize>,
    linear: VecDeque<(u64, Record)>,
    indexed: bool,
    records: BTreeMap<u64, Record>,
    times: BTreeSet<(Duration, u64, u64)>,
    lost: BTreeSet<u64>,
    high: u64,
    acked: u64,
    disabled_until: Option<u64>,
    delivered: Option<(Duration, u64)>,
    ack_baseline: Option<(Duration, u64)>,
    latest_transmission: Option<(Duration, u64)>,
    congestion_marker: Option<(Duration, u64)>,
    rtt: Option<Duration>,
    min_rtt: Option<Duration>,
    reordered: bool,
    multiplier: u32,
    dsack_round: Option<u64>,
    persist: u8,
    deadline: Option<Duration>,
}

#[derive(Debug, Default)]
pub(crate) struct Losses {
    pub any: bool,
    pub retransmission: bool,
}

impl Rack {
    pub fn metadata_records(&self) -> usize {
        self.linear.len() + self.records.len()
    }
    fn limit(&self) -> usize {
        self.record_limit.unwrap_or(MAX_RECORDS).min(MAX_RECORDS)
    }
    pub fn set_limit(&mut self, limit: usize) {
        self.record_limit = Some(limit);
        if self.metadata_records() > self.limit() {
            self.disable();
        }
    }
    pub fn discard_tracking(&mut self) {
        self.disable();
    }
    pub fn seed_rtt(&mut self, rtt: Duration) {
        let rtt = rtt.max(Duration::from_micros(1));
        self.min_rtt = Some(self.min_rtt.map_or(rtt, |old| old.min(rtt)));
        self.rtt.get_or_insert(rtt);
    }

    fn disable(&mut self) {
        self.linear.clear();
        self.indexed = false;
        self.records.clear();
        self.times.clear();
        self.lost.clear();
        self.delivered = None;
        self.deadline = None;
        self.disabled_until = Some(self.high);
    }

    fn promote(&mut self) {
        if self.indexed {
            return;
        }
        for (start, record) in self.linear.drain(..) {
            self.records.insert(start, record);
            if record.indexed() {
                self.times.insert(record.key(start));
            }
        }
        self.indexed = true;
    }

    fn split(&mut self, at: u64) {
        let Some((&start, &record)) = self.records.range(..at).next_back() else {
            return;
        };
        if at >= record.end {
            return;
        }
        if self.records.len() >= self.limit() {
            self.disable();
            return;
        }
        self.times.remove(&record.key(start));
        let head = record.head(at);
        self.records.insert(start, head);
        self.records.insert(at, record);
        if record.lost && !record.sacked {
            self.lost.insert(at);
        }
        if record.indexed() {
            self.times.insert(head.key(start));
            self.times.insert(record.key(at));
        }
    }

    pub fn transmit(&mut self, start: u64, end: u64, now: Duration, retransmission: bool) {
        self.record(start, end, now, retransmission, false);
    }

    /// Records multiple consecutive new segments sent at the same timestamp with per-segment ordering semantics.
    pub fn transmit_segments(&mut self, start: u64, end: u64, now: Duration) {
        self.record(start, end, now, false, true);
    }

    fn record(&mut self, start: u64, end: u64, now: Duration, retransmission: bool, merged: bool) {
        self.high = self.high.max(end);
        self.latest_transmission = Some((now, end));
        if self.disabled_until.is_some() {
            return;
        }
        if !retransmission {
            if self.metadata_records() >= self.limit() {
                self.disable();
                return;
            }
            let record = Record {
                end,
                sent: now,
                wire_end: end,
                retransmitted: false,
                original_lost: false,
                lost: false,
                sacked: false,
                merged,
            };
            if self.indexed {
                self.records.insert(start, record);
                self.times.insert(record.key(start));
            } else if let Some((_, last)) = self.linear.back_mut()
                && last.end == start
                && last.sent == now
                && !last.retransmitted
            {
                last.end = end;
                last.wire_end = end;
                last.merged = true;
            } else {
                self.linear.push_back((start, record));
            }
        } else {
            self.promote();
            self.split(start);
            self.split(end);
            if self.disabled_until.is_some() {
                return;
            }
            for (&start, record) in self.records.range_mut(start..end) {
                self.times.remove(&record.key(start));
                record.original_lost |= record.lost;
                record.sent = now;
                record.wire_end = end;
                record.retransmitted = true;
                record.lost = false;
                record.sacked = false;
                self.lost.remove(&start);
                self.times.insert(record.key(start));
            }
        }
    }

    fn deliver(&mut self, record: Record, now: Duration) {
        let rtt = now
            .saturating_sub(record.sent)
            .max(Duration::from_micros(1));
        if record.retransmitted && self.min_rtt.is_none_or(|min| rtt < min) {
            return;
        }
        let order = (record.sent, record.wire_end);
        if !record.retransmitted && self.ack_baseline.is_some_and(|last| order < last) {
            self.reordered = true;
        }
        self.rtt = Some(rtt);
        if !record.retransmitted {
            self.seed_rtt(rtt);
        }
        if self.delivered.is_none_or(|last| order > last) {
            self.delivered = Some(order);
        }
    }

    pub fn acknowledge(&mut self, start: u64, end: u64, now: Duration, cumulative: bool) {
        if cumulative {
            self.acked = self.acked.max(end);
        }
        if let Some(until) = self.disabled_until {
            if cumulative && end >= until {
                self.disabled_until = None;
            }
            return;
        }
        if cumulative && !self.indexed {
            while self.linear.front().is_some_and(|(start, _)| *start < end) {
                let (start, record) = self.linear.pop_front().unwrap();
                if record.end > end {
                    self.deliver(record.head(end), now);
                    self.linear.push_front((start.max(end), record));
                    break;
                }
                self.deliver(record, now);
            }
            return;
        }
        self.promote();
        self.split(start);
        self.split(end);
        if self.disabled_until.is_some() {
            return;
        }
        let keys: Vec<_> = self.records.range(start..end).map(|(&s, _)| s).collect();
        for start in keys {
            let record = self.records[&start];
            self.times.remove(&record.key(start));
            self.lost.remove(&start);
            if !record.sacked {
                self.deliver(record, now);
            }
            if cumulative {
                self.records.remove(&start);
            } else {
                self.records.get_mut(&start).unwrap().sacked = true;
            }
        }
        if cumulative && self.records.is_empty() {
            self.indexed = false;
        }
    }

    pub fn begin_ack(&mut self) {
        self.ack_baseline = self.delivered;
    }

    pub fn dsack(&mut self) {
        self.reordered = true;
        if self
            .dsack_round
            .is_some_and(|at| self.acked >= at && self.high > at)
        {
            self.dsack_round = None;
        }
        if self.dsack_round.is_none() {
            self.dsack_round = Some(self.high);
            self.multiplier = self.multiplier.max(1).saturating_add(1);
            self.persist = 16;
        }
    }

    pub fn recovery_exited(&mut self, dsack: bool) {
        if !dsack {
            self.persist = self.persist.saturating_sub(1);
            if self.persist == 0 {
                self.multiplier = 1;
            }
        }
    }

    fn reordering_window(&self, srtt: Duration, recovering: bool) -> Duration {
        if recovering && !self.reordered {
            return Duration::ZERO;
        }
        (self.min_rtt.unwrap_or(srtt) / 4)
            .checked_mul(self.multiplier.max(1))
            .unwrap_or(Duration::MAX)
            .min(srtt)
    }

    pub fn detect(&mut self, now: Duration, srtt: Duration, recovering: bool) -> Losses {
        self.deadline = None;
        if !self.indexed {
            return Losses::default();
        }
        let Some(delivered) = self.delivered else {
            return Losses::default();
        };
        let rtt = self.rtt.unwrap_or(srtt);
        let window = self.reordering_window(srtt, recovering);
        let candidates: Vec<_> = self
            .times
            .range(..(delivered.0, delivered.1, 0))
            .copied()
            .collect();
        let mut losses = Losses::default();
        for key in candidates {
            let at = key.0.saturating_add(rtt).saturating_add(window);
            if now >= at {
                let record = self.records.get_mut(&key.2).unwrap();
                record.lost = true;
                record.original_lost = true;
                self.times.remove(&key);
                losses.any = true;
                self.lost.insert(key.2);
                if record.retransmitted
                    && self.congestion_marker.is_none_or(|at| (key.0, key.1) > at)
                {
                    losses.retransmission = true;
                }
            } else {
                // RFC 8985: wait until the reordering window expires for all candidates in this batch to avoid per-segment timer churn.
                self.deadline = Some(self.deadline.map_or(at, |old| old.max(at)));
            }
        }
        losses
    }

    pub fn deadline(&self) -> Option<Duration> {
        self.deadline
    }
    pub fn note_congestion(&mut self) {
        self.congestion_marker = self.latest_transmission;
    }
    pub fn next_lost(&self) -> Option<(u64, u64)> {
        self.lost.first().map(|&s| (s, self.records[&s].end))
    }
    pub fn lost_bytes(&self, start: u64, end: u64, original: bool) -> u64 {
        self.records
            .range(..end)
            .rev()
            .take_while(|(_, r)| r.end > start)
            .filter(|(_, r)| if original { r.original_lost } else { r.lost })
            .map(|(&s, r)| r.end.min(end).saturating_sub(s.max(start)))
            .sum()
    }
    pub fn on_rto(&mut self, now: Duration, acked: u64, srtt: Duration) {
        self.promote();
        self.delivered = None;
        self.deadline = None;
        let limit = self
            .rtt
            .unwrap_or(srtt)
            .saturating_add(self.reordering_window(srtt, false));
        self.times.clear();
        self.lost.clear();
        for (&start, record) in &mut self.records {
            record.sacked = false;
            record.lost = start == acked || now.saturating_sub(record.sent) >= limit;
            record.original_lost |= record.lost;
            if record.lost {
                self.lost.insert(start);
            }
            if !record.lost {
                self.times.insert(record.key(start));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }
    #[test]
    fn one_later_delivery_marks_a_gap_only_after_the_reordering_deadline() {
        let mut r = Rack::default();
        r.seed_rtt(ms(100));
        r.transmit(0, 4, ms(0), false);
        r.transmit(4, 8, ms(10), false);
        r.acknowledge(4, 8, ms(110), false);
        assert!(!r.detect(ms(110), ms(100), false).any);
        assert_eq!(r.deadline(), Some(ms(125)));
        assert!(!r.detect(ms(124), ms(100), false).any);
        assert!(r.detect(ms(125), ms(100), false).any);
        assert_eq!(r.next_lost(), Some((0, 4)));
        assert_eq!(r.lost_bytes(1, 3, true), 2);
    }
    #[test]
    fn same_time_segments_share_one_record_but_keep_sequence_order() {
        let mut r = Rack::default();
        r.seed_rtt(ms(100));
        r.transmit(0, 4, ms(0), false);
        r.transmit(4, 8, ms(0), false);
        r.transmit(8, 12, ms(0), false);
        assert_eq!(r.metadata_records(), 1);
        // Delivery of the last segment proves earlier-sequence segments at the same timestamp were sent first, matching per-segment records.
        r.acknowledge(8, 12, ms(100), false);
        assert!(r.detect(ms(125), ms(100), false).any);
        assert_eq!(r.next_lost(), Some((0, 8)));
        r.acknowledge(0, 12, ms(130), true);
        assert_eq!(r.metadata_records(), 0);
    }
    #[test]
    fn partial_ack_cannot_invent_order_within_the_same_wire_segment() {
        let mut r = Rack::default();
        r.seed_rtt(ms(100));
        r.transmit(0, 8, ms(0), false);
        r.acknowledge(4, 8, ms(100), false);
        assert!(!r.detect(ms(1000), ms(100), false).any);
        r.acknowledge(0, 4, ms(1000), true);
        assert!(r.records.len() <= 1);
    }
    #[test]
    fn partial_retransmission_keeps_the_unretransmitted_bytes_original_timestamp() {
        let mut r = Rack::default();
        r.seed_rtt(ms(100));
        r.transmit(0, 8, ms(0), false);
        r.transmit(2, 6, ms(100), true);
        assert_eq!(r.records[&0].sent, ms(0));
        assert_eq!(r.records[&6].sent, ms(0));
        r.acknowledge(2, 6, ms(150), false); // Below min RTT, so it cannot prove the new copy arrived.
        assert!(r.delivered.is_none());
        r.transmit(8, 12, ms(110), false);
        r.acknowledge(8, 12, ms(210), false);
        assert!(r.detect(ms(225), ms(100), false).any);
        assert_eq!(r.next_lost(), Some((0, 2)));
        assert!(!r.records[&2].lost); // Already SACKed; must not be marked lost again.
    }
    #[test]
    fn dsack_adapts_once_per_round_and_decays_after_sixteen_recoveries() {
        let mut r = Rack::default();
        r.seed_rtt(ms(100));
        r.transmit(0, 4, ms(0), false);
        r.dsack();
        r.dsack();
        assert_eq!(r.reordering_window(ms(100), true), ms(50));
        r.acknowledge(0, 4, ms(100), true);
        r.dsack();
        assert_eq!(r.multiplier, 2); // No new data sent; repeated DSACK does not start a new round.
        r.transmit(4, 8, ms(100), false);
        r.dsack();
        assert_eq!(r.reordering_window(ms(100), true), ms(75));
        for _ in 0..16 {
            r.recovery_exited(false);
        }
        assert_eq!(r.reordering_window(ms(100), true), ms(25));
    }

    #[test]
    fn normal_ack_path_stays_linear_and_delayed_original_cancels_reordering_timer() {
        let mut r = Rack::default();
        r.seed_rtt(ms(100));
        r.transmit(0, 4, ms(0), false);
        r.transmit(4, 8, ms(10), false);
        assert!(!r.indexed && r.records.is_empty() && r.times.is_empty());
        r.begin_ack();
        r.acknowledge(4, 8, ms(110), false);
        assert!(!r.detect(ms(110), ms(100), false).any);
        assert_eq!(r.deadline(), Some(ms(125)));
        r.begin_ack();
        r.acknowledge(0, 8, ms(120), true);
        assert!(r.reordered);
        assert!(!r.detect(ms(125), ms(100), false).any);
        assert_eq!(r.deadline(), None);
        assert!(!r.indexed && r.records.is_empty() && r.times.is_empty());
        assert_eq!(r.reordering_window(ms(100), true), ms(25));
    }

    #[test]
    fn retransmission_loss_requires_a_later_delivery_and_one_congestion_event_per_window() {
        let mut r = Rack::default();
        r.seed_rtt(ms(100));
        r.transmit(0, 4, ms(0), false);
        r.transmit(4, 8, ms(10), false);
        r.begin_ack();
        r.acknowledge(4, 8, ms(110), false);
        assert!(r.detect(ms(125), ms(100), false).any);
        r.note_congestion();
        r.transmit(0, 4, ms(130), true);
        assert!(!r.detect(ms(230), ms(100), true).any); // Stale delivery evidence cannot mark the new copy lost.
        r.transmit(8, 12, ms(140), false);
        r.begin_ack();
        r.acknowledge(8, 12, ms(240), false);
        assert!(r.detect(ms(240), ms(100), true).retransmission);
        r.note_congestion();
        assert!(!r.detect(ms(240), ms(100), true).retransmission);
        r.transmit(0, 4, ms(250), true);
        r.transmit(12, 16, ms(260), false);
        r.begin_ack();
        r.acknowledge(12, 16, ms(360), false);
        assert!(r.detect(ms(360), ms(100), true).retransmission);
    }
    #[test]
    fn metadata_exhaustion_disables_tracking_until_cumulative_ack_catches_up() {
        let mut r = Rack::default();
        // Distinct transmit timestamps prevent records from coalescing.
        for n in 0..=MAX_RECORDS as u64 {
            r.transmit(n, n + 1, Duration::from_micros(n), false);
            if n == MAX_RECORDS as u64 - 1 {
                assert_eq!(r.records.len() + r.linear.len(), MAX_RECORDS);
            }
        }
        assert!(r.records.is_empty() && r.times.is_empty());
        r.acknowledge(0, MAX_RECORDS as u64 + 1, ms(100), true);
        r.transmit(
            MAX_RECORDS as u64 + 1,
            MAX_RECORDS as u64 + 2,
            ms(100),
            false,
        );
        assert_eq!(r.records.len() + r.linear.len(), 1);
    }

    #[test]
    fn deterministic_partial_ack_retransmission_and_timeout_mutations_keep_indexes_consistent() {
        let mut r = Rack::default();
        r.seed_rtt(ms(100));
        let mut random = 0x6a09e667f3bcc909u64;
        let mut high = 0u64;
        let mut acked = 0u64;
        for step in 0..10_000u64 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let now = Duration::from_micros(step * 100);
            let length = (random >> 32) % 31 + 1;
            let start = acked + (random >> 16) % (high - acked + 1);
            let end = start.saturating_add(length).min(high);
            match random % 8 {
                0..=2 => {
                    r.transmit(high, high + length, now, false);
                    high += length;
                }
                3 if start < end => r.transmit(start, end, now, true),
                4 => {
                    r.begin_ack();
                    r.acknowledge(0, start, now, true);
                    acked = start;
                }
                5 if start < end => {
                    r.begin_ack();
                    r.acknowledge(start, end, now, false);
                }
                6 => r.on_rto(now, acked, ms(100)),
                _ => r.dsack(),
            }
            if r.detect(now, ms(100), false).any {
                r.note_congestion();
            }
            assert!(r.linear.len() + r.records.len() <= MAX_RECORDS);
            if !r.indexed {
                assert!(r.records.is_empty() && r.times.is_empty() && r.lost.is_empty());
            }
            let mut previous_end = 0;
            for (&start, record) in &r.records {
                assert!(start < record.end && previous_end <= start);
                previous_end = record.end;
                assert_eq!(r.times.contains(&record.key(start)), record.indexed());
                assert_eq!(r.lost.contains(&start), record.lost && !record.sacked);
            }
            assert!(r.times.iter().all(|key| {
                r.records
                    .get(&key.2)
                    .is_some_and(|record| record.key(key.2) == *key && record.indexed())
            }));
            assert!(r.lost.iter().all(|key| {
                r.records
                    .get(key)
                    .is_some_and(|record| record.lost && !record.sacked)
            }));
        }
    }
}
