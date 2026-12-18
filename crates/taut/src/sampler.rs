//! Per-packet delivery rate sampler, ported from Google QUICHE `bandwidth_sampler.cc`
//! (BSD-3-Clause; see `LICENSE-BSD-3-CLAUSE`), without overestimate avoidance.

use crate::filter::{MaxFilter, Sample};
use quinn_proto::congestion::AckAggregation;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Bytes per second over `delta`
pub(super) fn bandwidth_from_delta(bytes: u64, delta: Duration) -> u64 {
    let nanos = delta.as_nanos();
    if nanos == 0 {
        return u64::MAX;
    }
    (bytes as u128 * 1_000_000_000 / nanos).min(u64::MAX as u128) as u64
}

fn bytes_from_bandwidth(bandwidth: u64, delta: Duration) -> u64 {
    (bandwidth as u128 * delta.as_nanos() / 1_000_000_000).min(u64::MAX as u128) as u64
}

/// Connection counters captured when a packet was sent
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SendTimeState {
    pub(super) is_app_limited: bool,
    pub(super) total_bytes_sent: u64,
    pub(super) total_bytes_acked: u64,
    pub(super) bytes_in_flight: u64,
}

#[derive(Debug, Clone, Copy)]
struct SentPacket {
    sent_time: Instant,
    size: u64,
    total_bytes_sent_at_last_acked_packet: u64,
    last_acked_packet_sent_time: Option<Instant>,
    last_acked_packet_ack_time: Option<Instant>,
    state: SendTimeState,
}

/// Sent packets indexed by packet number; quinn may skip packet numbers.
#[derive(Debug, Clone, Default)]
struct PacketMap {
    first: u64,
    entries: VecDeque<Option<SentPacket>>,
}

impl PacketMap {
    fn insert(&mut self, number: u64, packet: SentPacket) {
        if self.entries.is_empty() {
            self.first = number;
        }
        let Some(offset) = number.checked_sub(self.first) else {
            return;
        };
        let mut offset = offset as usize;
        if offset < self.entries.len() {
            return;
        }
        if offset - self.entries.len() > 1 << 16 {
            self.entries.clear();
            self.first = number;
            offset = 0;
        }
        while self.entries.len() < offset {
            self.entries.push_back(None);
        }
        self.entries.push_back(Some(packet));
    }

    /// Forget packets the transport no longer tracks, including lost MTU probes.
    fn remove_obsolete(&mut self, least_unacked: u64) {
        let count = least_unacked
            .saturating_sub(self.first)
            .min(self.entries.len() as u64) as usize;
        self.entries.drain(..count);
        self.first += count as u64;
        while let Some(None) = self.entries.front() {
            self.entries.pop_front();
            self.first += 1;
        }
    }

    fn get(&self, number: u64) -> Option<&SentPacket> {
        let offset = number.checked_sub(self.first)? as usize;
        self.entries.get(offset)?.as_ref()
    }

    fn remove(&mut self, number: u64) {
        if let Some(offset) = number.checked_sub(self.first) {
            if let Some(entry) = self.entries.get_mut(offset as usize) {
                *entry = None;
            }
        }
        while let Some(None) = self.entries.front() {
            self.entries.pop_front();
            self.first += 1;
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ExtraAcked {
    extra_acked: u64,
}

impl Sample for ExtraAcked {
    fn key(&self) -> u64 {
        self.extra_acked
    }
}

/// Tracks how many more bytes were acknowledged than the bandwidth estimate predicts.
#[derive(Debug, Clone)]
struct MaxAckHeightTracker {
    filter: MaxFilter<ExtraAcked>,
    epoch_start: Option<Instant>,
    epoch_bytes: u64,
}

impl MaxAckHeightTracker {
    fn end_epoch(&mut self) {
        self.epoch_start = None;
        self.epoch_bytes = 0;
    }

    fn update(&mut self, bandwidth: u64, round: u64, ack_time: Instant, bytes_acked: u64) -> u64 {
        let Some(start) = self.epoch_start else {
            self.epoch_bytes = bytes_acked;
            self.epoch_start = Some(ack_time);
            return 0;
        };
        let expected = bytes_from_bandwidth(bandwidth, ack_time.saturating_duration_since(start));
        if self.epoch_bytes <= expected {
            self.epoch_bytes = bytes_acked;
            self.epoch_start = Some(ack_time);
            return 0;
        }
        self.epoch_bytes += bytes_acked;
        let extra_acked = self.epoch_bytes - expected;
        self.filter.update(ExtraAcked { extra_acked }, round);
        extra_acked
    }
}

/// Result of one acknowledgement event
#[derive(Debug, Default)]
pub(super) struct EventSample {
    pub(super) max_bandwidth: u64,
    pub(super) is_app_limited: bool,
    pub(super) rtt: Option<Duration>,
    pub(super) last_packet_state: Option<SendTimeState>,
    pub(super) extra_acked: u64,
}

#[derive(Debug, Clone)]
pub(super) struct Sampler {
    total_bytes_sent: u64,
    total_bytes_acked: u64,
    total_bytes_lost: u64,
    total_bytes_sent_at_last_acked_packet: u64,
    last_acked_packet_sent_time: Option<Instant>,
    last_acked_packet_ack_time: Option<Instant>,
    last_sent_packet: Option<u64>,
    is_app_limited: bool,
    end_of_app_limited_phase: Option<u64>,
    packets: PacketMap,
    ack_height: MaxAckHeightTracker,
    total_bytes_acked_after_last_event: u64,
}

impl Sampler {
    pub(super) fn new(ack_height_window: u64) -> Self {
        Self {
            total_bytes_sent: 0,
            total_bytes_acked: 0,
            total_bytes_lost: 0,
            total_bytes_sent_at_last_acked_packet: 0,
            last_acked_packet_sent_time: None,
            last_acked_packet_ack_time: None,
            last_sent_packet: None,
            is_app_limited: false,
            end_of_app_limited_phase: None,
            packets: PacketMap::default(),
            ack_height: MaxAckHeightTracker {
                filter: MaxFilter::new(ack_height_window),
                epoch_start: None,
                epoch_bytes: 0,
            },
            total_bytes_acked_after_last_event: 0,
        }
    }

    /// Remove transport-discarded packets without counting them as congestion loss.
    pub(super) fn remove_obsolete_packets(&mut self, least_unacked: u64) {
        self.packets.remove_obsolete(least_unacked);
    }

    pub(super) fn total_bytes_acked(&self) -> u64 {
        self.total_bytes_acked
    }

    pub(super) fn total_bytes_lost(&self) -> u64 {
        self.total_bytes_lost
    }

    pub(super) fn max_ack_height(&self) -> u64 {
        self.ack_height.filter.best().extra_acked
    }

    pub(super) fn is_app_limited(&self) -> bool {
        self.is_app_limited
    }

    pub(super) fn on_app_limited(&mut self) {
        self.is_app_limited = true;
        self.end_of_app_limited_phase = self.last_sent_packet;
    }

    pub(super) fn on_packet_sent(
        &mut self,
        now: Instant,
        number: u64,
        bytes: u64,
        prior_in_flight: u64,
    ) {
        self.last_sent_packet = Some(number);
        self.total_bytes_sent += bytes;
        // Start measuring from this packet after an idle period.
        if prior_in_flight == 0 {
            self.last_acked_packet_ack_time = Some(now);
            self.total_bytes_sent_at_last_acked_packet = self.total_bytes_sent;
            self.last_acked_packet_sent_time = Some(now);
        }
        self.packets.insert(
            number,
            SentPacket {
                sent_time: now,
                size: bytes,
                total_bytes_sent_at_last_acked_packet: self.total_bytes_sent_at_last_acked_packet,
                last_acked_packet_sent_time: self.last_acked_packet_sent_time,
                last_acked_packet_ack_time: self.last_acked_packet_ack_time,
                state: SendTimeState {
                    is_app_limited: self.is_app_limited,
                    total_bytes_sent: self.total_bytes_sent,
                    total_bytes_acked: self.total_bytes_acked,
                    bytes_in_flight: prior_in_flight + bytes,
                },
            },
        );
    }

    /// Processes the packets of one event, in ascending packet number order.
    pub(super) fn on_congestion_event(
        &mut self,
        ack_time: Instant,
        acked: &[(u64, u64)],
        lost: &[(u64, u64)],
        max_bandwidth: u64,
        round: u64,
        aggregation: Option<AckAggregation>,
    ) -> EventSample {
        let mut event = EventSample::default();
        let mut last_lost_state = None;
        for &(number, bytes) in lost {
            self.total_bytes_lost += bytes;
            if let Some(packet) = self.packets.get(number) {
                last_lost_state = Some(packet.state);
            }
            self.packets.remove(number);
        }
        if acked.is_empty() {
            event.last_packet_state = last_lost_state;
            return event;
        }

        let mut last_acked_state = None;
        for &(number, _) in acked {
            let sample = self.on_packet_acked(ack_time, number);
            self.packets.remove(number);
            let Some((bandwidth, rtt, state)) = sample else {
                continue;
            };
            last_acked_state = Some(state);
            event.rtt = Some(event.rtt.map_or(rtt, |min: Duration| min.min(rtt)));
            if bandwidth > event.max_bandwidth {
                event.max_bandwidth = bandwidth;
                event.is_app_limited = state.is_app_limited;
            }
        }

        event.last_packet_state = match (last_lost_state, last_acked_state) {
            (None, state) | (state, None) => state,
            (Some(lost_state), Some(acked_state)) => {
                if lost.last().map(|p| p.0) > acked.last().map(|p| p.0) {
                    Some(lost_state)
                } else {
                    Some(acked_state)
                }
            }
        };

        let max_bandwidth = max_bandwidth.max(event.max_bandwidth);
        let newly_acked = self.total_bytes_acked - self.total_bytes_acked_after_last_event;
        if newly_acked != 0 {
            self.total_bytes_acked_after_last_event = self.total_bytes_acked;
            let aggregation_bytes = aggregation.map_or(newly_acked, |aggregation| {
                if aggregation.drained {
                    // The next burst starts a new epoch. A final ACK from the old
                    // burst must not replace the ACK height on an empty pipe.
                    self.ack_height.end_epoch();
                    0
                } else {
                    aggregation.data_bytes.min(newly_acked)
                }
            });
            // Unknown delivery bandwidth is not a measured rate of zero.
            // Without a valid estimate, treating ordinary ACKs as excess
            // acknowledgements manufactures ACK height (up to an entire
            // first flight), which later inflates the congestion window.
            // Advance the cumulative counter nonetheless; the first valid
            // sample starts the normal aggregation epoch.
            if aggregation_bytes != 0
                && max_bandwidth != 0
                && let Some(ack_time) = self.last_acked_packet_ack_time
            {
                event.extra_acked =
                    self.ack_height
                        .update(max_bandwidth, round, ack_time, aggregation_bytes);
            }
        }
        event
    }

    /// Returns the bandwidth sample, RTT sample and send state of an acknowledged packet, if
    /// the packet yields a valid sample.
    fn on_packet_acked(
        &mut self,
        ack_time: Instant,
        number: u64,
    ) -> Option<(u64, Duration, SendTimeState)> {
        let packet = *self.packets.get(number)?;
        self.total_bytes_acked += packet.size;
        self.total_bytes_sent_at_last_acked_packet = packet.state.total_bytes_sent;
        self.last_acked_packet_sent_time = Some(packet.sent_time);
        self.last_acked_packet_ack_time = Some(ack_time);
        if self.is_app_limited && self.end_of_app_limited_phase.is_none_or(|end| number > end) {
            self.is_app_limited = false;
        }

        let (Some(last_sent), Some(last_ack)) = (
            packet.last_acked_packet_sent_time,
            packet.last_acked_packet_ack_time,
        ) else {
            return None;
        };
        let send_rate = if packet.sent_time > last_sent {
            bandwidth_from_delta(
                packet.state.total_bytes_sent - packet.total_bytes_sent_at_last_acked_packet,
                packet.sent_time - last_sent,
            )
        } else {
            u64::MAX
        };
        if ack_time <= last_ack {
            return None;
        }
        let ack_rate = bandwidth_from_delta(
            self.total_bytes_acked - packet.state.total_bytes_acked,
            ack_time - last_ack,
        );
        Some((
            send_rate.min(ack_rate),
            ack_time.saturating_duration_since(packet.sent_time),
            packet.state,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Taut, TautConfig};
    use quinn_proto::congestion::Controller;
    use std::sync::Arc;

    fn packet(size: u64) -> SentPacket {
        SentPacket {
            sent_time: Instant::now(),
            size,
            total_bytes_sent_at_last_acked_packet: 0,
            last_acked_packet_sent_time: None,
            last_acked_packet_ack_time: None,
            state: SendTimeState::default(),
        }
    }

    #[test]
    fn tail_ack_preserves_height_and_resumed_data_starts_a_new_epoch() {
        let start = Instant::now();
        let tail = start + Duration::from_micros(381);
        let bandwidth = 37_247_000;
        let mut before_tail = Sampler::new(10);
        before_tail
            .ack_height
            .filter
            .reset(ExtraAcked { extra_acked: 8_325 }, 1_097);
        before_tail.ack_height.epoch_start = Some(start);
        before_tail.ack_height.epoch_bytes = 14_520;
        before_tail.packets.insert(0, packet(33));

        let mut without_context = before_tail.clone();
        let event =
            without_context.on_congestion_event(tail, &[(0, 33)], &[], bandwidth, 2_938, None);
        assert_eq!(event.extra_acked, 362);
        assert_eq!(without_context.max_ack_height(), 362);

        let mut active = before_tail.clone();
        active.on_congestion_event(
            tail,
            &[(0, 33)],
            &[],
            bandwidth,
            2_938,
            Some(AckAggregation {
                data_bytes: 0,
                drained: false,
            }),
        );
        assert_eq!(active.max_ack_height(), 8_325);
        assert_eq!(active.ack_height.epoch_start, Some(start));

        for data_bytes in [0, 33] {
            let mut sampler = before_tail.clone();
            let event = sampler.on_congestion_event(
                tail,
                &[(0, 33)],
                &[],
                bandwidth,
                2_938,
                Some(AckAggregation {
                    data_bytes,
                    drained: true,
                }),
            );
            assert_eq!(event.extra_acked, 0);
            assert_eq!(sampler.total_bytes_acked(), 33);
            assert_eq!(sampler.max_ack_height(), 8_325);
            assert_eq!(sampler.ack_height.epoch_start, None);

            let resume = tail + Duration::from_millis(4);
            sampler.packets.insert(1, packet(14_520));
            let event = sampler.on_congestion_event(
                resume,
                &[(1, 14_520)],
                &[],
                bandwidth,
                2_939,
                Some(AckAggregation {
                    data_bytes: 14_520,
                    drained: false,
                }),
            );
            assert_eq!(event.extra_acked, 0);
            assert_eq!(sampler.ack_height.epoch_start, Some(resume));
            assert_eq!(sampler.ack_height.epoch_bytes, 14_520);
            assert_eq!(sampler.max_ack_height(), 8_325);

            sampler.packets.insert(2, packet(2_904));
            let event = sampler.on_congestion_event(
                resume + Duration::from_micros(381),
                &[(2, 2_904)],
                &[],
                bandwidth,
                2_940,
                Some(AckAggregation {
                    data_bytes: 2_904,
                    drained: false,
                }),
            );
            assert_eq!(event.extra_acked, 3_233);
            assert_eq!(sampler.max_ack_height(), event.extra_acked);
        }
    }

    #[test]
    fn unknown_bandwidth_does_not_manufacture_ack_aggregation() {
        let mut sampler = Sampler::new(10);
        let now = Instant::now();
        // A Data flight can be sent while untracked Handshake bytes are
        // still in flight. These ACKs lack a rate anchor in the old startup
        // path, but they still count as delivered bytes.
        for pn in 0..3 {
            sampler.on_packet_sent(now + Duration::from_millis(pn), pn, 1200, 1200 * (pn + 1));
        }
        for pn in 0..3 {
            let e = sampler.on_congestion_event(
                now + Duration::from_millis(190 + pn),
                &[(pn, 1200)],
                &[],
                0,
                0,
                None,
            );
            assert_eq!(e.max_bandwidth, 0);
            assert_eq!(sampler.max_ack_height(), 0);
        }
        assert_eq!(sampler.total_bytes_acked(), 3600);
        assert_eq!(sampler.total_bytes_acked_after_last_event, 3600);

        // Once bandwidth is known, genuine ACK batching must still raise
        // the height. The unmeasured earlier flight must not enter this epoch.
        for pn in 3..6 {
            sampler.on_packet_sent(
                now + Duration::from_millis(210 + pn - 3),
                pn,
                1200,
                1200 * (pn - 3),
            );
        }
        let first = sampler.on_congestion_event(
            now + Duration::from_millis(400),
            &[(3, 1200)],
            &[],
            0,
            1,
            None,
        );
        assert!(first.max_bandwidth > 0);
        assert_eq!(sampler.max_ack_height(), 0);
        let burst = sampler.on_congestion_event(
            now + Duration::from_millis(401),
            &[(4, 1200), (5, 1200)],
            &[],
            first.max_bandwidth,
            1,
            Some(AckAggregation {
                data_bytes: 2400,
                drained: false,
            }),
        );
        assert!(burst.extra_acked > 0);
        assert_eq!(sampler.max_ack_height(), burst.extra_acked);
        assert!(sampler.max_ack_height() <= 3600);
        assert_eq!(sampler.total_bytes_acked(), 7200);
    }

    #[test]
    fn packet_map_rebases_large_gap() {
        let mut packets = PacketMap::default();
        packets.insert(0, packet(1200));
        packets.insert(100_000, packet(1400));
        assert_eq!(packets.first, 100_000);
        assert_eq!(packets.entries.len(), 1);
        assert_eq!(packets.get(100_000).unwrap().size, 1400);
        assert!(packets.get(0).is_none());

        packets.insert(100_001, packet(1300));
        assert_eq!(packets.entries.len(), 2);
        assert_eq!(packets.get(100_001).unwrap().size, 1300);
    }

    #[test]
    fn obsolete_watermark_preserves_live_packets() {
        let mut packets = PacketMap::default();
        packets.insert(10, packet(1200));
        packets.insert(11, packet(1201));
        packets.insert(13, packet(1203));
        packets.remove_obsolete(10);
        assert!(packets.get(10).is_some());
        packets.remove_obsolete(11);
        assert!(packets.get(10).is_none());
        assert_eq!(packets.get(11).unwrap().size, 1201);
        assert_eq!(packets.get(13).unwrap().size, 1203);
        packets.remove(11);
        assert_eq!(packets.first, 13);
        packets.remove_obsolete(100);
        assert!(packets.entries.is_empty());
        packets.insert(101, packet(1400));
        assert_eq!(packets.get(101).unwrap().size, 1400);
    }

    #[test]
    fn forgotten_probe_does_not_pin_sampler_history() {
        let now = Instant::now();
        let mut sampler = Sampler::new(10);
        sampler.on_packet_sent(now, 0, 1400, 0);
        for number in 1..=100_000 {
            sampler.on_packet_sent(now, number, 1200, 1400);
            sampler.packets.remove(number);
        }
        // Model a probe discarded by the transport, without on_packet_lost.
        assert_eq!(sampler.packets.entries.len(), 100_001);
        sampler.remove_obsolete_packets(100_001);
        assert!(sampler.packets.entries.is_empty());
        assert_eq!(sampler.total_bytes_lost(), 0);
    }

    #[test]
    fn empty_ack_event_discards_probe_without_congestion_loss() {
        let now = Instant::now();
        let mut bbr = Taut::new(Arc::new(TautConfig::default()), 1200);
        bbr.on_packet_sent(now, 42, 1400, 0);
        assert_eq!(bbr.sampler.packets.entries.len(), 1);
        bbr.on_ack_event_end(now, 0, 43);
        assert!(bbr.sampler.packets.entries.is_empty());
        assert_eq!(bbr.sampler.total_bytes_lost(), 0);
    }

    #[test]
    fn ack_event_discards_probe_but_keeps_newer_unacked_packet() {
        let now = Instant::now();
        let mut bbr = Taut::new(Arc::new(TautConfig::default()), 1200);
        bbr.on_packet_sent(now, 0, 1400, 0);
        bbr.on_packet_sent(now, 1, 1200, 1400);
        bbr.on_packet_sent(now, 2, 1200, 2600);
        let ack_time = now + Duration::from_millis(10);
        bbr.on_packet_acked(ack_time, 1, 1200, now);
        bbr.on_ack_event_end(ack_time, 1200, 2);
        assert_eq!(bbr.sampler.packets.entries.len(), 1);
        assert!(bbr.sampler.packets.get(0).is_none());
        assert!(bbr.sampler.packets.get(2).is_some());
        assert_eq!(bbr.sampler.total_bytes_acked(), 1200);
        assert_eq!(bbr.sampler.total_bytes_lost(), 0);
    }
}
