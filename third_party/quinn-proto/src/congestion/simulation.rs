//! Bulk transfer through an emulated bottleneck, for congestion controller tests

use std::collections::{BTreeMap, VecDeque};

use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

use super::Controller;
use crate::{Duration, Instant};

const MTU: u64 = 1200;
/// 100 Mbit/s bottleneck
const RATE: u64 = 12_500_000;
const ONE_WAY: Duration = Duration::from_millis(95);
/// Drop-tail queue of about 100 ms at the bottleneck rate
const QUEUE: u64 = RATE / 10;

/// Sends through a drop-tail bottleneck with random loss. Every packet is acknowledged on arrival
/// and declared lost three packets later, as with QUIC's packet threshold; the sender paces at
/// the controller's rate with a 2 ms burst. Returns the delivery rate over the second half of
/// `duration` as a fraction of the bottleneck rate.
pub(super) fn utilization(controller: &mut dyn Controller, loss: f64, duration: Duration) -> f64 {
    let start = Instant::now();
    let half = start + duration / 2;
    let end = start + duration;
    let step = Duration::from_micros(100);
    let mut rng = Pcg32::seed_from_u64(7);
    let mut outstanding = BTreeMap::new();
    let mut in_flight = 0;
    let mut acks = VecDeque::new();
    let mut link_free = start;
    let mut next_packet = 0u64;
    let mut largest_acked = 0;
    let mut tokens = 10 * MTU;
    let mut delivered = 0;
    let mut now = start;
    while now < end {
        let mut acked_any = false;
        while acks.front().is_some_and(|&(at, _)| at <= now) {
            let (_, number) = acks.pop_front().unwrap();
            let sent = outstanding.remove(&number).unwrap();
            in_flight -= MTU;
            largest_acked = number;
            acked_any = true;
            controller.on_packet_acked(now, number, MTU, sent);
            if now >= half {
                delivered += MTU;
            }
        }
        if acked_any {
            let lost = outstanding
                .range(..largest_acked.saturating_sub(2))
                .map(|(&number, _)| number)
                .collect::<Vec<_>>();
            for number in lost {
                outstanding.remove(&number);
                in_flight -= MTU;
                controller.on_packet_lost(now, number, MTU);
            }
            let least_unacked = outstanding.keys().next().copied().unwrap_or(next_packet);
            controller.on_ack_event_end(now, in_flight, least_unacked);
        }

        let rate = controller.pacing_rate().unwrap();
        let capacity = (rate / 500).max(10 * MTU);
        tokens = (tokens + rate * step.as_micros() as u64 / 1_000_000).min(capacity);
        while tokens >= MTU && in_flight + MTU <= controller.window() {
            tokens -= MTU;
            let number = next_packet;
            next_packet += 1;
            controller.on_packet_sent(now, number, MTU, in_flight);
            outstanding.insert(number, now);
            in_flight += MTU;
            let queued =
                link_free.saturating_duration_since(now).as_micros() as u64 * RATE / 1_000_000;
            if queued + MTU > QUEUE || rng.random_bool(loss) {
                continue;
            }
            link_free = link_free.max(now) + Duration::from_micros(MTU * 1_000_000 / RATE);
            acks.push_back((link_free + 2 * ONE_WAY, number));
        }
        now += step;
    }
    delivered as f64 / (RATE as f64 * (duration / 2).as_secs_f64())
}
