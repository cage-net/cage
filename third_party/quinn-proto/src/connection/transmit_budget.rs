use crate::{Duration, Instant};

const SAMPLE: Duration = Duration::from_millis(10);
const QUIET: Duration = Duration::from_millis(100);
// On eligible low-RTT paths this is at least four RTTs. Repeated loss
// refreshes the cooldown, so a persistently lossy path never ramps.
const CONGESTION_COOLDOWN: Duration = Duration::from_millis(20);
const MAX_RTT: Duration = Duration::from_millis(5);
const BASE: (usize, usize) = (10, 20);
const WIDE: (usize, usize) = (32, 64);
const BULK: (usize, usize) = (64, 128);

/// A deliberately conservative, per-path experiment: only low-latency paths
/// with sustained acknowledged delivery earn a larger driver budget. This is
/// not a congestion controller and cannot grant permission to send packets.
#[derive(Default)]
pub(super) struct TransmitBudget {
    sample_start: Option<Instant>,
    sample_bytes: u64,
    last_ack: Option<Instant>,
    blocked_until: Option<Instant>,
    level: u8,
}

impl TransmitBudget {
    pub(super) fn on_congestion(&mut self, now: Instant) {
        if self.level != 0 {
            tracing::debug!(target: "quinn::adaptive_transmit_budget", level = 0, "congestion fallback");
        }
        *self = Self {
            blocked_until: Some(now + CONGESTION_COOLDOWN),
            ..Self::default()
        };
    }

    pub(super) fn on_ack(
        &mut self,
        now: Instant,
        bytes: u64,
        rtt: Option<Duration>,
        cwnd_packets: u64,
    ) {
        if self.blocked_until.is_some_and(|until| now < until) {
            return;
        }
        if !eligible(rtt, cwnd_packets) {
            if self.level != 0 {
                tracing::debug!(target: "quinn::adaptive_transmit_budget", level = 0, "path no longer eligible");
            }
            *self = Self::default();
            return;
        }
        if self
            .last_ack
            .is_none_or(|last| now.saturating_duration_since(last) >= QUIET)
        {
            if self.level != 0 {
                tracing::debug!(target: "quinn::adaptive_transmit_budget", level = 0, "idle fallback");
            }
            self.level = 0;
            self.sample_start = Some(now);
            self.sample_bytes = 0;
        }
        self.last_ack = Some(now);
        let start = *self.sample_start.get_or_insert(now);
        let elapsed = now.saturating_duration_since(start);
        // Start sampling after the first ACK; after idle, its bytes may have
        // spent an arbitrarily long time in flight.
        if elapsed.is_zero() && self.sample_bytes == 0 {
            return;
        }
        self.sample_bytes = self.sample_bytes.saturating_add(bytes);
        if elapsed < SAMPLE {
            return;
        }
        // Bytes per second, compared without rounding or division.
        let delivered = u128::from(self.sample_bytes) * 1_000_000_000;
        let nanos = elapsed.as_nanos();
        let wide = delivered >= 62_500_000 * nanos; // 500 Mbit/s
        let bulk = delivered >= 125_000_000 * nanos; // 1 Gbit/s
        let level = if bulk && cwnd_packets >= 64 && self.level >= 1 {
            2
        } else if wide {
            1
        } else {
            0
        };
        if level != self.level {
            tracing::debug!(
                target: "quinn::adaptive_transmit_budget",
                level, sample_bytes = self.sample_bytes, sample_ms = elapsed.as_secs_f64() * 1000.0,
                cwnd_packets, ?rtt, "delivery sample"
            );
        }
        self.level = level;
        self.sample_start = Some(now);
        self.sample_bytes = 0;
    }

    pub(super) fn limits(
        &self,
        now: Instant,
        rtt: Option<Duration>,
        cwnd_packets: u64,
    ) -> (usize, usize) {
        if !eligible(rtt, cwnd_packets)
            || self
                .last_ack
                .is_none_or(|last| now.saturating_duration_since(last) >= QUIET)
        {
            return BASE;
        }
        match self.level {
            2 if cwnd_packets >= 64 => BULK,
            1 | 2 => WIDE,
            _ => BASE,
        }
    }
}

fn eligible(rtt: Option<Duration>, cwnd_packets: u64) -> bool {
    rtt.is_some_and(|rtt| rtt <= MAX_RTT) && cwnd_packets >= 32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ramps_only_with_delivery_and_returns_to_baseline_on_congestion_or_idle() {
        let start = Instant::now();
        let mut budget = TransmitBudget::default();
        let rtt = Some(Duration::from_millis(1));
        assert_eq!(budget.limits(start, rtt, 128), BASE);
        budget.on_ack(start, 2_000_000, rtt, 128);
        assert_eq!(budget.limits(start, rtt, 128), BASE);
        let wide = start + SAMPLE;
        budget.on_ack(wide, 2_000_000, rtt, 128);
        assert_eq!(budget.limits(wide, rtt, 128), WIDE);
        let bulk = wide + SAMPLE;
        budget.on_ack(bulk, 2_000_000, rtt, 128);
        assert_eq!(budget.limits(bulk, rtt, 128), BULK);
        assert_eq!(budget.limits(bulk, rtt, 32), WIDE);
        assert_eq!(budget.limits(bulk, None, 128), BASE);
        assert_eq!(
            budget.limits(bulk, Some(Duration::from_millis(60)), 128),
            BASE
        );
        assert_eq!(budget.limits(bulk + QUIET, rtt, 128), BASE);

        budget.on_congestion(bulk);
        budget.on_ack(bulk + SAMPLE, 2_000_000, rtt, 128);
        assert_eq!(budget.limits(bulk + SAMPLE, rtt, 128), BASE);
        budget.on_ack(bulk + CONGESTION_COOLDOWN, 2_000_000, rtt, 128);
        budget.on_ack(bulk + CONGESTION_COOLDOWN + SAMPLE, 2_000_000, rtt, 128);
        assert_eq!(
            budget.limits(bulk + CONGESTION_COOLDOWN + SAMPLE, rtt, 128),
            WIDE
        );
        budget.on_ack(bulk + CONGESTION_COOLDOWN + SAMPLE * 2, 1_000, rtt, 128);
        assert_eq!(
            budget.limits(bulk + CONGESTION_COOLDOWN + SAMPLE * 2, rtt, 128),
            BASE
        );
    }

    #[test]
    fn slow_or_repeatedly_congested_path_never_ramps() {
        let start = Instant::now();
        let mut budget = TransmitBudget::default();
        let wan = Some(Duration::from_millis(60));
        for i in 0..10 {
            let now = start + SAMPLE * i;
            budget.on_ack(now, 2_000_000, wan, 128);
            assert_eq!(budget.limits(now, wan, 128), BASE);
        }
        let lan = Some(Duration::from_millis(1));
        for i in 10..20 {
            let now = start + SAMPLE * i;
            budget.on_congestion(now);
            budget.on_ack(now + SAMPLE, 2_000_000, lan, 128);
            assert_eq!(budget.limits(now + SAMPLE, lan, 128), BASE);
        }
    }
}
