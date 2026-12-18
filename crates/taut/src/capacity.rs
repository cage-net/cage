//! Expire stale bandwidth peaks when a complete packet round shows a capacity drop.

use std::time::Duration;

use crate::sampler::EventSample;

pub(super) struct Event<'a> {
    pub(super) round_start: bool,
    pub(super) eligible: bool,
    pub(super) min_rtt: Duration,
    pub(super) bandwidth: u64,
    pub(super) mtu: u64,
    pub(super) sample: &'a EventSample,
    pub(super) acked: u64,
    pub(super) lost: u64,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Tracker {
    peak: u64,
    min_rtt: Option<Duration>,
    acked: u64,
    lost: u64,
    eligible: bool,
}

impl Tracker {
    pub(super) fn on_event(&mut self, event: &Event<'_>) -> Option<u64> {
        let mut result = None;
        if event.round_start {
            // Loss alone may be random; delay alone may be ACK jitter or a path change.
            // Require delivery to have fallen too, and use the entire round's minimum RTT
            // and maximum rate so a single delayed ACK cannot lower the estimate.
            if self.eligible
                && event.eligible
                && self.peak > 0
                && self.peak < event.bandwidth / 5 * 4
                && self.lost >= event.mtu * 3
                && self.lost as f64 > (self.acked + self.lost) as f64 * 0.02
                && self
                    .min_rtt
                    .is_some_and(|rtt| rtt > event.min_rtt.mul_f64(1.25))
            {
                result = Some(self.peak);
            }
            *self = Self {
                eligible: event.eligible,
                ..Self::default()
            };
        }
        self.eligible &= event.eligible && !event.sample.is_app_limited;
        self.peak = self.peak.max(event.sample.max_bandwidth);
        self.acked += event.acked;
        self.lost += event.lost;
        if let Some(rtt) = event.sample.rtt {
            self.min_rtt = Some(self.min_rtt.map_or(rtt, |old| old.min(rtt)));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(rate: u64, rtt_ms: u64) -> EventSample {
        EventSample {
            max_bandwidth: rate,
            rtt: Some(Duration::from_millis(rtt_ms)),
            ..EventSample::default()
        }
    }

    fn observe(
        tracker: &mut Tracker,
        sample: &EventSample,
        round: bool,
        lost: u64,
        eligible: bool,
    ) -> Option<u64> {
        tracker.on_event(&Event {
            round_start: round,
            eligible,
            min_rtt: Duration::from_millis(100),
            bandwidth: 10_000_000,
            mtu: 1500,
            sample,
            acked: 100_000,
            lost,
        })
    }

    #[test]
    fn requires_a_complete_queued_lossy_round_with_lower_peak_delivery() {
        let mut tracker = Tracker::default();
        let lower = sample(5_000_000, 150);
        // No decision on the first event or within a round.
        assert_eq!(observe(&mut tracker, &lower, true, 9000, true), None);
        assert_eq!(observe(&mut tracker, &lower, false, 9000, true), None);
        assert_eq!(
            observe(&mut tracker, &lower, true, 0, true),
            Some(5_000_000)
        );
    }

    #[test]
    fn isolated_ack_delay_random_loss_and_missing_loss_are_not_capacity_evidence() {
        for (rtt, loss, peak, intervening) in [
            (100, 9000, 5_000_000, None), // Random loss with no queue.
            (150, 0, 5_000_000, None),    // Delayed ACK or a longer propagation path.
            (150, 3000, 5_000_000, None), // Fewer than three current-size packets lost.
            (150, 9000, 9_000_000, None), // Delivery is still close to the old peak.
            (150, 9000, 5_000_000, Some(sample(5_000_000, 100))),
            (150, 9000, 5_000_000, Some(sample(10_000_000, 150))),
        ] {
            let mut tracker = Tracker::default();
            let first = sample(peak, rtt);
            observe(&mut tracker, &first, true, loss, true);
            if let Some(s) = intervening {
                observe(&mut tracker, &s, false, 0, true);
            }
            assert_eq!(observe(&mut tracker, &first, true, 0, true), None);
        }
    }

    #[test]
    fn app_limited_and_ineligible_rounds_cannot_lower_bandwidth() {
        for app_limited in [false, true] {
            let mut tracker = Tracker::default();
            let mut lower = sample(5_000_000, 150);
            lower.is_app_limited = app_limited;
            observe(&mut tracker, &lower, true, 9000, app_limited);
            assert_eq!(observe(&mut tracker, &lower, true, 0, true), None);
        }
        let mut tracker = Tracker::default();
        let lower = sample(5_000_000, 150);
        observe(&mut tracker, &lower, true, 9000, true);
        // A mode/policer change at the boundary also prevents a decision.
        assert_eq!(observe(&mut tracker, &lower, true, 0, false), None);
    }
}
