//! CUBIC congestion window control. Windows are in bytes, time is in seconds; only new cumulative ACKs advance the curve.
use std::time::Duration;

const BETA: f64 = 0.7;
const SCALE: f64 = 0.4;
const ALPHA: f64 = 3.0 * (1.0 - BETA) / (1.0 + BETA);

#[derive(Debug, Default)]
pub(crate) struct Cubic {
    epoch: Option<Duration>,
    paused: Option<Duration>,
    maximum: f64,
    prior: f64,
    origin: f64,
    k: f64,
    estimate: f64,
    credit: f64,
    timeout_epoch: bool,
}

impl Cubic {
    pub(crate) fn resize_mss(&mut self, old: usize, new: usize) {
        let ratio = new as f64 / old as f64;
        self.maximum *= ratio;
        self.prior *= ratio;
        self.origin *= ratio;
        self.estimate *= ratio;
        self.credit *= ratio;
    }
    /// RFC 9438 §4.6 permits reducing cwnd from the validated cwnd, provided cwnd does not grow while application-limited.
    /// Fast recovery does not reduce further as batched cumulative ACKs drain FlightSize; RTO still uses actual bytes in flight.
    pub fn loss(&mut self, window: usize, flight: usize, mss: usize, timeout: bool) -> usize {
        let window = window as f64;
        self.prior = window;
        self.maximum = if window < self.maximum {
            window * (1.0 + BETA) / 2.0
        } else {
            window
        };
        self.epoch = None;
        self.paused = None;
        self.credit = 0.0;
        self.timeout_epoch = timeout;
        let basis = if timeout { flight } else { window as usize };
        (basis.saturating_mul(7) / 10).max(2 * mss)
    }

    pub fn pause(&mut self, now: Duration) {
        if self.epoch.is_some() {
            self.paused.get_or_insert(now);
        }
    }

    pub fn ack(
        &mut self,
        now: Duration,
        acked: usize,
        window: usize,
        mss: usize,
        rtt: Duration,
        window_limited: bool,
    ) -> usize {
        if !window_limited {
            self.pause(now);
            return window;
        }
        if acked == 0 || mss == 0 || window == 0 {
            return window;
        }
        let current = window as f64;
        let unit = mss as f64;
        let epoch = if let Some(epoch) = self.epoch {
            let epoch = if let Some(paused) = self.paused.take() {
                epoch.saturating_add(now.saturating_sub(paused))
            } else {
                epoch
            };
            self.epoch = Some(epoch);
            epoch
        } else {
            if self.timeout_epoch || self.maximum < current {
                self.maximum = current;
                self.k = 0.0;
            } else {
                self.k = ((self.maximum - current) / (SCALE * unit)).cbrt();
            }
            if self.prior == 0.0 {
                self.prior = current;
            }
            self.origin = self.maximum;
            self.estimate = current;
            self.credit = 0.0;
            self.timeout_epoch = false;
            self.paused = None;
            self.epoch = Some(now);
            now
        };
        let elapsed = now.saturating_sub(epoch).as_secs_f64();
        let curve = |time: f64| SCALE * unit * (time - self.k).powi(3) + self.origin;
        let alpha = if self.estimate >= self.prior {
            1.0
        } else {
            ALPHA
        };
        self.estimate += alpha * acked as f64 * unit / current;
        let next = if curve(elapsed) < self.estimate {
            self.credit = 0.0;
            self.estimate.floor().max(current)
        } else {
            let target = curve(elapsed + rtt.as_secs_f64()).clamp(current, 1.5 * current);
            // Account by acknowledged bytes to prevent ACK splitting from inflating growth while remaining compatible with delayed and stretch ACKs.
            self.credit += (target - current) * acked as f64 / current;
            let increase = self.credit.floor();
            self.credit -= increase;
            current + increase
        };
        // Per-RTT projected target is capped at 1.5x the current window; integer rounding must not exceed slow-start growth.
        (next as usize)
            .max(window)
            .min(window.saturating_add(acked / 2 + 1))
            .min((1 << 30) - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }
    #[test]
    fn multiplicative_decrease_and_fast_convergence_use_distinct_windows() {
        let mut cc = Cubic::default();
        assert_eq!(cc.loss(100_000, 100_000, 1000, false), 70_000);
        assert_eq!(cc.maximum, 100_000.0);
        assert_eq!(cc.loss(80_000, 40_000, 1000, false), 56_000);
        assert_eq!(cc.maximum, 68_000.0);
        assert_eq!(cc.prior, 80_000.0);
        assert_eq!(cc.loss(1000, 1000, 1000, true), 2000);
    }
    #[test]
    fn reno_friendly_growth_is_based_on_acknowledged_bytes() {
        let mut cc = Cubic::default();
        cc.loss(100_000, 100_000, 1000, false);
        let window = cc.ack(ms(0), 10_000, 70_000, 1000, ms(100), true);
        assert_eq!(window, 70_075);
        let mut divided = Cubic::default();
        divided.loss(100_000, 100_000, 1000, false);
        let mut partial = 70_000;
        for _ in 0..100 {
            partial = divided.ack(ms(0), 100, partial, 1000, ms(100), true);
        }
        assert!(partial.abs_diff(window) <= 2);
    }
    #[test]
    fn application_pause_is_excluded_from_cubic_time() {
        let mut first = Cubic::default();
        let mut second = Cubic::default();
        for cc in [&mut first, &mut second] {
            cc.loss(100_000, 100_000, 1000, false);
            cc.ack(ms(0), 1000, 70_000, 1000, ms(100), true);
        }
        first.pause(ms(100));
        assert_eq!(
            first.ack(ms(100_000), 1000, 70_000, 1000, ms(100), false),
            70_000
        );
        let resumed = first.ack(ms(100_100), 1000, 70_000, 1000, ms(100), true);
        assert_eq!(
            resumed,
            second.ack(ms(100), 1000, 70_000, 1000, ms(100), true)
        );
    }
    #[test]
    fn timeout_restarts_curve_at_epoch_window_and_zero_k() {
        let mut cc = Cubic::default();
        cc.loss(100_000, 100_000, 1000, true);
        cc.ack(ms(1000), 1000, 70_000, 1000, ms(100), true);
        assert_eq!(cc.k, 0.0);
        assert_eq!(cc.origin, 70_000.0);
    }
    #[test]
    fn long_elapsed_time_never_produces_a_burst_without_ack_credit() {
        let mut cc = Cubic::default();
        cc.loss(100_000, 100_000, 1000, false);
        let first = cc.ack(ms(0), 1000, 70_000, 1000, ms(100), true);
        let later = cc.ack(
            Duration::from_secs(1_000_000),
            1000,
            first,
            1000,
            ms(100),
            true,
        );
        assert!(later >= first && later <= first + 501);
        assert_eq!(
            cc.ack(
                Duration::from_secs(1_000_001),
                0,
                later,
                1000,
                ms(100),
                true
            ),
            later
        );
    }

    #[test]
    fn mss_change_preserves_curve_in_segment_units() {
        let mut original = Cubic::default();
        let mut smaller = Cubic::default();
        for cc in [&mut original, &mut smaller] {
            cc.loss(100_000, 100_000, 1000, false);
            cc.ack(ms(0), 2000, 70_000, 1000, ms(100), true);
        }
        smaller.resize_mss(1000, 500);
        let old = original.ack(ms(2000), 2000, 70_015, 1000, ms(100), true);
        let new = smaller.ack(ms(2000), 1000, 35_007, 500, ms(100), true);
        assert!(new.abs_diff(old / 2) <= 2);
    }
}
