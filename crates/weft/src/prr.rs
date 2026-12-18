//! RFC 6937 PRR-SSRB. Grants recovery send allowance per newly delivered byte, accounting for new transmissions and retransmissions in a single ledger.

#[derive(Debug)]
pub(crate) struct Prr {
    flight: usize,
    delivered: usize,
    out: usize,
    allowance: usize,
}

impl Prr {
    pub fn new(flight: usize, mss: usize) -> Self {
        Self {
            flight: flight.max(1),
            delivered: 0,
            out: 0,
            allowance: mss,
        }
    }

    pub fn acknowledge(&mut self, delivered: usize, pipe: usize, threshold: usize, mss: usize) {
        if delivered == 0 {
            return;
        }
        self.delivered = self.delivered.saturating_add(delivered);
        self.allowance = if pipe > threshold {
            let target = (self.delivered as u128 * threshold as u128).div_ceil(self.flight as u128);
            (target.min(usize::MAX as u128) as usize).saturating_sub(self.out)
        } else {
            let limit = self
                .delivered
                .saturating_sub(self.out)
                .max(delivered)
                .saturating_add(mss);
            threshold.saturating_sub(pipe).min(limit)
        };
        // Do not stall the first repair on entering recovery due to ACK aggregation or Pipe still exceeding the target window.
        if self.out == 0 {
            self.allowance = self.allowance.max(mss);
        }
    }

    pub fn allowance(&self) -> usize {
        self.allowance
    }

    pub fn transmit(&mut self, bytes: usize) {
        self.out = self.out.saturating_add(bytes);
        self.allowance = self.allowance.saturating_sub(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proportional_reduction_counts_all_sends_and_rounds_up() {
        let mut prr = Prr::new(20_000, 1000);
        assert_eq!(prr.allowance(), 1000);
        prr.transmit(1000);
        prr.acknowledge(3000, 16_000, 10_000, 1000);
        assert_eq!(prr.allowance(), 500);
        prr.transmit(500);
        prr.acknowledge(1, 15_999, 10_000, 1000);
        assert_eq!(prr.allowance(), 1);
        prr.transmit(1);
        prr.acknowledge(0, 15_999, 10_000, 1000);
        assert_eq!(prr.allowance(), 0);
    }

    #[test]
    fn slow_start_bound_limits_bursts_and_catches_up_after_large_loss() {
        let mut prr = Prr::new(20_000, 1000);
        prr.transmit(1000);
        prr.acknowledge(3000, 4000, 10_000, 1000);
        assert_eq!(prr.allowance(), 4000);
        prr.transmit(4000);
        prr.acknowledge(0, 8000, 10_000, 1000);
        assert_eq!(prr.allowance(), 0);
        prr.acknowledge(1000, 9000, 10_000, 1000);
        assert_eq!(prr.allowance(), 1000);
        prr.transmit(1000);
        prr.acknowledge(1000, 10_000, 10_000, 1000);
        assert_eq!(prr.allowance(), 0);
    }
}
