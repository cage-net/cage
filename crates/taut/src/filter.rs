//! Windowed max filter (Kathleen Nichols' algorithm), ported from Google QUICHE
//! `windowed_filter.h` (BSD-3-Clause; see `LICENSE-BSD-3-CLAUSE`).

/// Sample ordered by `key`; a zero key marks an empty slot.
pub(super) trait Sample: Copy + Default {
    fn key(&self) -> u64;
}

impl Sample for u64 {
    fn key(&self) -> u64 {
        *self
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry<V> {
    sample: V,
    time: u64,
}

/// Tracks the best, second and third best maxima over a window measured in rounds.
#[derive(Debug, Clone)]
pub(super) struct MaxFilter<V> {
    window: u64,
    estimates: [Entry<V>; 3],
}

impl<V: Sample> MaxFilter<V> {
    pub(super) fn new(window: u64) -> Self {
        Self {
            window,
            estimates: [Entry::default(); 3],
        }
    }

    pub(super) fn best(&self) -> V {
        self.estimates[0].sample
    }

    pub(super) fn update(&mut self, sample: V, time: u64) {
        if self.estimates[0].sample.key() == 0
            || sample.key() >= self.estimates[0].sample.key()
            || time.saturating_sub(self.estimates[2].time) > self.window
        {
            self.reset(sample, time);
            return;
        }

        let entry = Entry { sample, time };
        if sample.key() >= self.estimates[1].sample.key() {
            self.estimates[1] = entry;
            self.estimates[2] = entry;
        } else if sample.key() >= self.estimates[2].sample.key() {
            self.estimates[2] = entry;
        }

        // The best estimate expired; promote the second and third best.
        if time.saturating_sub(self.estimates[0].time) > self.window {
            self.estimates[0] = self.estimates[1];
            self.estimates[1] = self.estimates[2];
            self.estimates[2] = entry;
            if time.saturating_sub(self.estimates[0].time) > self.window {
                self.estimates[0] = self.estimates[1];
                self.estimates[1] = self.estimates[2];
            }
            return;
        }
        if self.estimates[1].sample.key() == self.estimates[0].sample.key()
            && time.saturating_sub(self.estimates[1].time) > self.window / 4
        {
            self.estimates[1] = entry;
            self.estimates[2] = entry;
            return;
        }
        if self.estimates[2].sample.key() == self.estimates[1].sample.key()
            && time.saturating_sub(self.estimates[2].time) > self.window / 2
        {
            self.estimates[2] = entry;
        }
    }

    pub(super) fn reset(&mut self, sample: V, time: u64) {
        self.estimates = [Entry { sample, time }; 3];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expires_best_after_window() {
        let mut filter = MaxFilter::<u64>::new(10);
        filter.update(100, 1);
        filter.update(50, 5);
        filter.update(40, 9);
        assert_eq!(filter.best(), 100);
        filter.update(30, 12);
        assert!(filter.best() < 100);
        filter.update(200, 13);
        assert_eq!(filter.best(), 200);
    }
}
