//! Policer detection modeled after Linux `tcp_bbr.c` long-term bandwidth sampling (`lt_bw`).
//!
//! A token-bucket policer forwards traffic at a fixed rate and drops excess packets without building a
//! queue. BBR's max filter captures inflated samples during token-bucket bursts, causing the sender to
//! pace above the policed rate with persistent packet loss. Starting from the first loss, delivery rate
//! and loss ratio are tracked over multi-round intervals; when the loss ratio meets the threshold and two
//! consecutive intervals yield consistent rates, a policer is declared, pacing locks to that rate without
//! gain cycling, and bandwidth probing resumes after an active period. Sampling runs only in ProbeBW:
//! overshoot loss during Startup and Drain is not evidence of a policer.
//!
//! Random loss can satisfy the same condition, and because delivery rate excludes lost bytes, pacing at
//! that rate would spiral downward interval by interval. The two differ when sending below the policed
//! rate: a policer stops dropping packets, whereas random loss does not. We therefore separately count
//! packets sent no faster than the previous interval's delivery rate; once enough slow packets exist, a
//! policer is declared only if their loss ratio is low. With a large token bucket, the bandwidth estimate
//! far exceeds the policed rate so even ProbeBW's drain phase stays above it and few slow packets occur;
//! in that indistinguishable case we fall back to Linux's 20% loss threshold, lowering it to 5% when
//! distinguishable. Every declaration is verified over several rounds; if loss remains high at the
//! policed rate, the verdict is revoked and sampling pauses. When slow samples are scarce and loss is
//! below 20%, two consistent intervals trigger an active four-round trial at the candidate rate,
//! confirming the policer only if loss drops; failed trials pause sampling. Clear queue growth cancels
//! sampling and active verdicts to avoid sustaining a standing queue at an inflated rate.
//!
//! Per-interval delivery rates include pauses during recovery and typically underestimate the true limit
//! by ~10%; shallow-queue bottlenecks that drop on overload also trigger detection with an even wider
//! gap. After verification passes, we therefore probe at 9/8 of the policed rate for one round at regular
//! intervals: zero/low loss raises the rate and probes again sooner, while loss keeps the rate and defers
//! the next probe. Between probes, cruise intervals check loss ratio and lower the rate to the interval's
//! delivery rate on excess loss; a sharp drop in delivery rate no longer resembles a policer, revoking
//! the verdict and pausing sampling. If loss fails to drop in the interval after a downgrade, the verdict
//! is also revoked: when competing in a shared shallow queue, loss is independent of our own rate and
//! repeated downgrades would only cede bandwidth.
//!
//! Competition in a shared shallow queue also triggers trials and verifications, each low-rate trial
//! yielding bandwidth that is hard to reclaim. Each failed verification or trial doubles the sampling
//! cooldown up to a cap; sustaining a full active period resets the cooldown back to the minimum.
//!
//! When an active verdict expires and probing resumes, refilled token-bucket bursts inflate the bandwidth
//! estimate again and cause heavier loss until re-detection. If the newly measured rate matches the last
//! verified policer rate, a single interval restores the verdict without re-verification and doubles the
//! active duration up to a cap.

use std::collections::VecDeque;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

use crate::sampler::bandwidth_from_delta;

/// Minimum and maximum number of rounds covered by one sampling interval.
const INTERVAL_MIN_ROUNDS: u64 = 4;
const INTERVAL_MAX_ROUNDS: u64 = 4 * INTERVAL_MIN_ROUNDS;
/// Loss ratio required for detection; falls back to Linux's threshold when random loss is indistinguishable.
const LOSS_THRESHOLD: f64 = 0.05;
const INDISTINCT_LOSS_THRESHOLD: f64 = 0.2;
/// Verification duration in rounds and the maximum tolerable loss ratio during verification.
const VERIFY_ROUNDS: u64 = 4;
const VERIFY_LOSS: f64 = LOSS_THRESHOLD / 2.0;
const CONSISTENT_DIVISOR: u64 = 8;
const CONSISTENT_DIFFERENCE: u64 = 500;
/// Active duration in rounds before re-probing; doubles up to the cap when the same rate is re-confirmed.
const ACTIVE_ROUNDS: u64 = 48;
const MAX_ACTIVE_ROUNDS: u64 = 4 * ACTIVE_ROUNDS;
/// Maximum number of doublings for the sampling cooldown after failed verdicts or trials.
const MAX_BACKOFF: u32 = 4;
/// Minimum slow-paced packets needed to distinguish a policer from random loss; also the minimum packet count for probes.
const SLOW_MIN_PACKETS: u64 = 100;
/// Rounds between 9/8 rate probes after verification: longer after loss, shorter after a clean probe.
const PROBE_EVERY_ROUNDS: u64 = 16;
const RAISE_EVERY_ROUNDS: u64 = 4;
/// Length of each cruise loss-monitoring interval in rounds while active.
const CRUISE_ROUNDS: u64 = 4;
/// Number of send-phase boundaries retained, large enough to cover packets in flight.
const PHASES: usize = 64;

#[derive(Debug, Clone, Default)]
pub(crate) struct Policer {
    sampling: bool,
    active: bool,
    verified: bool,
    /// Remaining rounds to pause sampling after a verdict is revoked.
    cooldown: u64,
    /// Consecutive failed verdicts/trials, determining cooldown duration.
    failures: u32,
    rounds: u64,
    bandwidth: u64,
    /// Active trial at a candidate rate so slow samples do not depend on recovery cwnd caps.
    testing_rate: Option<u64>,
    /// Last verified policer rate and the active duration in rounds for the current verdict.
    confirmed: u64,
    active_rounds: u64,
    start: Option<Instant>,
    delivered: u64,
    lost: u64,
    /// Acked and lost counts for slow-paced packets in the current interval.
    slow_acked: u64,
    slow_lost: u64,
    probe: Probe,
    next_probe: u64,
    /// Acked and lost counts for packets sent during the current probe.
    probe_acked: u64,
    probe_lost: u64,
    /// Starting round of the current cruise interval, plus acked and lost counts for packets sent at the policed rate.
    cruise_round: u64,
    cruise_acked: u64,
    cruise_lost: u64,
    /// Loss ratio of the interval that triggered the last downgrade; `None` before downgrading or once loss subsides.
    downgrade_loss: Option<f64>,
    /// First packet number and class of each send phase.
    phases: VecDeque<(u64, Class)>,
    // Pause measurement during drains or brief supply gaps, keeping the confirmed rate without treating voluntary slowdowns as probe failures.
    paused: bool,
    limited_rounds: u64,
    last_packet: Option<u64>,
    sample_floor: u64,
    excluded_delivered: u64,
    excluded_lost: u64,
    #[cfg(test)]
    pub(crate) activations: u32,
    #[cfg(test)]
    pub(crate) diagnostics: Diagnostics,
    #[cfg(test)]
    pub(crate) disable_trials: bool,
    #[cfg(test)]
    pub(crate) legacy_downgrade: bool,
    #[cfg(test)]
    pub(crate) legacy_backoff: bool,
    #[cfg(test)]
    pub(crate) legacy_sampling: bool,
    /// Keep legacy ProbeRTT/app-limited behavior to compare against the new pause rule.
    #[cfg(test)]
    pub(crate) legacy_pause: bool,
}

#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub(crate) struct Diagnostics {
    pub(crate) trials: u32,
    pub(crate) trial_time: Duration,
    pub(crate) trial_rounds: u64,
    pub(crate) queue_resets: u32,
    pub(crate) active_queue_resets: u32,
    trial_started: Option<Instant>,
    pub(crate) trial_confirms: u32,
    pub(crate) verify_passes: u32,
    pub(crate) verify_failures: u32,
    pub(crate) downgrades: u32,
    pub(crate) raises: u32,
    pub(crate) collapses: u32,
    pub(crate) expiries: u32,
    pub(crate) resumes: u32,
    pub(crate) persistent_losses: u32,
}

#[cfg(test)]
impl Diagnostics {
    pub(crate) fn trial_duration(&self, now: Instant) -> Duration {
        self.trial_time
            + self
                .trial_started
                .map_or(Duration::ZERO, |start| now.saturating_duration_since(start))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Probe {
    #[default]
    Idle,
    Sending,
    /// Probe packets are still awaiting acknowledgment.
    Awaiting,
}

/// Classification of sent packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    // Packets sent before a pause must not mix into a new measurement interval after resuming.
    Excluded,
    Normal,
    /// Sent no faster than the previous interval's delivery rate while inactive.
    Slow,
    /// Probe sent while a policer verdict is active.
    Probe,
}

/// Per-ACK-event information relevant to policer sampling.
#[derive(Clone, Copy)]
pub(crate) struct Event<'a> {
    pub(crate) now: Instant,
    /// Packet numbers and byte sizes acked and lost in this event.
    pub(crate) acked: &'a [(u64, u64)],
    pub(crate) lost: &'a [(u64, u64)],
    pub(crate) round_start: bool,
    pub(crate) app_limited: bool,
    /// Cumulative acked and lost bytes.
    pub(crate) delivered: u64,
    pub(crate) lost_bytes: u64,
    pub(crate) probing_bandwidth: bool,
    /// Full-round minimum RTT rose significantly; unlike token-bucket drops, let ProbeBW drain the queue first.
    pub(crate) queue_growth: bool,
}

impl Policer {
    /// Read-only phase for diagnostics outside the hot path. A candidate rate
    /// is not equivalent to a verified policer.
    pub(crate) fn diagnostic_phase(&self) -> &'static str {
        if self.active && self.verified {
            if self.paused { "paused" } else { "verified" }
        } else if self.active {
            "verify"
        } else if self.testing_rate.is_some() {
            "trial"
        } else if self.sampling {
            "sampling"
        } else {
            "idle"
        }
    }

    /// Target sending rate when a policer is active (slightly elevated during upward probes).
    pub(crate) fn bandwidth(&self) -> Option<u64> {
        // Keep a verified cap during ProbeRTT, but do not run 9/8 probes or unverified low-rate trials.
        if self.paused {
            return self.active.then_some(self.bandwidth);
        }
        match (self.active, self.probe) {
            (false, _) => self.testing_rate,
            (true, Probe::Sending) => Some(self.bandwidth / 8 * 9),
            (true, _) => Some(self.bandwidth),
        }
    }

    /// Records the class of a newly sent packet.
    pub(crate) fn on_packet_sent(&mut self, packet_number: u64, pacing_rate: u64) {
        self.last_packet = Some(packet_number);
        let reference = if self.bandwidth > 0 {
            self.bandwidth
        } else {
            self.confirmed
        };
        let class = if self.active {
            if self.probe == Probe::Sending && !self.paused {
                Class::Probe
            } else {
                Class::Normal
            }
        } else if pacing_rate <= reference {
            Class::Slow
        } else {
            Class::Normal
        };
        if self.phases.back().is_none_or(|&(_, last)| last != class) {
            if self.phases.len() == PHASES {
                self.phases.pop_front();
            }
            self.phases.push_back((packet_number, class));
        }
    }

    fn class(&self, packet_number: u64) -> Class {
        if packet_number < self.sample_floor {
            return Class::Excluded;
        }
        let index = self
            .phases
            .partition_point(|&(first, _)| first <= packet_number);
        if index == 0 {
            Class::Normal
        } else {
            self.phases[index - 1].1
        }
    }

    /// Processes one ACK event; returns `true` when exiting policed pacing so bandwidth probing should restart.
    pub(crate) fn on_event(&mut self, event: &Event) -> bool {
        // ACKs can arrive across a pause boundary. Subtract only later delivery/loss from pre-boundary packets
        // so they do not pollute the new interval's rate or packet classes; cumulative counters and restart_interval baselines stay aligned.
        self.excluded_delivered += event
            .acked
            .iter()
            .filter(|p| p.0 < self.sample_floor)
            .map(|p| p.1)
            .sum::<u64>();
        self.excluded_lost += event
            .lost
            .iter()
            .filter(|p| p.0 < self.sample_floor)
            .map(|p| p.1)
            .sum::<u64>();
        let event = &Event {
            delivered: event.delivered.saturating_sub(self.excluded_delivered),
            lost_bytes: event.lost_bytes.saturating_sub(self.excluded_lost),
            ..*event
        };
        // Persistent queuing remains evidence to revoke a policer verdict and must not be masked by pause rules.
        if event.queue_growth {
            let was_limited = self.bandwidth().is_some();
            if was_limited {
                tracing::debug!(
                    rate = self.bandwidth * 8,
                    verified = self.verified,
                    "full-round RTT rose; revoking policer verdict or trial"
                );
            }
            #[cfg(test)]
            {
                self.diagnostics.queue_resets += u32::from(was_limited);
                self.diagnostics.active_queue_resets += u32::from(self.active && self.verified);
            }
            self.reset(event);
            return was_limited;
        }
        // Legacy sampling deliberately lets Startup participate to preserve that test knob's full historical behavior.
        #[cfg(test)]
        let pause_enabled = !self.legacy_sampling && !self.legacy_pause;
        #[cfg(not(test))]
        let pause_enabled = true;
        if pause_enabled
            && ((!event.probing_bandwidth && (self.active || self.testing_rate.is_some()))
                || (event.app_limited
                    && (self.active || self.testing_rate.is_some() || self.sampling)))
        {
            let trial = self.testing_rate.is_some();
            self.paused = true;
            if self.probe != Probe::Idle {
                // Discard probes interrupted by an active drain and retry on resume without failure backoff.
                self.probe = Probe::Idle;
                self.next_probe = self.rounds;
            }
            if event.probing_bandwidth && event.app_limited {
                self.limited_rounds += u64::from(event.round_start);
                // Sustained supply starvation cannot keep stale candidates or caps indefinitely; brief pauses only restart the interval.
                if self.limited_rounds >= INTERVAL_MIN_ROUNDS {
                    let limited = self.active || trial;
                    self.reset(event);
                    self.confirmed = 0;
                    return limited;
                }
            }
            if self.testing_rate.is_some() || (self.active && !self.verified) {
                // Unverified low-rate trials must not stay rate-limited across an active drain, which would cede extra bandwidth.
                // Keep the candidate for later comparison and cancel this trial without recording a failure or backoff.
                let candidate = self.bandwidth;
                self.reset(event);
                self.bandwidth = candidate;
                return true;
            }
            return trial;
        }
        if self.paused {
            self.paused = false;
            self.limited_rounds = 0;
            self.sample_floor = self.last_packet.map_or(0, |n| n.saturating_add(1));
            // Keep drain duration out of the rate denominator; unverified states restart a full qualifying round sequence.
            if self.active && self.verified {
                self.restart_cruise(event);
            } else {
                self.restart_interval(event);
            }
            return false;
        }
        if let Some(rate) = self.testing_rate {
            if event.app_limited {
                self.reset(event);
                return true;
            }
            for &(number, _) in event.acked {
                self.slow_acked += u64::from(self.class(number) == Class::Slow);
            }
            for &(number, _) in event.lost {
                self.slow_lost += u64::from(self.class(number) == Class::Slow);
            }
            self.rounds += u64::from(event.round_start);
            #[cfg(test)]
            {
                self.diagnostics.trial_rounds += u64::from(event.round_start);
            }
            if self.rounds < VERIFY_ROUNDS {
                return false;
            }
            let total = self.slow_acked + self.slow_lost;
            self.testing_rate = None;
            #[cfg(test)]
            self.finish_trial(event.now);
            if total >= SLOW_MIN_PACKETS && (self.slow_lost as f64) < VERIFY_LOSS * total as f64 {
                self.activate(rate, event);
                self.verified = true;
                self.confirmed = rate;
                self.active_rounds = ACTIVE_ROUNDS;
                self.next_probe = RAISE_EVERY_ROUNDS;
                self.restart_cruise(event);
                #[cfg(test)]
                {
                    self.diagnostics.trial_confirms += 1;
                }
                tracing::debug!(rate = rate * 8, "low-rate trial confirmed policer");
                return false;
            }
            self.reset(event);
            self.back_off();
            tracing::debug!(rate = rate * 8, total, "low-rate trial did not confirm policer");
            return true;
        }
        if self.active {
            for &(packet_number, _) in event.acked {
                match self.class(packet_number) {
                    Class::Probe => self.probe_acked += 1,
                    Class::Normal => self.cruise_acked += 1,
                    Class::Slow | Class::Excluded => {}
                }
            }
            for &(packet_number, _) in event.lost {
                match self.class(packet_number) {
                    Class::Probe => self.probe_lost += 1,
                    Class::Normal => self.cruise_lost += 1,
                    Class::Slow | Class::Excluded => {}
                }
            }
            if !event.round_start {
                return false;
            }
            self.rounds += 1;
            if !self.verified {
                // Packets acked during the first round were still sent at the pre-verdict rate and are excluded from verification.
                if self.rounds == 1 {
                    self.delivered = event.delivered;
                    self.lost = event.lost_bytes;
                }
                if self.rounds <= VERIFY_ROUNDS {
                    return false;
                }
                let delivered = event.delivered - self.delivered;
                let lost = event.lost_bytes - self.lost;
                if lost as f64 >= VERIFY_LOSS * (delivered + lost) as f64 {
                    #[cfg(test)]
                    {
                        self.diagnostics.verify_failures += 1;
                    }
                    tracing::debug!(rate = self.bandwidth * 8, lost, delivered, "revoking policer verdict");
                    self.reset(event);
                    self.confirmed = 0;
                    self.back_off();
                    return true;
                }
                self.verified = true;
                #[cfg(test)]
                {
                    self.diagnostics.verify_passes += 1;
                }
                self.confirmed = self.bandwidth;
                self.next_probe = self.rounds + RAISE_EVERY_ROUNDS;
                self.restart_cruise(event);
            }
            if self.probe == Probe::Idle && self.rounds >= self.cruise_round + CRUISE_ROUNDS {
                if self.cruise_check(event) {
                    return true;
                }
            }
            match self.probe {
                Probe::Idle if self.rounds >= self.next_probe => {
                    self.probe = Probe::Sending;
                    self.probe_acked = 0;
                    self.probe_lost = 0;
                }
                Probe::Idle => {}
                Probe::Sending => self.probe = Probe::Awaiting,
                Probe::Awaiting => {
                    self.probe = Probe::Idle;
                    let total = self.probe_acked + self.probe_lost;
                    if total >= SLOW_MIN_PACKETS
                        && (self.probe_lost as f64) < VERIFY_LOSS * total as f64
                    {
                        self.bandwidth = self.bandwidth / 8 * 9;
                        self.confirmed = self.bandwidth;
                        self.next_probe = self.rounds + RAISE_EVERY_ROUNDS;
                        #[cfg(test)]
                        {
                            self.diagnostics.raises += 1;
                        }
                        tracing::debug!(rate = self.bandwidth * 8, "raising policer rate");
                    } else {
                        self.next_probe = self.rounds + PROBE_EVERY_ROUNDS;
                    }
                    self.restart_cruise(event);
                }
            }
            if event.probing_bandwidth && self.rounds >= self.active_rounds {
                #[cfg(test)]
                {
                    self.diagnostics.expiries += 1;
                }
                tracing::debug!(rate = self.bandwidth * 8, "policer verdict expired; resuming bandwidth probing");
                // Completed a full active period, confirming a real policer; reset failure backoff to the shortest cooldown.
                self.failures = 0;
                self.reset(event);
                return true;
            }
            return false;
        }
        if self.cooldown > 0 {
            if event.round_start {
                self.cooldown -= 1;
            }
            return false;
        }
        // Overshoot loss in Startup/Drain is not policer evidence, and low-rate trials there cede bandwidth hardest to reclaim.
        #[cfg(test)]
        let probing = event.probing_bandwidth || self.legacy_sampling;
        #[cfg(not(test))]
        let probing = event.probing_bandwidth;
        if !probing {
            if self.sampling {
                self.reset(event);
            }
            return false;
        }
        if !self.sampling {
            if event.lost.is_empty() {
                return false;
            }
            self.restart_interval(event);
            self.sampling = true;
        }
        if event.app_limited {
            self.reset(event);
            return false;
        }
        for &(packet_number, _) in event.acked {
            self.slow_acked += u64::from(self.class(packet_number) == Class::Slow);
        }
        for &(packet_number, _) in event.lost {
            self.slow_lost += u64::from(self.class(packet_number) == Class::Slow);
        }
        if event.round_start {
            self.rounds += 1;
        }
        if self.rounds < INTERVAL_MIN_ROUNDS {
            return false;
        }
        if self.rounds > INTERVAL_MAX_ROUNDS {
            self.reset(event);
            return false;
        }
        // Close each interval on loss, when delivery rate best reflects the policer's limit.
        if event.lost.is_empty() {
            return false;
        }
        let delivered = event.delivered - self.delivered;
        let lost = event.lost_bytes - self.lost;
        if delivered == 0 || (lost as f64) < LOSS_THRESHOLD * delivered as f64 {
            return false;
        }
        let Some(elapsed) = self
            .start
            .map(|start| event.now.saturating_duration_since(start))
        else {
            return false;
        };
        if elapsed.as_millis() < 1 {
            return false;
        }
        let bandwidth = bandwidth_from_delta(delivered, elapsed);
        let slow = self.slow_acked + self.slow_lost;
        let distinct = slow >= SLOW_MIN_PACKETS;
        if distinct && self.slow_lost as f64 >= VERIFY_LOSS * slow as f64 {
            return false;
        }
        if !distinct && (lost as f64) < INDISTINCT_LOSS_THRESHOLD * delivered as f64 {
            #[cfg(test)]
            if self.disable_trials {
                return false;
            }
            if consistent(bandwidth, self.bandwidth) {
                self.bandwidth = bandwidth.min(self.bandwidth);
                self.testing_rate = Some(self.bandwidth);
                #[cfg(test)]
                {
                    self.diagnostics.trials += 1;
                    self.diagnostics.trial_started = Some(event.now);
                }
                tracing::debug!(rate = self.bandwidth * 8, "starting low-rate policer trial");
            } else {
                self.bandwidth = bandwidth;
            }
            self.restart_interval(event);
            return false;
        }
        self.interval_done(bandwidth, event);
        false
    }

    fn interval_done(&mut self, bandwidth: u64, event: &Event) {
        if consistent(bandwidth, self.confirmed) {
            self.activate((bandwidth + self.confirmed) / 2, event);
            self.verified = true;
            self.active_rounds = (2 * self.active_rounds).min(MAX_ACTIVE_ROUNDS);
            #[cfg(test)]
            {
                self.diagnostics.resumes += 1;
            }
            tracing::debug!(
                rate = self.bandwidth * 8,
                rounds = self.active_rounds,
                "resuming policer verdict"
            );
            return;
        }
        if consistent(bandwidth, self.bandwidth) {
            self.activate((bandwidth + self.bandwidth) / 2, event);
            self.active_rounds = ACTIVE_ROUNDS;
            tracing::debug!(rate = self.bandwidth * 8, "policer detected");
            return;
        }
        self.bandwidth = bandwidth;
        self.restart_interval(event);
    }

    /// Checks the cruise interval's loss ratio while active; returns `true` if the verdict was revoked.
    fn cruise_check(&mut self, event: &Event) -> bool {
        let total = self.cruise_acked + self.cruise_lost;
        let elapsed = self
            .start
            .map(|start| event.now.saturating_duration_since(start));
        if let Some(elapsed) = elapsed
            && total >= SLOW_MIN_PACKETS
            && self.cruise_lost as f64 >= VERIFY_LOSS * total as f64
            && elapsed.as_millis() >= 1
        {
            let rate = bandwidth_from_delta(event.delivered - self.delivered, elapsed);
            if rate * 4 < self.bandwidth * 3 {
                tracing::debug!(
                    rate = self.bandwidth * 8,
                    delivered = rate * 8,
                    "delivery rate collapsed; revoking policer verdict"
                );
                #[cfg(test)]
                {
                    self.diagnostics.collapses += 1;
                }
                self.reset(event);
                self.confirmed = 0;
                self.back_off();
                return true;
            }
            let loss = self.cruise_lost as f64 / total as f64;
            // Under a token-bucket policer, lowering to the delivery rate should reduce loss; if loss persists,
            // it stems from a shared queue or random drops unrelated to our rate, so further downgrades only cede bandwidth.
            #[cfg(test)]
            let previous = self.downgrade_loss.filter(|_| !self.legacy_downgrade);
            #[cfg(not(test))]
            let previous = self.downgrade_loss;
            if previous.is_some_and(|previous| loss >= previous) {
                tracing::debug!(
                    rate = self.bandwidth * 8,
                    loss,
                    "loss persisted after rate downgrade; revoking policer verdict"
                );
                #[cfg(test)]
                {
                    self.diagnostics.persistent_losses += 1;
                }
                self.reset(event);
                self.confirmed = 0;
                self.back_off();
                return true;
            }
            self.downgrade_loss = None;
            if rate < self.bandwidth {
                self.downgrade_loss = Some(loss);
                self.bandwidth = rate;
                self.confirmed = rate;
                #[cfg(test)]
                {
                    self.diagnostics.downgrades += 1;
                }
                tracing::debug!(rate = rate * 8, "lowering policer rate");
            }
        } else {
            self.downgrade_loss = None;
        }
        self.restart_cruise(event);
        false
    }

    /// Pauses sampling after a failed verification or trial, doubling the cooldown each time.
    fn back_off(&mut self) {
        #[cfg(test)]
        let failures = if self.legacy_backoff {
            0
        } else {
            self.failures
        };
        #[cfg(not(test))]
        let failures = self.failures;
        self.cooldown = ACTIVE_ROUNDS << failures.min(MAX_BACKOFF);
        self.failures = self.failures.saturating_add(1);
    }

    fn restart_cruise(&mut self, event: &Event) {
        self.cruise_round = self.rounds;
        self.cruise_acked = 0;
        self.cruise_lost = 0;
        self.start = Some(event.now);
        self.delivered = event.delivered;
        self.lost = event.lost_bytes;
    }

    fn activate(&mut self, bandwidth: u64, event: &Event) {
        #[cfg(test)]
        {
            self.activations += 1;
        }
        self.bandwidth = bandwidth;
        self.active = true;
        self.verified = false;
        self.downgrade_loss = None;
        self.restart_interval(event);
    }

    fn restart_interval(&mut self, event: &Event) {
        self.start = Some(event.now);
        self.delivered = event.delivered;
        self.lost = event.lost_bytes;
        self.slow_acked = 0;
        self.slow_lost = 0;
        self.rounds = 0;
    }

    fn reset(&mut self, event: &Event) {
        #[cfg(test)]
        self.finish_trial(event.now);
        self.sampling = false;
        self.active = false;
        self.verified = false;
        self.probe = Probe::Idle;
        self.bandwidth = 0;
        self.testing_rate = None;
        self.restart_interval(event);
    }

    #[cfg(test)]
    fn finish_trial(&mut self, now: Instant) {
        if let Some(start) = self.diagnostics.trial_started.take() {
            self.diagnostics.trial_time += now.saturating_duration_since(start);
        }
    }
}

/// Two interval rates are consistent if within 1/8 of each other or within 4 kbit/s.
fn consistent(bandwidth: u64, previous: u64) -> bool {
    if previous == 0 {
        return false;
    }
    let difference = bandwidth.abs_diff(previous);
    difference * CONSISTENT_DIVISOR <= previous || difference <= CONSISTENT_DIFFERENCE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_rtt_restarts_measurement_without_penalizing_a_probe() {
        let now = Instant::now();
        let mut p = active(now);
        p.rounds = 7;
        p.probe = Probe::Sending;
        p.on_packet_sent(10, p.bandwidth / 8 * 9);
        let mut e = Event {
            now,
            acked: &[],
            lost: &[],
            round_start: true,
            app_limited: false,
            delivered: 0,
            lost_bytes: 0,
            probing_bandwidth: false,
            queue_growth: false,
        };
        // Do not probe upward, advance active rounds, or back off for insufficient samples during an active drain.
        assert!(!p.on_event(&e));
        assert_eq!(p.bandwidth(), Some(1_100_000));
        assert_eq!(p.rounds, 7);
        assert_eq!(p.next_probe, 7);
        assert_eq!(p.failures, 0);
        e.now += Duration::from_secs(3);
        e.probing_bandwidth = true;
        assert!(!p.on_event(&e));
        assert_eq!(p.start, Some(e.now));
        // Late ACKs for pre-pause probe packets must not count toward new interval delivery or new probe confirmations.
        e.acked = &[(10, 1200)];
        e.delivered = 1200;
        e.round_start = false;
        assert!(!p.on_event(&e));
        assert_eq!(p.cruise_acked, 0);
        assert_eq!(p.probe_acked, 0);
        assert_eq!(p.excluded_delivered, 1200);
    }

    #[test]
    fn short_supply_gaps_preserve_a_candidate_but_persistent_idle_discards_it() {
        let now = Instant::now();
        let mut p = Policer {
            sampling: true,
            bandwidth: 5_625_000,
            ..Default::default()
        };
        let mut e = Event {
            now,
            acked: &[],
            lost: &[],
            round_start: true,
            app_limited: true,
            delivered: 0,
            lost_bytes: 0,
            probing_bandwidth: true,
            queue_growth: false,
        };
        p.on_event(&e);
        assert!(p.sampling);
        assert_eq!(p.bandwidth, 5_625_000);
        e.app_limited = false;
        e.now += Duration::from_millis(280);
        p.on_event(&e);
        assert_eq!(p.rounds, 0);
        assert_eq!(p.start, Some(e.now));
        // Four consecutive app-limited rounds no longer represent a saturated link; discard the old candidate.
        e.app_limited = true;
        for _ in 0..INTERVAL_MIN_ROUNDS {
            p.on_event(&e);
        }
        assert!(!p.sampling);
        assert_eq!(p.bandwidth(), None);
    }

    #[test]
    fn interrupted_trial_releases_its_limit_without_failure_backoff() {
        let now = Instant::now();
        let mut p = Policer {
            testing_rate: Some(1_000_000),
            bandwidth: 1_000_000,
            ..Default::default()
        };
        let e = Event {
            now,
            acked: &[],
            lost: &[],
            round_start: true,
            app_limited: false,
            delivered: 0,
            lost_bytes: 0,
            probing_bandwidth: false,
            queue_growth: false,
        };
        // ProbeRTT must neither extend an unverified low-rate cap nor count the interruption as a failure.
        assert!(p.on_event(&e));
        assert_eq!(p.bandwidth(), None);
        assert_eq!(p.bandwidth, 1_000_000);
        assert_eq!(p.failures, 0);
        assert_eq!(p.cooldown, 0);
    }

    /// Verified policer verdict pacing at 8.8 Mbit/s with probes disabled.
    fn active(now: Instant) -> Policer {
        let mut policer = Policer {
            active: true,
            verified: true,
            bandwidth: 1_100_000,
            confirmed: 1_100_000,
            next_probe: u64::MAX,
            active_rounds: u64::MAX,
            ..Policer::default()
        };
        policer.restart_cruise(&Event {
            now,
            acked: &[],
            lost: &[],
            round_start: false,
            app_limited: false,
            delivered: 0,
            lost_bytes: 0,
            probing_bandwidth: true,
            queue_growth: false,
        });
        policer
    }

    /// Sends one four-round cruise segment: 50 packets/round, dropping every `every`-th packet; returns the last event's result.
    fn segment(
        policer: &mut Policer,
        at: &mut Instant,
        next: &mut u64,
        totals: &mut (u64, u64),
        every: u64,
    ) -> bool {
        let mut revoked = false;
        for _ in 0..CRUISE_ROUNDS {
            let first = *next;
            for number in first..first + 50 {
                policer.on_packet_sent(number, policer.bandwidth);
            }
            *next += 50;
            let (acked, lost): (Vec<_>, Vec<_>) = (first..first + 50)
                .map(|n| (n, 1200))
                .partition(|&(n, _)| n % every != 0);
            totals.0 += acked.len() as u64 * 1200;
            totals.1 += lost.len() as u64 * 1200;
            *at += Duration::from_millis(60);
            revoked = policer.on_event(&Event {
                now: *at,
                acked: &acked,
                lost: &lost,
                round_start: true,
                app_limited: false,
                delivered: totals.0,
                lost_bytes: totals.1,
                probing_bandwidth: true,
                queue_growth: false,
            });
        }
        revoked
    }

    #[test]
    fn persistent_loss_after_a_downgrade_revokes_the_verdict() {
        // Delivers ~46 packets per 60 ms round (~0.92 MB/s), below the verdict rate, with loss above the verification threshold.
        for (legacy, every, kept) in [(false, 12, false), (true, 12, true), (false, 1000, true)] {
            let mut at = Instant::now();
            let mut policer = active(at);
            policer.legacy_downgrade = legacy;
            let (mut next, mut totals) = (0, (0, 0));
            assert!(!segment(&mut policer, &mut at, &mut next, &mut totals, 12));
            let lowered = policer.bandwidth().unwrap();
            assert!(lowered < 1_100_000, "{lowered}");
            // Loss remains unchanged after downgrading (shared queue rather than token bucket); keep the verdict if loss drops.
            let revoked = segment(&mut policer, &mut at, &mut next, &mut totals, every);
            assert_eq!(revoked, !kept, "legacy {legacy}, every {every}");
            assert_eq!(
                policer.bandwidth().is_some(),
                kept,
                "legacy {legacy}, every {every}"
            );
        }
    }
}
