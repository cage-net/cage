//! Taut: Cage's custom congestion controller. Derived from the `bbr_quiche` BBRv1 port in
//! `quinn-proto` (ported from Google QUICHE `bbr_sender.cc`, BSD-3-Clause; see
//! `LICENSE-BSD-3-CLAUSE`) and iteratively refined while keeping `bbr_quiche` unchanged as a
//! comparison baseline. Depends only on `quinn-proto`'s `Controller` trait and its per-packet
//! congestion callbacks.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{AckAggregation, Controller, ControllerFactory, ControllerMetrics};
use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

mod capacity;
#[cfg(test)]
mod coexistence;
#[cfg(test)]
mod comparison;
mod filter;
mod policer;
#[cfg(test)]
mod review;
mod sampler;
#[cfg(test)]
mod simulation;
#[cfg(test)]
mod transport_review;

use filter::MaxFilter;
use policer::Policer;
use sampler::{Sampler, SendTimeState, bandwidth_from_delta};

const MIN_WINDOW_PACKETS: u64 = 4;
const MAX_WINDOW_PACKETS: u64 = 10_000;
const MIN_PACING_RATE: u64 = 65_536;
const HIGH_GAIN: f64 = 2.885;
const HIGH_CWND_GAIN: f64 = 2.0;
const CWND_GAIN: f64 = 2.0;
const PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const BANDWIDTH_WINDOW_ROUNDS: u64 = PACING_GAIN.len() as u64 + 2;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const MAX_MIN_RTT_AGE: Duration = Duration::from_secs(30);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const STARTUP_ROUNDS_WITHOUT_GROWTH: u64 = 3;
const STARTUP_FULL_LOSS_COUNT: u64 = 3;
const STARTUP_LOSS_THRESHOLD: f64 = 0.2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recovery {
    Idle,
    Conservation,
    Growth,
}

/// Read-only snapshot of the congestion controller. Rates are bytes/second,
/// windows and counters are bytes, and a zero min_rtt means no RTT sample yet.
/// Sampling is explicit; no logging or extra work is added to packet callbacks.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TautDiagnostics {
    pub mode: &'static str,
    pub recovery: &'static str,
    pub bandwidth_estimate: u64,
    pub effective_bandwidth: u64,
    pub pacing_rate: u64,
    pub pacing_gain: f64,
    pub cwnd: u64,
    pub effective_cwnd: u64,
    pub recovery_window: u64,
    pub bytes_in_flight: u64,
    pub min_rtt: Duration,
    pub round_trip_count: u64,
    pub policer_active: bool,
    pub policer_phase: &'static str,
    pub policer_rate: Option<u64>,
    pub app_limited: bool,
    pub capacity_drain: bool,
    pub ack_height: u64,
    pub delivered_bytes: u64,
    pub lost_bytes: u64,
    pub loss_only_events: u64,
    pub max_datagram_size: u64,
}

/// BBRv1 with per-packet bandwidth sampling and rate-based pacing
#[derive(Debug, Clone)]
pub struct Taut {
    mode: Mode,
    sampler: Sampler,
    round_trip_count: u64,
    last_sent_packet: Option<u64>,
    current_round_trip_end: Option<u64>,
    num_loss_events_in_round: u64,
    bytes_lost_in_round: u64,
    bytes_acked_in_round: u64,
    max_bandwidth: MaxFilter<u64>,
    min_rtt: Duration,
    min_rtt_timestamp: Option<Instant>,
    last_rtt_probe: Option<Instant>,
    round_min_rtt: Option<Duration>,
    cwnd: u64,
    initial_cwnd: u64,
    max_cwnd: u64,
    min_cwnd: u64,
    pacing_rate: u64,
    pacing_gain: f64,
    cwnd_gain: f64,
    cycle_offset: usize,
    last_cycle_start: Option<Instant>,
    is_at_full_bandwidth: bool,
    rounds_without_bandwidth_gain: u64,
    bandwidth_at_last_round: u64,
    exiting_quiescence: bool,
    exit_probe_rtt_at: Option<Instant>,
    probe_rtt_round_passed: bool,
    probe_rtt_window: u64,
    probe_rtt_min: Option<Duration>,
    last_sample_is_app_limited: bool,
    recovery: Recovery,
    end_recovery_at: Option<u64>,
    recovery_window: u64,
    max_datagram_size: u64,
    bytes_in_flight: u64,
    acked: Vec<(u64, u64)>,
    lost: Vec<(u64, u64)>,
    rng: Pcg32,
    policer: Policer,
    capacity: capacity::Tracker,
    capacity_drain: bool,
    loss_only_events: u64,
    #[cfg(test)]
    legacy_queue_check: bool,
    #[cfg(test)]
    knobs: Knobs,
    // The last two strategies live in the test matrix only and do not change production behavior until they pass regression gates.
    #[cfg(test)]
    loss_round_start: Option<Instant>,
    #[cfg(test)]
    recovery_cap: Option<u64>,
}

/// Diagnostic-only knobs, unused in production code.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Knobs {
    pub(crate) legacy_app_limited: bool,
    pub(crate) cap_lossy_recovery: bool,
    pub(crate) reset_lossy_bandwidth: bool,
    /// Previous rule: enter recovery only when loss in a round exceeds 20%.
    pub(crate) round_loss_recovery: bool,
    /// Previous startup: gain 2, checking loss-based exit on every ACK.
    pub(crate) legacy_startup: bool,
    /// Reuse `bbr_quiche`'s loss-based startup exit condition.
    pub(crate) quiche_startup_exit: bool,
    pub(crate) no_recovery: bool,
    pub(crate) no_policer: bool,
    /// Skip verifying whether loss drops after lowering the policer rate.
    pub(crate) legacy_downgrade: bool,
    /// Use a fixed cooldown after failed detection or sampling instead of exponential backoff.
    pub(crate) legacy_backoff: bool,
    /// Begin policer sampling during Startup.
    pub(crate) legacy_sampling: bool,
    pub(crate) no_capacity_response: bool,
}

impl Taut {
    /// Construct a sender for the current MTU
    pub fn new(config: Arc<TautConfig>, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu);
        let initial_cwnd = config.initial_window.max(MIN_WINDOW_PACKETS * mtu);
        Self {
            mode: Mode::Startup,
            sampler: Sampler::new(BANDWIDTH_WINDOW_ROUNDS),
            round_trip_count: 0,
            last_sent_packet: None,
            current_round_trip_end: None,
            num_loss_events_in_round: 0,
            bytes_lost_in_round: 0,
            bytes_acked_in_round: 0,
            max_bandwidth: MaxFilter::new(BANDWIDTH_WINDOW_ROUNDS),
            min_rtt: Duration::ZERO,
            min_rtt_timestamp: None,
            last_rtt_probe: None,
            round_min_rtt: None,
            cwnd: initial_cwnd,
            initial_cwnd,
            max_cwnd: MAX_WINDOW_PACKETS * mtu,
            min_cwnd: MIN_WINDOW_PACKETS * mtu,
            pacing_rate: 0,
            pacing_gain: HIGH_GAIN,
            cwnd_gain: HIGH_CWND_GAIN,
            cycle_offset: 0,
            last_cycle_start: None,
            is_at_full_bandwidth: false,
            rounds_without_bandwidth_gain: 0,
            bandwidth_at_last_round: 0,
            exiting_quiescence: false,
            exit_probe_rtt_at: None,
            probe_rtt_round_passed: false,
            probe_rtt_window: initial_cwnd,
            probe_rtt_min: None,
            last_sample_is_app_limited: false,
            recovery: Recovery::Idle,
            end_recovery_at: None,
            recovery_window: MAX_WINDOW_PACKETS * mtu,
            max_datagram_size: mtu,
            bytes_in_flight: 0,
            acked: Vec::new(),
            lost: Vec::new(),
            rng: Pcg32::from_rng(&mut rand::rng()),
            policer: Policer::default(),
            capacity: capacity::Tracker::default(),
            capacity_drain: false,
            loss_only_events: 0,
            #[cfg(test)]
            legacy_queue_check: false,
            #[cfg(test)]
            knobs: Knobs::default(),
            #[cfg(test)]
            loss_round_start: None,
            #[cfg(test)]
            recovery_cap: None,
        }
    }

    /// Inspect a controller without changing its state or sampling history.
    /// A transport can obtain a cloned controller with Quinn's
    /// `Connection::congestion_state` and downcast it to Taut.
    pub fn diagnostics(&self) -> TautDiagnostics {
        let policer_rate = self.policer.bandwidth();
        TautDiagnostics {
            mode: match self.mode {
                Mode::Startup => "startup",
                Mode::Drain => "drain",
                Mode::ProbeBw => "probe_bw",
                Mode::ProbeRtt => "probe_rtt",
            },
            recovery: match self.recovery {
                Recovery::Idle => "idle",
                Recovery::Conservation => "conservation",
                Recovery::Growth => "growth",
            },
            bandwidth_estimate: self.bandwidth_estimate(),
            effective_bandwidth: self.bandwidth(),
            pacing_rate: self.effective_pacing_rate(),
            pacing_gain: self.pacing_gain,
            cwnd: self.cwnd,
            effective_cwnd: self.window(),
            recovery_window: self.recovery_window,
            bytes_in_flight: self.bytes_in_flight,
            min_rtt: self.min_rtt,
            round_trip_count: self.round_trip_count,
            // Includes tentative trials that override the pacing rate.
            policer_active: policer_rate.is_some(),
            policer_phase: self.policer.diagnostic_phase(),
            policer_rate,
            app_limited: self.sampler.is_app_limited(),
            capacity_drain: self.capacity_drain,
            ack_height: self.sampler.max_ack_height(),
            delivered_bytes: self.sampler.total_bytes_acked(),
            lost_bytes: self.sampler.total_bytes_lost(),
            loss_only_events: self.loss_only_events,
            max_datagram_size: self.max_datagram_size,
        }
    }

    fn bandwidth_estimate(&self) -> u64 {
        self.max_bandwidth.best()
    }

    /// Bandwidth used to compute pacing rate and cwnd: uses the policer rate when a policer is active.
    fn bandwidth(&self) -> u64 {
        self.policer
            .bandwidth()
            .unwrap_or_else(|| self.bandwidth_estimate())
    }

    fn effective_min_rtt(&self) -> Duration {
        if self.min_rtt.is_zero() {
            Duration::from_millis(100)
        } else {
            self.min_rtt
        }
    }

    fn effective_pacing_rate(&self) -> u64 {
        let rate = if self.pacing_rate == 0 {
            (self.high_gain()
                * bandwidth_from_delta(self.initial_cwnd, self.effective_min_rtt()) as f64)
                as u64
        } else {
            self.pacing_rate
        };
        rate.max(MIN_PACING_RATE)
    }

    fn target_cwnd(&self, gain: f64) -> u64 {
        let bdp =
            (self.effective_min_rtt().as_nanos() * self.bandwidth() as u128 / 1_000_000_000) as u64;
        let mut cwnd = (gain * bdp as f64) as u64;
        if cwnd == 0 {
            cwnd = (gain * self.initial_cwnd as f64) as u64;
        }
        cwnd.max(self.min_cwnd)
    }

    fn in_recovery(&self) -> bool {
        self.recovery != Recovery::Idle
    }

    fn maybe_update_min_rtt(&mut self, now: Instant, sample: Duration) -> bool {
        let probe_due = now > *self.last_rtt_probe.get_or_insert(now) + MAX_MIN_RTT_AGE;
        let expired = !self.min_rtt.is_zero()
            && self
                .min_rtt_timestamp
                .is_some_and(|at| now > at + MIN_RTT_EXPIRY);
        if self.mode == Mode::ProbeRtt
            && self.bytes_in_flight <= self.probe_rtt_window + self.max_datagram_size
        {
            self.probe_rtt_min = Some(self.probe_rtt_min.map_or(sample, |rtt| rtt.min(sample)));
        }
        if sample < self.min_rtt || self.min_rtt.is_zero() {
            self.min_rtt = sample;
            self.min_rtt_timestamp = Some(now);
            return probe_due;
        }
        // Near-minimum samples defer probing, subject to the age limit above.
        if sample <= self.min_rtt.mul_f64(1.01) {
            self.min_rtt_timestamp = Some(now);
            return probe_due;
        }
        expired || probe_due
    }

    fn high_gain(&self) -> f64 {
        #[cfg(test)]
        if self.knobs.legacy_startup {
            return 2.0;
        }
        HIGH_GAIN
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain();
        self.cwnd_gain = HIGH_CWND_GAIN;
    }

    /// Judge a completed packet round. A single delayed ACK must not revoke a policer.
    fn update_queue_growth(&mut self, round_start: bool, rtt: Option<Duration>) -> bool {
        let completed = if round_start {
            self.round_min_rtt.take()
        } else {
            None
        };
        if let Some(rtt) = rtt {
            self.round_min_rtt = Some(self.round_min_rtt.map_or(rtt, |previous| previous.min(rtt)));
        }
        !self.min_rtt.is_zero() && completed.is_some_and(|rtt| rtt > self.min_rtt.mul_f64(1.25))
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.capacity_drain = false;
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = CWND_GAIN;
        // Any phase but the draining one right after probing.
        self.cycle_offset = self.rng.random_range(0..PACING_GAIN.len() - 1);
        if self.cycle_offset >= 1 {
            self.cycle_offset += 1;
        }
        self.last_cycle_start = Some(now);
        self.pacing_gain = PACING_GAIN[self.cycle_offset];
    }

    fn update_round_trip_counter(&mut self, last_acked: u64) -> bool {
        if self
            .current_round_trip_end
            .is_none_or(|end| last_acked > end)
        {
            self.round_trip_count += 1;
            self.current_round_trip_end = self.last_sent_packet;
            return true;
        }
        false
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, prior_in_flight: u64, has_losses: bool) {
        let mut advance = self
            .last_cycle_start
            .is_some_and(|start| now > start + self.effective_min_rtt());
        if self.pacing_gain > 1.0
            && !has_losses
            && prior_in_flight < self.target_cwnd(self.pacing_gain)
        {
            advance = false;
        }
        if self.pacing_gain < 1.0 && self.bytes_in_flight <= self.target_cwnd(1.0) {
            advance = true;
        }
        if advance {
            self.cycle_offset = (self.cycle_offset + 1) % PACING_GAIN.len();
            self.last_cycle_start = Some(now);
            self.pacing_gain = PACING_GAIN[self.cycle_offset];
        }
    }

    /// Judged per round. Loss only ends startup once bandwidth stops growing: two flows
    /// starting together both overshoot, and leaving early yields the larger share for good.
    fn check_if_full_bandwidth_reached(
        &mut self,
        last_state: Option<SendTimeState>,
        rtt: Option<Duration>,
    ) {
        if self.last_sample_is_app_limited {
            return;
        }
        let target = (self.bandwidth_at_last_round as f64 * STARTUP_GROWTH_TARGET) as u64;
        if self.bandwidth_estimate() >= target {
            self.bandwidth_at_last_round = self.bandwidth_estimate();
            self.rounds_without_bandwidth_gain = 0;
            return;
        }
        self.rounds_without_bandwidth_gain += 1;
        #[cfg(test)]
        let loss = if self.knobs.legacy_startup {
            false
        } else if self.knobs.quiche_startup_exit {
            // bbr_quiche: eight loss events and 2% of the bytes in flight.
            last_state.is_some_and(|state| {
                self.num_loss_events_in_round >= 8
                    && self.bytes_lost_in_round > 0
                    && self.bytes_lost_in_round as f64 > state.bytes_in_flight as f64 * 0.02
            })
        } else {
            self.should_exit_startup_due_to_loss(last_state, rtt)
        };
        #[cfg(not(test))]
        let loss = self.should_exit_startup_due_to_loss(last_state, rtt);
        if self.rounds_without_bandwidth_gain >= STARTUP_ROUNDS_WITHOUT_GROWTH || loss {
            self.is_at_full_bandwidth = true;
        }
    }

    fn should_exit_startup_due_to_loss(
        &self,
        last_state: Option<SendTimeState>,
        rtt: Option<Duration>,
    ) -> bool {
        let Some(state) = last_state else {
            return false;
        };
        if self.num_loss_events_in_round < STARTUP_FULL_LOSS_COUNT {
            return false;
        }
        // Queue growth corroborates congestion; without it tolerate random loss.
        let threshold = if rtt.is_some_and(|rtt| rtt > self.min_rtt.mul_f64(1.25)) {
            0.02
        } else {
            STARTUP_LOSS_THRESHOLD
        };
        state.bytes_in_flight > 0
            && self.bytes_lost_in_round > 0
            && self.bytes_lost_in_round as f64
                > (self.bytes_acked_in_round + self.bytes_lost_in_round)
                    .max(state.bytes_in_flight)
                    .max(self.initial_cwnd) as f64
                    * threshold
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = 1.0 / self.high_gain();
            self.cwnd_gain = HIGH_CWND_GAIN;
        }
        if self.mode == Mode::Drain && self.bytes_in_flight <= self.target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        min_rtt_expired: bool,
        sampled_bandwidth: u64,
    ) {
        if min_rtt_expired
            && !self.exiting_quiescence
            && self.mode != Mode::ProbeRtt
            && !self.capacity_drain
        {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.exit_probe_rtt_at = None;
            self.probe_rtt_window = self.target_cwnd(0.5).min(self.cwnd);
            // A recent capacity drop can leave the max filter above the actual link rate.
            // Size the draining window from current delivery too, so the queue can empty.
            if sampled_bandwidth > 0 {
                let sampled_window = (self.effective_min_rtt().as_nanos()
                    * sampled_bandwidth as u128
                    / 2_000_000_000) as u64;
                self.probe_rtt_window =
                    self.probe_rtt_window.min(sampled_window.max(self.min_cwnd));
            }
            self.probe_rtt_min = None;
        }
        if self.mode == Mode::ProbeRtt {
            self.sampler.on_app_limited();
            match self.exit_probe_rtt_at {
                None => {
                    if self.bytes_in_flight <= self.probe_rtt_window + self.max_datagram_size {
                        self.exit_probe_rtt_at = Some(now + PROBE_RTT_TIME);
                        self.probe_rtt_round_passed = false;
                    }
                }
                Some(exit_at) => {
                    if is_round_start {
                        self.probe_rtt_round_passed = true;
                    }
                    if now >= exit_at && self.probe_rtt_round_passed {
                        if let Some(rtt) = self.probe_rtt_min.take() {
                            self.min_rtt = rtt;
                        }
                        self.min_rtt_timestamp = Some(now);
                        self.last_rtt_probe = Some(now);
                        if !self.is_at_full_bandwidth {
                            self.enter_startup_mode();
                        } else {
                            self.enter_probe_bandwidth_mode(now);
                        }
                    }
                }
            }
        }
        self.exiting_quiescence = false;
    }

    fn update_recovery_state(&mut self, last_acked: u64, has_losses: bool, is_round_start: bool) {
        // Loss recovery only applies once startup has finished.
        if !self.is_at_full_bandwidth {
            return;
        }
        // Same as bbr_quiche: any loss enters recovery, whose window starts from the bytes in
        // flight at that moment. Entering only after heavy round loss starts from a window that
        // losses have already shrunk, and yields bandwidth to competing flows in shallow queues.
        #[cfg(test)]
        let has_losses = if self.knobs.no_recovery {
            false
        } else if self.knobs.round_loss_recovery {
            // The previous rule: more than 20% of a round, and at least three packets.
            let total =
                (self.bytes_acked_in_round + self.bytes_lost_in_round).max(self.target_cwnd(1.0));
            has_losses
                && self.bytes_lost_in_round >= self.max_datagram_size * 3
                && self.bytes_lost_in_round as f64 > total as f64 * 0.2
        } else {
            has_losses
        };
        if has_losses {
            self.end_recovery_at = self.last_sent_packet;
        }
        match self.recovery {
            Recovery::Idle => {
                if has_losses {
                    self.recovery = Recovery::Conservation;
                    self.recovery_window = 0;
                    self.current_round_trip_end = self.last_sent_packet;
                }
            }
            Recovery::Conservation | Recovery::Growth => {
                if self.recovery == Recovery::Conservation && is_round_start {
                    self.recovery = Recovery::Growth;
                }
                if !has_losses && self.end_recovery_at.is_none_or(|end| last_acked > end) {
                    self.recovery = Recovery::Idle;
                }
            }
        }
    }

    fn calculate_pacing_rate(&mut self) {
        if let Some(bandwidth) = self.policer.bandwidth() {
            self.pacing_rate = bandwidth;
            return;
        }
        let bandwidth = self.bandwidth_estimate();
        if bandwidth == 0 {
            return;
        }
        let target = (self.pacing_gain * bandwidth as f64) as u64;
        if self.is_at_full_bandwidth {
            self.pacing_rate = target;
            return;
        }
        if self.pacing_rate == 0 && !self.min_rtt.is_zero() {
            self.pacing_rate = bandwidth_from_delta(self.initial_cwnd, self.min_rtt);
            return;
        }
        self.pacing_rate = self.pacing_rate.max(target);
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target = self.target_cwnd(self.cwnd_gain);
        if self.is_at_full_bandwidth {
            target += self.sampler.max_ack_height();
            self.cwnd = target.min(self.cwnd + bytes_acked);
        } else if self.cwnd < target || self.sampler.total_bytes_acked() < self.initial_cwnd {
            self.cwnd += bytes_acked;
        }
        self.cwnd = self.cwnd.clamp(self.min_cwnd, self.max_cwnd);
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64) {
        if !self.in_recovery() {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window = (self.bytes_in_flight + bytes_acked).max(self.min_cwnd);
            return;
        }
        self.recovery_window = self
            .recovery_window
            .checked_sub(bytes_lost)
            .unwrap_or(self.max_datagram_size);
        if self.recovery == Recovery::Growth {
            self.recovery_window += bytes_acked;
        }
        self.recovery_window = self
            .recovery_window
            .max(self.bytes_in_flight + bytes_acked)
            .max(self.min_cwnd);
    }

    fn on_event(&mut self, now: Instant, in_flight: u64, aggregation: Option<AckAggregation>) {
        let acked = std::mem::take(&mut self.acked);
        let lost = std::mem::take(&mut self.lost);
        if acked.is_empty() && !lost.is_empty() {
            self.loss_only_events = self.loss_only_events.saturating_add(1);
        }
        let acked_bytes: u64 = acked.iter().map(|p| p.1).sum();
        let lost_bytes: u64 = lost.iter().map(|p| p.1).sum();
        let prior_in_flight = in_flight + acked_bytes + lost_bytes;
        self.bytes_in_flight = in_flight;

        let acked_before = self.sampler.total_bytes_acked();
        let lost_before = self.sampler.total_bytes_lost();
        let mut is_round_start = false;
        if let Some(&(last_acked, _)) = acked.last() {
            is_round_start = self.update_round_trip_counter(last_acked);
        }

        let sample = self.sampler.on_congestion_event(
            now,
            &acked,
            &lost,
            self.bandwidth_estimate(),
            self.round_trip_count,
            aggregation,
        );
        if let Some(state) = sample.last_packet_state {
            self.last_sample_is_app_limited = state.is_app_limited;
        }
        if acked_before != self.sampler.total_bytes_acked()
            // ACKs for packets sent before the drop can still carry inflated rate samples.
            // Keep the revised estimate until the queue has drained; completed rounds may
            // lower it further if the first estimate still exceeds the reduced capacity.
            && !self.capacity_drain
            && (!sample.is_app_limited || sample.max_bandwidth > self.bandwidth_estimate())
        {
            self.max_bandwidth
                .update(sample.max_bandwidth, self.round_trip_count);
        }
        let mut min_rtt_expired = false;
        if let Some(rtt) = sample.rtt {
            min_rtt_expired = self.maybe_update_min_rtt(now, rtt);
        }
        let bytes_lost = self.sampler.total_bytes_lost() - lost_before;
        if !lost.is_empty() {
            self.num_loss_events_in_round += 1;
            self.bytes_lost_in_round += bytes_lost;
        }
        let bytes_acked = self.sampler.total_bytes_acked() - acked_before;
        self.bytes_acked_in_round += bytes_acked;
        if let Some(&(last_acked, _)) = acked.last() {
            self.update_recovery_state(last_acked, !lost.is_empty(), is_round_start);
        }

        let queue_growth = self.update_queue_growth(is_round_start, sample.rtt);
        let capacity = self.capacity.on_event(&capacity::Event {
            round_start: is_round_start,
            eligible: (self.mode == Mode::ProbeBw || self.capacity_drain)
                && self.policer.bandwidth().is_none(),
            min_rtt: self.effective_min_rtt(),
            bandwidth: self.bandwidth_estimate(),
            mtu: self.max_datagram_size,
            sample: &sample,
            acked: bytes_acked,
            lost: bytes_lost,
        });
        #[cfg(test)]
        let capacity = capacity.filter(|_| !self.knobs.no_capacity_response);
        if let Some(bandwidth) = capacity {
            tracing::debug!(
                previous = self.bandwidth_estimate(),
                bandwidth,
                "delivery rate dropped with persistent queuing loss; resetting bandwidth estimate and draining queue"
            );
            self.max_bandwidth.reset(bandwidth, self.round_trip_count);
            self.capacity_drain = true;
            self.mode = Mode::Drain;
            self.pacing_gain = 1.0 / self.high_gain();
        }
        #[cfg(test)]
        let queue_growth = if self.legacy_queue_check {
            sample
                .rtt
                .is_some_and(|rtt| rtt > self.min_rtt.mul_f64(1.25))
        } else {
            queue_growth
        };
        #[cfg(test)]
        let queue_growth = queue_growth || self.knobs.no_policer;
        let policer_expired = self.policer.on_event(&policer::Event {
            now,
            acked: &acked,
            lost: &lost,
            round_start: is_round_start,
            app_limited: self.last_sample_is_app_limited,
            delivered: self.sampler.total_bytes_acked(),
            lost_bytes: self.sampler.total_bytes_lost(),
            probing_bandwidth: self.mode == Mode::ProbeBw,
            queue_growth,
        });
        if policer_expired && self.mode == Mode::ProbeBw {
            self.enter_probe_bandwidth_mode(now);
        }
        // Skip gain cycling while pacing at the policer rate.
        if self.mode == Mode::ProbeBw && self.policer.bandwidth().is_none() {
            self.update_gain_cycle_phase(now, prior_in_flight, !lost.is_empty());
        }
        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bandwidth_reached(sample.last_packet_state, sample.rtt);
        }
        // The previous rule also ended startup on loss while bandwidth was still growing.
        #[cfg(test)]
        if self.knobs.legacy_startup
            && self.mode == Mode::Startup
            && self.should_exit_startup_due_to_loss(sample.last_packet_state, sample.rtt)
        {
            self.is_at_full_bandwidth = true;
        }
        self.maybe_exit_startup_or_drain(now);
        self.maybe_enter_or_exit_probe_rtt(
            now,
            is_round_start,
            min_rtt_expired,
            sample.max_bandwidth,
        );

        self.calculate_pacing_rate();
        self.calculate_cwnd(bytes_acked);
        self.calculate_recovery_window(bytes_acked, bytes_lost);
        // High-risk candidates remain test-only to measure window-capping and bandwidth-reset costs separately without bundled tuning.
        #[cfg(test)]
        {
            if is_round_start {
                let total = self.bytes_acked_in_round + self.bytes_lost_in_round;
                let heavy = self.is_at_full_bandwidth
                    && total > 0
                    && self.bytes_lost_in_round >= self.max_datagram_size * 3
                    && self.bytes_lost_in_round as f64 > total as f64 * 0.2;
                self.recovery_cap =
                    (heavy && self.knobs.cap_lossy_recovery).then(|| self.target_cwnd(1.0));
                if heavy
                    && self.knobs.reset_lossy_bandwidth
                    && !self.last_sample_is_app_limited
                    && let Some(start) = self.loss_round_start
                {
                    let rate = bandwidth_from_delta(
                        self.bytes_acked_in_round,
                        now.saturating_duration_since(start),
                    );
                    if rate > 0 && rate < self.bandwidth_estimate() {
                        self.max_bandwidth.reset(rate, self.round_trip_count);
                        self.capacity_drain = true;
                        self.mode = Mode::Drain;
                        self.pacing_gain = 1.0 / self.high_gain();
                    }
                }
                self.loss_round_start = Some(now);
            }
            if let Some(cap) = self.recovery_cap {
                self.recovery_window = self.recovery_window.min(cap.max(self.min_cwnd));
            }
        }
        if is_round_start {
            self.num_loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
            self.bytes_acked_in_round = 0;
        }

        // Reuse the allocations.
        self.acked = acked;
        self.acked.clear();
        self.lost = lost;
        self.lost.clear();
    }

    fn finish_ack_event(
        &mut self,
        now: Instant,
        in_flight: u64,
        least_unacked: u64,
        aggregation: Option<AckAggregation>,
    ) {
        if !self.acked.is_empty() || !self.lost.is_empty() {
            self.on_event(now, in_flight, aggregation);
        }
        // Lost MTU probes leave the transport without an on_packet_lost callback.
        // Cleanup is also required when the event contains no ACK/loss samples.
        self.sampler.remove_obsolete_packets(least_unacked);
    }
}

impl Controller for Taut {
    fn on_packet_sent(
        &mut self,
        now: Instant,
        packet_number: u64,
        bytes: u64,
        prior_in_flight: u64,
    ) {
        self.last_sent_packet = Some(packet_number);
        self.policer
            .on_packet_sent(packet_number, self.effective_pacing_rate());
        self.bytes_in_flight = prior_in_flight + bytes;
        if prior_in_flight == 0 && self.sampler.is_app_limited() {
            self.exiting_quiescence = true;
        }
        self.sampler
            .on_packet_sent(now, packet_number, bytes, prior_in_flight);
    }

    fn on_packet_acked(&mut self, _now: Instant, packet_number: u64, bytes: u64, _sent: Instant) {
        self.acked.push((packet_number, bytes));
    }

    fn on_packet_lost(&mut self, _now: Instant, packet_number: u64, bytes: u64) {
        self.lost.push((packet_number, bytes));
    }

    fn on_ack_event_end(&mut self, now: Instant, in_flight: u64, least_unacked: u64) {
        self.finish_ack_event(now, in_flight, least_unacked, None);
    }

    fn on_ack_event_end_with_data(
        &mut self,
        now: Instant,
        in_flight: u64,
        least_unacked: u64,
        aggregation: AckAggregation,
    ) {
        self.finish_ack_event(now, in_flight, least_unacked, Some(aggregation));
    }

    fn on_app_limited(&mut self, in_flight: u64) {
        // When at least one estimated BDP is already in flight, brief stalls from chunked writes or flow control
        // do not mean the network is starved. Fall back to cwnd before startup estimates exist; ProbeRTT marks app-limited itself.
        let filled_pipe =
            !self.min_rtt.is_zero() && self.bandwidth() > 0 && in_flight >= self.target_cwnd(1.0);
        #[cfg(test)]
        let filled_pipe = filled_pipe && !self.knobs.legacy_app_limited;
        if in_flight >= self.window() || filled_pipe {
            return;
        }
        self.sampler.on_app_limited();
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
    ) {
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let old = self.max_datagram_size;
        let new = u64::from(new_mtu);
        if old == new {
            return;
        }
        let scale = |window: u64| window * new / old;
        let old_min = self.min_cwnd;
        let old_initial = self.initial_cwnd;
        self.max_datagram_size = new;
        self.initial_cwnd = scale(self.initial_cwnd);
        self.max_cwnd = scale(self.max_cwnd);
        self.min_cwnd = MIN_WINDOW_PACKETS * new;
        self.cwnd = if self.cwnd == old_min {
            self.min_cwnd
        } else if self.cwnd == old_initial {
            self.initial_cwnd
        } else {
            self.cwnd.clamp(self.min_cwnd, self.max_cwnd)
        };
        self.recovery_window = self.recovery_window.clamp(self.min_cwnd, self.max_cwnd);
        self.probe_rtt_window = scale(self.probe_rtt_window).clamp(self.min_cwnd, self.max_cwnd);
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.probe_rtt_window.max(self.min_cwnd);
        }
        if self.in_recovery() {
            return self.cwnd.min(self.recovery_window);
        }
        self.cwnd
    }

    fn pacing_rate(&self) -> Option<u64> {
        Some(self.effective_pacing_rate())
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.effective_pacing_rate() * 8);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the [`Taut`] congestion controller
#[derive(Debug, Clone)]
pub struct TautConfig {
    initial_window: u64,
}

impl TautConfig {
    /// Initial congestion window in bytes
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for TautConfig {
    /// Same initial window as quinn's `BbrConfig`: 200 datagrams of 1200 bytes
    fn default() -> Self {
        Self {
            initial_window: 200 * 1200,
        }
    }
}

impl ControllerFactory for TautConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Taut::new(self, current_mtu))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simulation::Path;

    #[test]
    fn diagnostics_count_timer_only_losses_without_changing_recovery() {
        let mut sender = taut();
        sender.mode = Mode::ProbeBw;
        sender.is_at_full_bandwidth = true;
        sender.min_rtt = Duration::from_millis(190);
        sender.max_bandwidth.update(500_000, 0);
        let now = Instant::now();
        for pn in 1..=4 {
            sender.on_packet_sent(now, pn, 1200, (pn - 1) * 1200);
        }
        let expiry = now + Duration::from_millis(220);
        sender.on_packet_lost(expiry, 2, 1200);
        sender.on_ack_event_end(expiry, 3600, 1);
        assert_eq!(sender.sampler.total_bytes_acked(), 0);
        assert_eq!(sender.sampler.total_bytes_lost(), 1200);
        assert_eq!(sender.round_trip_count, 0);
        assert_eq!(sender.diagnostics().loss_only_events, 1);
        assert_eq!(sender.recovery, Recovery::Idle);
    }

    #[test]
    fn diagnostics_are_read_only_and_report_effective_window() {
        let mut sender = taut();
        let initial = sender.diagnostics();
        assert_eq!(initial.mode, "startup");
        assert_eq!(initial.recovery, "idle");
        assert_eq!(initial.min_rtt, Duration::ZERO);
        assert_eq!(initial.effective_cwnd, sender.window());
        assert_eq!(initial.pacing_rate, sender.pacing_rate().unwrap());
        assert!(!initial.policer_active);
        assert_eq!(initial, sender.diagnostics());

        sender.mode = Mode::ProbeBw;
        sender.recovery = Recovery::Conservation;
        sender.recovery_window = 12_000;
        sender.cwnd = 48_000;
        sender.min_rtt = Duration::from_millis(190);
        sender.max_bandwidth.update(250_000, 0);
        sender.sampler.on_app_limited();
        let d = sender.diagnostics();
        assert_eq!(d.mode, "probe_bw");
        assert_eq!(d.recovery, "conservation");
        assert_eq!(d.cwnd, 48_000);
        assert_eq!(d.effective_cwnd, 12_000);
        assert_eq!(d.min_rtt, Duration::from_millis(190));
        assert_eq!(d.bandwidth_estimate, 250_000);
        assert!(d.app_limited);
        assert_eq!(d, sender.diagnostics());
    }

    #[test]
    fn chunk_boundaries_only_mark_app_limited_below_a_filled_pipe() {
        let mut sender = taut();
        sender.min_rtt = Duration::from_millis(280);
        sender.max_bandwidth.update(5_625_000, 0);
        sender.cwnd = 6_000_000;
        // Even when cwnd spans multiple BDPs, having one BDP in flight means chunk gaps must not mark app-limited.
        sender.on_app_limited(sender.target_cwnd(1.0));
        assert!(!sender.sampler.is_app_limited());
        sender.on_app_limited(1200);
        assert!(sender.sampler.is_app_limited());
    }

    fn taut() -> Taut {
        let mut sender = Taut::new(Arc::new(TautConfig::default()), 1200);
        sender.rng = Pcg32::seed_from_u64(7);
        sender
    }

    #[test]
    fn startup_loss_requires_enough_evidence() {
        let mut sender = taut();
        sender.min_rtt = Duration::from_millis(200);
        sender.num_loss_events_in_round = 3;
        sender.bytes_lost_in_round = 3600;
        sender.bytes_acked_in_round = 10_800;
        let state = Some(SendTimeState {
            bytes_in_flight: 14_400,
            ..Default::default()
        });
        assert!(!sender.should_exit_startup_due_to_loss(state, Some(sender.min_rtt)));
        sender.bytes_lost_in_round = 60_000;
        sender.bytes_acked_in_round = 180_000;
        assert!(sender.should_exit_startup_due_to_loss(state, Some(sender.min_rtt)));
        sender.bytes_lost_in_round = 12_000;
        assert!(sender.should_exit_startup_due_to_loss(state, Some(Duration::from_millis(260))));
        assert!(!sender.should_exit_startup_due_to_loss(state, Some(sender.min_rtt)));
    }

    #[test]
    fn probe_rtt_uses_half_bdp_and_refreshes_a_changed_path() {
        let mut sender = taut();
        let now = Instant::now();
        sender.is_at_full_bandwidth = true;
        sender.mode = Mode::ProbeBw;
        sender.min_rtt = Duration::from_millis(200);
        sender.min_rtt_timestamp = Some(now - MIN_RTT_EXPIRY - Duration::from_secs(1));
        sender.max_bandwidth.update(10_000_000, 0);
        sender.cwnd = 4_000_000;
        sender.bytes_in_flight = 2_000_000;
        assert!(sender.maybe_update_min_rtt(now, Duration::from_millis(350)));
        assert_eq!(sender.min_rtt, Duration::from_millis(200));
        sender.maybe_enter_or_exit_probe_rtt(now, false, true, 10_000_000);
        assert_eq!(sender.window(), 1_000_000);
        assert!(sender.exit_probe_rtt_at.is_none());
        sender.bytes_in_flight = 1_000_000;
        sender.maybe_enter_or_exit_probe_rtt(now, false, false, 10_000_000);
        sender.maybe_update_min_rtt(now, Duration::from_millis(310));
        sender.maybe_update_min_rtt(now, Duration::from_millis(300));
        sender.maybe_enter_or_exit_probe_rtt(now + PROBE_RTT_TIME, true, false, 10_000_000);
        assert_eq!(sender.mode, Mode::ProbeBw);
        assert_eq!(sender.min_rtt, Duration::from_millis(300));
        assert_eq!(sender.cwnd, 4_000_000);
    }

    #[test]
    fn natural_low_rtt_refreshes_the_probe_deadline() {
        let mut sender = taut();
        let now = Instant::now();
        sender.min_rtt = Duration::from_millis(200);
        sender.min_rtt_timestamp = Some(now - MIN_RTT_EXPIRY - Duration::from_secs(1));
        assert!(!sender.maybe_update_min_rtt(now, Duration::from_millis(201)));
        assert_eq!(sender.min_rtt_timestamp, Some(now));
        assert_eq!(sender.min_rtt, Duration::from_millis(200));
        assert!(sender.maybe_update_min_rtt(
            now + MAX_MIN_RTT_AGE + Duration::from_secs(1),
            Duration::from_millis(200)
        ));
    }

    #[test]
    fn adapts_to_capacity_and_propagation_changes() {
        for seed in 0..4 {
            for path in [
                Path {
                    seed,
                    rate_change: Some((Duration::from_secs(8), 3_125_000)),
                    ..Path::default()
                },
                Path {
                    seed,
                    rate: 3_125_000,
                    rate_change: Some((Duration::from_secs(8), 12_500_000)),
                    ..Path::default()
                },
                Path {
                    seed,
                    delay_change: Some((Duration::from_secs(8), Duration::from_millis(150))),
                    ..Path::default()
                },
                Path {
                    seed,
                    delay_change: Some((Duration::from_secs(8), Duration::from_millis(30))),
                    ..Path::default()
                },
            ] {
                let mut sender = taut();
                sender.rng = Pcg32::seed_from_u64(seed);
                let outcome = path.run(&mut sender, Duration::from_secs(60));
                assert!(outcome.utilization > 0.9, "{path:?}: {outcome:?}");
                assert!(outcome.loss < 0.04, "{path:?}: {outcome:?}");
                if path.rate_change.is_some() {
                    assert!(
                        outcome.mean_rtt < path.one_way * 2 + Duration::from_millis(50),
                        "{path:?}: {outcome:?} min {:?} policer {:?}",
                        sender.min_rtt,
                        sender.policer.bandwidth()
                    );
                }
                if let Some((_, delay)) = path.delay_change {
                    assert!(sender.min_rtt >= delay * 2);
                    assert!(
                        sender.min_rtt < delay * 2 + Duration::from_millis(10),
                        "{path:?}: {:?}",
                        sender.min_rtt
                    );
                }
            }
        }
    }

    #[test]
    fn sustains_ten_percent_random_loss() {
        for seed in 0..16 {
            for jitter in [Duration::ZERO, Duration::from_millis(50)] {
                let mut sender = taut();
                sender.rng = Pcg32::seed_from_u64(seed);
                let outcome = Path {
                    seed,
                    loss: 0.1,
                    jitter,
                    ..Path::default()
                }
                .run(&mut sender, Duration::from_secs(10));
                assert!(
                    outcome.utilization > 0.85,
                    "seed {seed}, jitter {jitter:?}: {outcome:?}"
                );
            }
        }
    }

    /// Startup keeps the baseline gain, which competing flows need; overshoot into a large
    /// policer bucket must not exceed the baseline's.
    #[test]
    fn startup_overshoot_at_large_policer_buckets_stays_within_baseline() {
        use quinn_proto::congestion::{QuicheBbr, QuicheBbrConfig};
        for seed in 0..4 {
            let path = Path {
                seed,
                policer: Some((6_250_000, 1_000_000)),
                ..Path::default()
            };
            let mut sender = taut();
            sender.rng = Pcg32::seed_from_u64(seed);
            let ours = path.run(&mut sender, Duration::from_secs(10));
            let base = path.run(
                &mut QuicheBbr::new(Arc::new(QuicheBbrConfig::default()), 1200),
                Duration::from_secs(10),
            );
            assert!(
                ours.startup_dropped <= base.startup_dropped * 21 / 20,
                "seed {seed}: ours {ours:?}, base {base:?}"
            );
            assert!(ours.utilization > 0.49, "seed {seed}: {ours:?}");
        }
    }

    #[test]
    fn fills_lossy_long_fat_pipe() {
        for loss in [0.0, 0.01, 0.03] {
            let outcome = Path {
                loss,
                ..Path::default()
            }
            .run(&mut taut(), Duration::from_secs(20));
            assert!(outcome.utilization > 0.8, "loss {loss}: {outcome:?}");
        }
    }

    #[test]
    fn paces_at_policer_rate() {
        // A 50 Mbit/s policer in front of the 100 Mbit/s bottleneck; bbr_quiche loses 6% with
        // the small bucket and 12% with the large one, whose bursts also let probes above the
        // policer rate pass now and then.
        for (bucket, max_loss) in [(65_536, 0.02), (1_000_000, 0.05)] {
            for seed in 0..16 {
                let path = Path {
                    policer: Some((6_250_000, bucket)),
                    seed,
                    ..Path::default()
                };
                let mut sender = taut();
                sender.rng = Pcg32::seed_from_u64(seed);
                let outcome = path.run(&mut sender, Duration::from_secs(40));
                assert!(outcome.utilization > 0.46, "bucket {bucket}: {outcome:?}");
                assert!(outcome.loss < max_loss, "bucket {bucket}: {outcome:?}");
            }
        }
    }

    #[test]
    fn random_loss_is_not_policing() {
        for loss in [0.03, 0.05, 0.1] {
            for seed in 0..4 {
                let mut taut = taut();
                Path {
                    loss,
                    seed,
                    ..Path::default()
                }
                .run(&mut taut, Duration::from_secs(40));
                assert_eq!(taut.policer.activations, 0, "loss {loss}, seed {seed}");
            }
        }
    }
}
