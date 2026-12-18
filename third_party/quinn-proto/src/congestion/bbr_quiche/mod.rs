//! BBRv1 sender ported from Google QUICHE `bbr_sender.cc` (BSD-3-Clause; see `LICENSE`)
//! using the standard BBRv1 gain profile and per-packet delivery rate sampling.

use std::any::Any;
use std::sync::Arc;

use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

use super::{Controller, ControllerFactory, ControllerMetrics};
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

mod filter;
mod sampler;

use filter::MaxFilter;
use sampler::{bandwidth_from_delta, Sampler, SendTimeState};

const MIN_WINDOW_PACKETS: u64 = 4;
const MAX_WINDOW_PACKETS: u64 = 10_000;
const MIN_PACING_RATE: u64 = 65_536;
const HIGH_GAIN: f64 = 2.885;
const HIGH_CWND_GAIN: f64 = 2.0;
const CWND_GAIN: f64 = 2.0;
const PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const BANDWIDTH_WINDOW_ROUNDS: u64 = PACING_GAIN.len() as u64 + 2;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const STARTUP_ROUNDS_WITHOUT_GROWTH: u64 = 3;
const STARTUP_FULL_LOSS_COUNT: u64 = 8;
const STARTUP_LOSS_THRESHOLD: f64 = 0.02;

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

/// BBRv1 with per-packet bandwidth sampling and rate-based pacing
#[derive(Debug, Clone)]
pub struct QuicheBbr {
    mode: Mode,
    sampler: Sampler,
    round_trip_count: u64,
    last_sent_packet: Option<u64>,
    current_round_trip_end: Option<u64>,
    num_loss_events_in_round: u64,
    bytes_lost_in_round: u64,
    max_bandwidth: MaxFilter<u64>,
    min_rtt: Duration,
    min_rtt_timestamp: Option<Instant>,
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
    last_sample_is_app_limited: bool,
    recovery: Recovery,
    end_recovery_at: Option<u64>,
    recovery_window: u64,
    max_datagram_size: u64,
    bytes_in_flight: u64,
    acked: Vec<(u64, u64)>,
    lost: Vec<(u64, u64)>,
    rng: Pcg32,
}

impl QuicheBbr {
    /// Construct a sender for the current MTU
    pub fn new(config: Arc<QuicheBbrConfig>, current_mtu: u16) -> Self {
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
            max_bandwidth: MaxFilter::new(BANDWIDTH_WINDOW_ROUNDS),
            min_rtt: Duration::ZERO,
            min_rtt_timestamp: None,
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
            last_sample_is_app_limited: false,
            recovery: Recovery::Idle,
            end_recovery_at: None,
            recovery_window: MAX_WINDOW_PACKETS * mtu,
            max_datagram_size: mtu,
            bytes_in_flight: 0,
            acked: Vec::new(),
            lost: Vec::new(),
            rng: Pcg32::from_rng(&mut rand::rng()),
        }
    }

    fn bandwidth_estimate(&self) -> u64 {
        self.max_bandwidth.best()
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
            (HIGH_GAIN * bandwidth_from_delta(self.initial_cwnd, self.effective_min_rtt()) as f64)
                as u64
        } else {
            self.pacing_rate
        };
        rate.max(MIN_PACING_RATE)
    }

    fn target_cwnd(&self, gain: f64) -> u64 {
        let bdp = (self.effective_min_rtt().as_nanos() * self.bandwidth_estimate() as u128
            / 1_000_000_000) as u64;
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
        let expired = !self.min_rtt.is_zero()
            && self
                .min_rtt_timestamp
                .is_some_and(|at| now > at + MIN_RTT_EXPIRY);
        if expired || sample < self.min_rtt || self.min_rtt.is_zero() {
            self.min_rtt = sample;
            self.min_rtt_timestamp = Some(now);
        }
        expired
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = HIGH_GAIN;
        self.cwnd_gain = HIGH_CWND_GAIN;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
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

    fn check_if_full_bandwidth_reached(&mut self, last_state: Option<SendTimeState>) {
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
        if self.rounds_without_bandwidth_gain >= STARTUP_ROUNDS_WITHOUT_GROWTH
            || self.should_exit_startup_due_to_loss(last_state)
        {
            self.is_at_full_bandwidth = true;
        }
    }

    fn should_exit_startup_due_to_loss(&self, last_state: Option<SendTimeState>) -> bool {
        let Some(state) = last_state else {
            return false;
        };
        if self.num_loss_events_in_round < STARTUP_FULL_LOSS_COUNT {
            return false;
        }
        state.bytes_in_flight > 0
            && self.bytes_lost_in_round > 0
            && self.bytes_lost_in_round as f64
                > state.bytes_in_flight as f64 * STARTUP_LOSS_THRESHOLD
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = 1.0 / HIGH_GAIN;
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
    ) {
        if min_rtt_expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.exit_probe_rtt_at = None;
        }
        if self.mode == Mode::ProbeRtt {
            self.sampler.on_app_limited();
            match self.exit_probe_rtt_at {
                None => {
                    if self.bytes_in_flight < self.min_cwnd + self.max_datagram_size {
                        self.exit_probe_rtt_at = Some(now + PROBE_RTT_TIME);
                        self.probe_rtt_round_passed = false;
                    }
                }
                Some(exit_at) => {
                    if is_round_start {
                        self.probe_rtt_round_passed = true;
                    }
                    if now >= exit_at && self.probe_rtt_round_passed {
                        self.min_rtt_timestamp = Some(now);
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

    fn on_event(&mut self, now: Instant, in_flight: u64) {
        let acked = std::mem::take(&mut self.acked);
        let lost = std::mem::take(&mut self.lost);
        let acked_bytes: u64 = acked.iter().map(|p| p.1).sum();
        let lost_bytes: u64 = lost.iter().map(|p| p.1).sum();
        let prior_in_flight = in_flight + acked_bytes + lost_bytes;
        self.bytes_in_flight = in_flight;

        let acked_before = self.sampler.total_bytes_acked();
        let lost_before = self.sampler.total_bytes_lost();
        let mut is_round_start = false;
        if let Some(&(last_acked, _)) = acked.last() {
            is_round_start = self.update_round_trip_counter(last_acked);
            self.update_recovery_state(last_acked, !lost.is_empty(), is_round_start);
        }

        let sample = self.sampler.on_congestion_event(
            now,
            &acked,
            &lost,
            self.bandwidth_estimate(),
            self.round_trip_count,
        );
        if let Some(state) = sample.last_packet_state {
            self.last_sample_is_app_limited = state.is_app_limited;
        }
        if acked_before != self.sampler.total_bytes_acked()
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

        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, prior_in_flight, !lost.is_empty());
        }
        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bandwidth_reached(sample.last_packet_state);
        }
        self.maybe_exit_startup_or_drain(now);
        self.maybe_enter_or_exit_probe_rtt(now, is_round_start, min_rtt_expired);

        let bytes_acked = self.sampler.total_bytes_acked() - acked_before;
        self.calculate_pacing_rate();
        self.calculate_cwnd(bytes_acked);
        self.calculate_recovery_window(bytes_acked, bytes_lost);
        if is_round_start {
            self.num_loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
        }

        // Reuse the allocations.
        self.acked = acked;
        self.acked.clear();
        self.lost = lost;
        self.lost.clear();
    }
}

impl Controller for QuicheBbr {
    fn on_packet_sent(
        &mut self,
        now: Instant,
        packet_number: u64,
        bytes: u64,
        prior_in_flight: u64,
    ) {
        self.last_sent_packet = Some(packet_number);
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
        if !self.acked.is_empty() || !self.lost.is_empty() {
            self.on_event(now, in_flight);
        }
        // Lost MTU probes leave the transport without an on_packet_lost callback.
        // Cleanup is also required when the event contains no ACK/loss samples.
        self.sampler.remove_obsolete_packets(least_unacked);
    }

    fn on_app_limited(&mut self, in_flight: u64) {
        if in_flight >= self.window() {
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
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.min_cwnd;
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
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: Some(self.effective_pacing_rate() * 8),
        }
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

/// Configuration for the [`QuicheBbr`] congestion controller
#[derive(Debug, Clone)]
pub struct QuicheBbrConfig {
    initial_window: u64,
}

impl QuicheBbrConfig {
    /// Initial congestion window in bytes
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for QuicheBbrConfig {
    /// Same initial window as [`super::BbrConfig`]: 200 datagrams of 1200 bytes
    fn default() -> Self {
        Self {
            initial_window: 200 * super::BASE_DATAGRAM_SIZE,
        }
    }
}

impl ControllerFactory for QuicheBbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(QuicheBbr::new(self, current_mtu))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::congestion::simulation::utilization;

    #[test]
    fn fills_lossy_long_fat_pipe() {
        // A 190 ms, 100 Mbit/s path with a 100 ms drop-tail queue, as in the TUIC lab comparison.
        for loss in [0.0, 0.01, 0.03] {
            let mut bbr = QuicheBbr::new(Arc::new(QuicheBbrConfig::default()), 1200);
            let utilization = utilization(&mut bbr, loss, Duration::from_secs(20));
            assert!(utilization > 0.8, "loss {loss}: utilization {utilization:.2}");
        }
    }
}
