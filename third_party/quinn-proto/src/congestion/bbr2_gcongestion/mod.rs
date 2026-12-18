// Copyright (C) 2024, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! BBRv2 from cloudflare/quiche `recovery/gcongestion` (itself ported from Google quiche), adapted
//! to quinn's [`Controller`]. Files other than this one are kept as in upstream apart from module
//! paths; this file keeps upstream's interface types and adds the quinn adapter at the end.

// Upstream gates qlog and internal hooks behind its own features, which are not ported.
#![allow(unexpected_cfgs)]
// Upstream accessors used only by its qlog and stats code.
#![allow(dead_code)]
// Upstream visibility is kept as is.
#![allow(unreachable_pub)]
// Upstream style differs from quinn's clippy configuration.
#![allow(clippy::use_self, clippy::enum_variant_names)]

mod bandwidth;
mod bbr;
mod bbr2;

use std::any::Any;
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use self::bandwidth::Bandwidth;
use self::bbr2::BBRv2;
use super::{Controller, ControllerFactory, ControllerMetrics};
use crate::connection::RttEstimator;

#[derive(Debug)]
pub struct Lost {
    pub(super) packet_number: u64,
    pub(super) bytes_lost: usize,
}

#[derive(Debug)]
pub struct Acked {
    pub(super) pkt_num: u64,
    pub(super) time_sent: Instant,
}

pub(super) trait CongestionControl: Debug {
    /// Returns the name of the current state of the congestion control state
    /// machine. Used to annotate qlogs after state transitions.
    #[cfg(feature = "gcongestion_qlog")]
    fn state_str(&self) -> &'static str;

    /// Returns the size of the current congestion window in bytes. Note, this
    /// is not the *available* window. Some send algorithms may not use a
    /// congestion window and will return 0.
    fn get_congestion_window(&self) -> usize;

    /// Returns the size of the current congestion window in packets. Note, this
    /// is not the *available* window. Some send algorithms may not use a
    /// congestion window and will return 0.
    fn get_congestion_window_in_packets(&self) -> usize;

    /// Make decision on whether the sender can send right now.  Note that even
    /// when this method returns true, the sending can be delayed due to pacing.
    fn can_send(&self, bytes_in_flight: usize) -> bool;

    /// Inform that we sent `bytes` to the wire, and if the packet is
    /// retransmittable. `bytes_in_flight` is the number of bytes in flight
    /// before the packet was sent. Note: this function must be called for
    /// every packet sent to the wire.
    fn on_packet_sent(
        &mut self, sent_time: Instant, bytes_in_flight: usize,
        packet_number: u64, bytes: usize, is_retransmissible: bool,
    );

    /// Inform that `packet_number` has been neutered.
    fn on_packet_neutered(&mut self, _packet_number: u64) {}

    /// Indicates an update to the congestion state, caused either by an
    /// incoming ack or loss event timeout. `rtt_updated` indicates whether a
    /// new `latest_rtt` sample has been taken, `prior_in_flight` the bytes in
    /// flight prior to the congestion event. `acked_packets` and `lost_packets`
    /// are any packets considered acked or lost as a result of the
    /// congestion event.
    #[allow(clippy::too_many_arguments)]
    fn on_congestion_event(
        &mut self, rtt_updated: bool, prior_in_flight: usize,
        bytes_in_flight: usize, event_time: Instant, acked_packets: &[Acked],
        lost_packets: &[Lost], least_unacked: u64, rtt_stats: &RttStats,
        recovery_stats: &mut RecoveryStats,
    );

    /// Called when an RTO fires.  Resets the retransmission alarm if there are
    /// remaining unacked packets.
    fn on_retransmission_timeout(&mut self, packets_retransmitted: bool);

    /// Called when connection migrates and cwnd needs to be reset.
    #[allow(dead_code)]
    fn on_connection_migration(&mut self);

    /// Adjust the current cwnd to a new maximal size
    fn limit_cwnd(&mut self, _max_cwnd: usize) {}

    fn is_in_recovery(&self) -> bool;

    #[allow(dead_code)]
    fn is_cwnd_limited(&self, bytes_in_flight: usize) -> bool;

    fn pacing_rate(
        &self, bytes_in_flight: usize, rtt_stats: &RttStats,
    ) -> Bandwidth;

    fn bandwidth_estimate(&self, rtt_stats: &RttStats) -> Bandwidth;

    fn max_bandwidth(&self) -> Bandwidth;

    fn update_mss(&mut self, new_mss: usize);

    fn on_app_limited(&mut self, _bytes_in_flight: usize) {}

    #[cfg(feature = "qlog")]
    fn ssthresh(&self) -> Option<u64> {
        None
    }
}

/// BBR settings used to customize the algorithm's behavior.
///
/// This functionality is experimental and will be removed in the future.
///
/// A congestion control algorithm has dual-responsibility of effective network
/// utilization and avoiding congestion. Custom values should be choosen
/// carefully since incorrect values can lead to network degradation for all
/// connections on the shared network.
#[derive(Debug, Default, Copy, Clone, PartialEq)]
#[repr(C)]
#[doc(hidden)]
pub struct BbrParams {
    /// Controls the BBR startup gain.
    pub startup_cwnd_gain: Option<f32>,

    /// Controls the BBR startup pacing gain.
    pub startup_pacing_gain: Option<f32>,

    /// Controls the BBR full bandwidth threshold.
    pub full_bw_threshold: Option<f32>,

    /// Controls the number of rounds to stay in STARTUP before
    /// exiting due to bandwidth plateau.
    pub startup_full_bw_rounds: Option<usize>,

    /// Controls the BBR startup loss count necessary to exit startup.
    pub startup_full_loss_count: Option<usize>,

    /// Controls the BBR drain cwnd gain.
    pub drain_cwnd_gain: Option<f32>,

    /// Controls the BBR drain pacing gain.
    pub drain_pacing_gain: Option<f32>,

    /// Controls if BBR should respect Reno coexistence.
    pub enable_reno_coexistence: Option<bool>,

    /// Controls if BBR should enable code in Bandwidth Sampler that
    /// attempts to avoid overestimating bandwidth on ack compression.
    pub enable_overestimate_avoidance: Option<bool>,

    /// Controls if BBR should enable a possible fix in Bandwidth
    /// Sampler that attempts to bandwidth over estimation avoidance.
    pub choose_a0_point_fix: Option<bool>,

    /// Controls the BBR bandwidth probe up pacing gain.
    pub probe_bw_probe_up_pacing_gain: Option<f32>,

    /// Controls the BBR bandwidth probe down pacing gain.
    pub probe_bw_probe_down_pacing_gain: Option<f32>,

    /// Controls the BBR probe bandwidth DOWN/CRUISE/REFILL cwnd gain.
    pub probe_bw_cwnd_gain: Option<f32>,

    /// Controls the BBR probe bandwidth UP cwnd gain.
    pub probe_bw_up_cwnd_gain: Option<f32>,

    /// Controls the BBR probe RTT pacing gain.
    pub probe_rtt_pacing_gain: Option<f32>,

    /// Controls the BBR probe RTT cwnd gain.
    pub probe_rtt_cwnd_gain: Option<f32>,

    /// Controls the number of rounds BBR should stay in probe up if
    /// bytes_in_flight doesn't drop below target.
    pub max_probe_up_queue_rounds: Option<usize>,

    /// Controls the BBR loss threshold.
    pub loss_threshold: Option<f32>,

    /// Controls if BBR should use bytes delievered as an estimate for
    /// inflight_hi.
    pub use_bytes_delivered_for_inflight_hi: Option<bool>,

    /// Controls if BBR should adjust startup pacing at round end.
    pub decrease_startup_pacing_at_end_of_round: Option<bool>,

    /// Controls the BBR bandwidth lo reduction strategy.
    pub bw_lo_reduction_strategy: Option<BbrBwLoReductionStrategy>,

    /// Determines whether app limited rounds with no bandwidth growth count
    /// towards the rounds threshold to exit startup.
    pub ignore_app_limited_for_no_bandwidth_growth: Option<bool>,

    /// Initial pacing rate for a new connection before an RTT
    /// estimate is available.  This rate serves as an upper bound on
    /// the initial pacing rate, which is calculated by dividing the
    /// initial cwnd by the first RTT estimate.
    pub initial_pacing_rate_bytes_per_second: Option<u64>,

    /// Lower bound on the congestion window in packets.  If not set,
    /// the initial congestion window is used as the lower bound.
    pub min_cwnd_packets: Option<usize>,

    /// If true, scale the pacing rate when updating mss when doing pmtud.
    pub scale_pacing_rate_by_mss: Option<bool>,

    /// Disable `has_stayed_long_enough_in_probe_down` which can cause ProbeDown
    /// to exit early.
    pub disable_probe_down_early_exit: Option<bool>,

    /// Set the expected send time for packets when using BBR to `now`
    /// instead of `get_next_release_time()`.  Setting the time based
    /// on `get_next_release_time()` can result in artificially low
    /// minRTT measurements which will make BBR misbehave.
    pub time_sent_set_to_now: Option<bool>,

    /// Selects the RTT jump detector implementation.
    #[cfg(feature = "internal")]
    pub rtt_jump_detector: Option<BbrRttJumpDetector>,
}

/// Selects which RTT jump detector BBR uses.
///
/// This functionality is experimental and will be removed in the future.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
#[doc(hidden)]
pub enum BbrRttJumpDetector {
    /// Disables RTT jump detection.
    #[default]
    Disabled  = 0,

    /// Connection-lifetime minimum baseline with a strict multiplicative jump
    /// test and a sample/duration confirmation gate.
    GlobalMin = 1,

    /// 3-state Hidden Markov Model (HMM) decoded with a scaled forward filter.
    Hmm       = 2,
}


/// Controls BBR's bandwidth reduction strategy on congestion event.
///
/// This functionality is experimental and will be removed in the future.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(C)]
#[doc(hidden)]
pub enum BbrBwLoReductionStrategy {
    /// Uses the default strategy based on `BBRBeta`.
    Default           = 0,

    /// Considers min-rtt to estimate bandwidth reduction.
    MinRttReduction   = 1,

    /// Considers inflight data to estimate bandwidth reduction.
    InflightReduction = 2,

    /// Considers cwnd to estimate bandwidth reduction.
    CwndReduction     = 3,
}

/// Upstream passes its RTT statistics through; BBRv2 does not read them.
#[derive(Debug, Default)]
pub(crate) struct RttStats;

/// Statistics BBRv2 records about leaving startup.
#[derive(Debug, Default)]
pub(crate) struct RecoveryStats {
    startup_exit: Option<StartupExit>,
}

impl RecoveryStats {
    // Record statistics when a CCA first exits startup.
    pub fn set_startup_exit(&mut self, startup_exit: StartupExit) {
        if self.startup_exit.is_none() {
            self.startup_exit = Some(startup_exit);
        }
    }
}

/// Statistics from when a CCA first exited the startup phase.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct StartupExit {
    /// The congestion_window recorded at Startup exit.
    pub cwnd: usize,

    /// The bandwidth estimate recorded at Startup exit.
    pub bandwidth: Option<u64>,

    /// The reason a CCA exited the startup phase.
    pub reason: StartupExitReason,
}

impl StartupExit {
    fn new(
        cwnd: usize, bandwidth: Option<Bandwidth>, reason: StartupExitReason,
    ) -> Self {
        let bandwidth = bandwidth.map(Bandwidth::to_bytes_per_second);
        Self {
            cwnd,
            bandwidth,
            reason,
        }
    }
}

/// The reason a CCA exited the startup phase.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum StartupExitReason {
    /// Exit slow start or BBR startup due to excessive loss
    Loss,

    /// Exit BBR startup due to bandwidth plateau.
    BandwidthPlateau,

    /// Exit BBR startup due to persistent queue.
    PersistentQueue,
}

// quinn adapter

/// Same upper bound as upstream recovery.
const MAX_WINDOW_PACKETS: usize = 20_000;
/// Lower bound on the window, as Google quiche's BBRv2 default.
const MIN_WINDOW_PACKETS: usize = 4;
/// quinn's default initial RTT, used until the first sample.
const INITIAL_RTT: Duration = Duration::from_millis(333);

/// BBRv2 from cloudflare/quiche with its default parameters
#[derive(Debug)]
pub struct QuicheBbr2 {
    bbr: BBRv2,
    config: Arc<QuicheBbr2Config>,
    mtu: u16,
    acked: Vec<Acked>,
    lost: Vec<Lost>,
    event_bytes: u64,
    stats: RecoveryStats,
}

impl QuicheBbr2 {
    /// Construct a sender for the current MTU
    pub fn new(config: Arc<QuicheBbr2Config>, current_mtu: u16) -> Self {
        let mtu = usize::from(current_mtu);
        let initial_packets = (config.initial_window as usize).div_ceil(mtu).max(MIN_WINDOW_PACKETS);
        let params = BbrParams {
            min_cwnd_packets: Some(MIN_WINDOW_PACKETS),
            ..Default::default()
        };
        Self {
            bbr: BBRv2::new(initial_packets, MAX_WINDOW_PACKETS, mtu, INITIAL_RTT, Some(&params)),
            config,
            mtu: current_mtu,
            acked: Vec::new(),
            lost: Vec::new(),
            event_bytes: 0,
            stats: RecoveryStats::default(),
        }
    }
}

impl Controller for QuicheBbr2 {
    fn on_packet_sent(&mut self, now: Instant, packet_number: u64, bytes: u64, prior_in_flight: u64) {
        self.bbr.on_packet_sent(now, prior_in_flight as usize, packet_number, bytes as usize, true);
    }

    fn on_packet_acked(&mut self, _now: Instant, packet_number: u64, bytes: u64, sent: Instant) {
        self.acked.push(Acked { pkt_num: packet_number, time_sent: sent });
        self.event_bytes += bytes;
    }

    fn on_packet_lost(&mut self, _now: Instant, packet_number: u64, bytes: u64) {
        self.lost.push(Lost { packet_number, bytes_lost: bytes as usize });
        self.event_bytes += bytes;
    }

    fn on_ack_event_end(&mut self, now: Instant, in_flight: u64, least_unacked: u64) {
        if self.acked.is_empty() && self.lost.is_empty() {
            return;
        }
        self.bbr.on_congestion_event(
            true,
            (in_flight + self.event_bytes) as usize,
            in_flight as usize,
            now,
            &self.acked,
            &self.lost,
            least_unacked,
            &RttStats,
            &mut self.stats,
        );
        self.acked.clear();
        self.lost.clear();
        self.event_bytes = 0;
    }

    fn on_app_limited(&mut self, in_flight: u64) {
        self.bbr.on_app_limited(in_flight as usize);
    }

    fn on_ack(&mut self, _now: Instant, _sent: Instant, _bytes: u64, _app_limited: bool, _rtt: &RttEstimator) {}

    fn on_congestion_event(&mut self, _now: Instant, _sent: Instant, _is_persistent_congestion: bool, _lost_bytes: u64) {}

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.bbr.update_mss(usize::from(new_mtu));
    }

    fn window(&self) -> u64 {
        self.bbr.get_congestion_window() as u64
    }

    fn pacing_rate(&self) -> Option<u64> {
        Some(self.bbr.pacing_rate(0, &RttStats).to_bytes_per_second().max(1))
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: self.pacing_rate().map(|rate| rate * 8),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        // BBRv2 state is not cloneable upstream; a copy restarts from the initial state.
        Box::new(Self::new(self.config.clone(), self.mtu))
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the [`QuicheBbr2`] congestion controller
#[derive(Debug, Clone)]
pub struct QuicheBbr2Config {
    initial_window: u64,
}

impl QuicheBbr2Config {
    /// Initial congestion window in bytes
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for QuicheBbr2Config {
    /// Same initial window as [`super::BbrConfig`]: 200 datagrams of 1200 bytes
    fn default() -> Self {
        Self {
            initial_window: 200 * super::BASE_DATAGRAM_SIZE,
        }
    }
}

impl ControllerFactory for QuicheBbr2Config {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(QuicheBbr2::new(self, current_mtu))
    }
}

#[cfg(test)]
mod adapter_tests {
    use super::*;
    use crate::congestion::simulation::utilization;

    #[test]
    fn fills_long_fat_pipe_below_loss_threshold() {
        // A 190 ms, 100 Mbit/s path with a 100 ms drop-tail queue, as in the TUIC lab comparison.
        for loss in [0.0, 0.01] {
            let mut bbr = QuicheBbr2::new(Arc::new(QuicheBbr2Config::default()), 1200);
            let utilization = utilization(&mut bbr, loss, Duration::from_secs(20));
            assert!(utilization > 0.9, "loss {loss}: utilization {utilization:.2}");
        }
        // Above the 1.5% loss threshold BBRv2 bounds inflight but keeps most of the link.
        let mut bbr = QuicheBbr2::new(Arc::new(QuicheBbr2Config::default()), 1200);
        let utilization = utilization(&mut bbr, 0.03, Duration::from_secs(20));
        assert!(utilization > 0.6, "loss 0.03: utilization {utilization:.2}");
    }
}
