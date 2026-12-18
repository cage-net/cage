//! Cage Cable unified connection health state machine, dynamic per-turn H3 keepalive, and H3 route cooldown (spec §4.3, §4.4, §7.3, §10.2, §10.3).
//!
//! Design principles:
//! - Split connection health into 4 orthogonal dimensions: `path_reachable` (bidirectional reachability on the current path, gated by `path_epoch` to ignore stale replies from old paths),
//!   `write_stalled` / `pending_tx_bytes` / `write_wait_us` (application write progress and send-queue backlog),
//!   `active_streams` (dispatch capacity), and `draining` (irreversible draining terminal state);
//! - Schedule standard QUIC `PING` on H3 only while active application streams exist (`active > 0`), with zero keepalive on an idle pool;
//! - Use peer `ACK` progress (`frame_rx.acks` / largest acked 1-RTT packet) as bidirectional uplink confirmation evidence; unrelated downlink traffic cannot clear an uplink stall;
//! - Maintain H3 route cooldown per `(Exit, service)`; repeated `Alt-Svc` hints during cooldown must never cancel or shorten it.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Send-queue backlog threshold: interactive streams prefer avoiding connections above this value or the write-wait threshold (§4.4, §7.3).
pub const CONGESTED_PENDING_BYTES: usize = 32 * 1024;
/// Recent write-wait congestion threshold (microseconds, 80 ms).
pub const CONGESTED_WRITE_WAIT_US: u64 = 80_000;

/// Four-dimensional health snapshot shared by connection pooling, keepalive timers, and dispatch selection (§7.3 decision table).
#[derive(Debug, Default)]
pub struct ConnHealth {
    /// Whether the current path is confirmed bidirectionally reachable (matching H2 `PING ACK` or new QUIC `ACK` in the current `path_epoch`).
    path_reachable: AtomicBool,
    /// Path generation counter: incremented on network switch or source-port migration so stale replies from an old path cannot clear a new path fault.
    path_epoch: AtomicU64,
    /// Whether writes are persistently stalled (cleared only when application writes make progress; `PING ACK` alone does not clear send-queue backlog).
    write_stalled: AtomicBool,
    /// Pending outbound application bytes on this connection (including bytes queued and not yet flushed to the transport).
    pending_tx_bytes: AtomicUsize,
    /// Recent write-wait duration in microseconds (EWMA-smoothed).
    write_wait_us: AtomicU64,
    /// Whether the connection has entered `Draining` (`GOAWAY` or soft lifetime/byte/request limit; irreversible once entered).
    draining: AtomicBool,
}

impl ConnHealth {
    pub fn new() -> Self {
        Self {
            path_reachable: AtomicBool::new(true),
            path_epoch: AtomicU64::new(0),
            write_stalled: AtomicBool::new(false),
            pending_tx_bytes: AtomicUsize::new(0),
            write_wait_us: AtomicU64::new(0),
            draining: AtomicBool::new(false),
        }
    }

    pub fn is_path_reachable(&self) -> bool {
        self.path_reachable.load(Ordering::Acquire)
    }

    pub fn path_epoch(&self) -> u64 {
        self.path_epoch.load(Ordering::Acquire)
    }

    pub fn is_write_stalled(&self) -> bool {
        self.write_stalled.load(Ordering::Acquire)
    }

    pub fn pending_tx_bytes(&self) -> usize {
        self.pending_tx_bytes.load(Ordering::Relaxed)
    }

    pub fn write_wait_us(&self) -> u64 {
        self.write_wait_us.load(Ordering::Relaxed)
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Enters irreversible `Draining`: dispatch is never restored even if healthy feedback arrives later (§7.3).
    pub fn mark_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Marks the current path unreachable (confirmation budget exhausted); remains non-dispatchable if already `Draining`.
    pub fn mark_path_unreachable(&self) {
        self.path_reachable.store(false, Ordering::Release);
    }

    /// Clears a path fault only if the feedback matches the current `path_epoch`; never clears `draining` or `write_stalled` (§7.3).
    pub fn mark_path_confirmed(&self, observed_epoch: u64) -> bool {
        if observed_epoch != self.path_epoch.load(Ordering::Acquire) {
            return false;
        }
        self.path_reachable.store(true, Ordering::Release);
        !self.is_draining()
    }

    /// Increments the path epoch on path switch or source-port migration, requiring fresh bidirectional confirmation on the new path.
    pub fn advance_path_epoch(&self) -> u64 {
        self.path_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    /// Marks the outbound write path as persistently stalled (does not affect `path_reachable`).
    pub fn mark_write_stalled(&self, stalled: bool) {
        self.write_stalled.store(stalled, Ordering::Release);
    }

    /// Records pending outbound application bytes enqueued/dequeued.
    pub fn add_pending_tx(&self, bytes: usize) {
        self.pending_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn sub_pending_tx(&self, bytes: usize) {
        let _ = self
            .pending_tx_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(bytes))
            });
    }

    /// Records a completed application write and its wait time, updating the EWMA and clearing `write_stalled`.
    pub fn record_write_progress(&self, wait: Duration) {
        let sample = wait.as_micros().min(u64::MAX as u128) as u64;
        let prev = self.write_wait_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample
        } else {
            (prev.saturating_mul(3).saturating_add(sample)) / 4
        };
        self.write_wait_us.store(next, Ordering::Relaxed);
        self.write_stalled.store(false, Ordering::Release);
    }

    /// Returns whether the uplink send queue is backlogged or experiencing sustained write waits (used for pool selection).
    pub fn is_write_congested(&self) -> bool {
        self.is_write_stalled()
            || self.pending_tx_bytes() >= CONGESTED_PENDING_BYTES
            || self.write_wait_us() >= CONGESTED_WRITE_WAIT_US
    }

    /// Returns whether new streams may be dispatched to this connection: not draining, path reachable, and not write-stalled.
    pub fn is_dispatchable(&self) -> bool {
        !self.is_draining() && self.is_path_reachable() && !self.is_write_stalled()
    }

    /// Connection selection sort key (smaller is preferred): favors uncongested connections with fewer bulk streams, lower write wait, fewer pending bytes, and fewer active streams.
    pub fn dispatch_rank(&self, bulk_streams: usize, active_streams: usize) -> (u8, usize, u64, usize, usize) {
        let congested = u8::from(self.is_write_congested());
        let pending_bucket = self.pending_tx_bytes() / 4096;
        let wait_ms = self.write_wait_us() / 1000;
        (congested, bulk_streams, wait_ms, pending_bucket, active_streams)
    }
}

/// H3 routing and cooldown state maintained independently per access network (`Exit`) (§4.4).
#[derive(Debug, Clone)]
pub struct H3RouteState {
    pub hinted: bool,
    pub cooldown_until: Option<Instant>,
    pub consecutive_failures: u32,
}

impl Default for H3RouteState {
    fn default() -> Self {
        Self {
            hinted: false,
            cooldown_until: None,
            consecutive_failures: 0,
        }
    }
}

/// Base H3 cooldown duration (30s) and maximum backoff cap (300s).
pub const H3_COOLDOWN_BASE: Duration = Duration::from_secs(30);
pub const H3_COOLDOWN_MAX: Duration = Duration::from_secs(300);

impl H3RouteState {
    /// Records an `Alt-Svc: h3=...` hint: notes H3 support, but **never** cancels or shortens an active cooldown (§4.4).
    pub fn on_alt_svc(&mut self) {
        self.hinted = true;
    }

    /// Returns whether H3 may currently be attempted (hint observed and not in cooldown).
    pub fn can_try_h3(&self, now: Instant) -> bool {
        if !self.hinted {
            return false;
        }
        self.cooldown_until.is_none_or(|until| now >= until)
    }

    /// Records a successful H3 transport connect: clears cooldown and consecutive failure count.
    pub fn on_success(&mut self) {
        self.hinted = true;
        self.cooldown_until = None;
        self.consecutive_failures = 0;
    }

    /// Records an H3 transport connect failure (UDP/QUIC transport failures only, excluding target dial, auth, or certificate errors) with capped exponential backoff.
    pub fn on_transport_failure(&mut self, now: Instant) -> Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = (self.consecutive_failures - 1).min(4);
        let backoff = H3_COOLDOWN_BASE
            .saturating_mul(1u32 << shift)
            .min(H3_COOLDOWN_MAX);
        self.cooldown_until = Some(now + backoff);
        backoff
    }

    /// Resets cooldown state when switching to a new access network so H3 can be evaluated independently.
    pub fn reset_for_new_network(&mut self) {
        self.cooldown_until = None;
        self.consecutive_failures = 0;
    }
}

/// Default H3 probing and degradation parameters (balances silent long-lived connection survival with low-profile traffic; 30s fault-detection deadline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H3ProbeConfig {
    /// Fault-detection deadline measured from the most recent valid feedback (default 30s).
    pub fault_deadline: Duration,
    /// Known or conservative upper bound on UDP NAT mapping lifetime (default 30s).
    pub nat_mapping_timeout: Option<Duration>,
    /// Minimum confirmation budget (covers probe reply plus necessary PTO retries; default 5s).
    pub min_confirm_budget: Duration,
    /// Maximum confirmation budget (caps budget at high RTT; default 12s).
    pub max_confirm_budget: Duration,
}

impl Default for H3ProbeConfig {
    fn default() -> Self {
        Self {
            fault_deadline: Duration::from_secs(30),
            nat_mapping_timeout: Some(Duration::from_secs(30)),
            min_confirm_budget: Duration::from_secs(5),
            max_confirm_budget: Duration::from_secs(12),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3ProbeAction {
    /// No packet to send; wait for the next check or scheduled probe time.
    None,
    /// Send a standard QUIC `PING` (at most 1 probe in flight per connection).
    SendPing,
    /// Confirmation budget expired without valid feedback; mark the current path unreachable so new streams use another connection.
    MarkDegraded,
    /// Bidirectional confirmation resumed on the current path while not `Draining`; clear the path fault.
    Recovered,
}

#[derive(Debug, Clone)]
pub struct H3ProbeState {
    cfg: H3ProbeConfig,
    last_feedback_at: Instant,
    /// Highest 1-RTT packet number acknowledged by the peer (`SpaceId::Data` `largest_acked_packet`).
    /// Duplicate ACKs and stale out-of-order ACKs do not advance this value, preventing false liveness signals during one-way blackholes.
    last_largest_acked: Option<u64>,
    /// Minimum packet number required to confirm the current path epoch (set to `next_data_packet_number` on path switch/migration),
    /// preventing delayed ACKs from an old path from clearing a new path fault.
    min_pn_for_path: u64,
    /// Current path epoch: incremented on migration or network switch so stale replies from old paths cannot clear new path faults.
    path_epoch: u64,
    in_flight_probe: Option<Instant>,
    next_probe_at: Option<Instant>,
    degraded: bool,
    draining: bool,
}

impl H3ProbeState {
    pub fn new(now: Instant, initial_largest_acked: Option<u64>, cfg: H3ProbeConfig) -> Self {
        Self {
            cfg,
            last_feedback_at: now,
            last_largest_acked: initial_largest_acked,
            min_pn_for_path: 0,
            path_epoch: 0,
            in_flight_probe: None,
            next_probe_at: None,
            degraded: false,
            draining: false,
        }
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    pub fn is_draining(&self) -> bool {
        self.draining
    }

    pub fn path_epoch(&self) -> u64 {
        self.path_epoch
    }

    pub fn mark_draining(&mut self) {
        self.draining = true;
    }

    /// Called on path switch or source-port migration: increments `path_epoch` and sets `min_pn_for_path`
    /// to the new path's starting packet number (`next_data_packet_number`), requiring an ACK for a packet sent on the new path to count as recovery.
    pub fn on_path_changed(&mut self, now: Instant, next_data_pn: u64) {
        self.path_epoch = self.path_epoch.wrapping_add(1);
        self.min_pn_for_path = self.min_pn_for_path.max(next_data_pn);
        self.in_flight_probe = None;
        self.next_probe_at = Some(now);
    }

    pub fn has_in_flight_probe(&self) -> bool {
        self.in_flight_probe.is_some()
    }

    pub fn next_probe_at(&self) -> Option<Instant> {
        self.next_probe_at
    }

    /// Computes the confirmation budget for this probe from the current RTT (accounting for jitter/PTO).
    pub fn confirm_budget(&self, rtt: Duration) -> Duration {
        // Roughly 4 * RTT (covers 1 RTT reply plus at least 1-2 PTO recoveries), clamped to [min, max].
        let dynamic = rtt.saturating_mul(4);
        dynamic.clamp(self.cfg.min_confirm_budget, self.cfg.max_confirm_budget)
    }

    /// Computes the latest deadline to send a probe under current link parameters (earliest of keepalive and fault-detection deadlines).
    pub fn latest_probe_at(
        &self,
        negotiated_idle_timeout: Option<Duration>,
        rtt: Duration,
    ) -> Instant {
        let budget = self.confirm_budget(rtt);
        let mut max_interval = self.cfg.fault_deadline.saturating_sub(budget);
        if let Some(idle) = negotiated_idle_timeout {
            max_interval = max_interval.min(idle.saturating_sub(budget));
        }
        if let Some(nat) = self.cfg.nat_mapping_timeout {
            max_interval = max_interval.min(nat.saturating_sub(budget));
        }
        // Keep at least a 1-second floor so extreme RTTs do not collapse into zero-interval spinning.
        let max_interval = max_interval.max(Duration::from_secs(1));
        self.last_feedback_at + max_interval
    }

    /// Draws the next probe send timestamp uniformly in `[low, latest]`.
    fn draw_probe_at(&self, latest: Instant, rand_u16: u16) -> Instant {
        let total = latest.saturating_duration_since(self.last_feedback_at);
        // Standard lower bound is 15s (if `latest` is earlier than 15s, schedule at `latest` directly; §4.3).
        let standard_low = Duration::from_secs(15);
        if total <= standard_low {
            return latest;
        }
        let low_ms = standard_low.as_millis() as u64;
        let high_ms = total.as_millis() as u64;
        let span = high_ms.saturating_sub(low_ms);
        let offset = if span == 0 {
            low_ms
        } else {
            low_ms + (u64::from(rand_u16) % (span + 1))
        };
        self.last_feedback_at + Duration::from_millis(offset)
    }

    /// Advances the probe state machine by one step.
    /// - `largest_acked`: highest packet number acknowledged by the peer in 1-RTT space (`largest_acked_data_packet`);
    ///   counts as fresh bidirectional confirmation on the current path only when `pn >= min_pn_for_path` and strictly greater than the previous largest acked.
    ///   Duplicate ACKs, out-of-order older ACKs, and stale ACKs from old paths never refresh `last_feedback_at`.
    /// - `rand_u16`: random value used when drawing the next probe interval.
    pub fn poll(
        &mut self,
        now: Instant,
        active_streams: usize,
        largest_acked: Option<u64>,
        negotiated_idle_timeout: Option<Duration>,
        rtt: Duration,
        rand_u16: u16,
    ) -> H3ProbeAction {
        // 1. Check whether the peer acknowledged a newly sent 1-RTT packet on the current path.
        let advanced = largest_acked.is_some_and(|pn| {
            pn >= self.min_pn_for_path && self.last_largest_acked.is_none_or(|prev| pn > prev)
        });
        if advanced {
            self.last_largest_acked = largest_acked;
            self.last_feedback_at = now;
            self.in_flight_probe = None;
            self.next_probe_at = None;
            if self.degraded && !self.draining {
                self.degraded = false;
                if active_streams > 0 {
                    let latest = self.latest_probe_at(negotiated_idle_timeout, rtt);
                    self.next_probe_at = Some(self.draw_probe_at(latest, rand_u16));
                }
                return H3ProbeAction::Recovered;
            }
        }

        // 2. Stop active keepalive on an empty pool (no active streams) so idle connections expire naturally.
        if active_streams == 0 {
            self.in_flight_probe = None;
            self.next_probe_at = None;
            return H3ProbeAction::None;
        }

        let budget = self.confirm_budget(rtt);
        let latest = self.latest_probe_at(negotiated_idle_timeout, rtt);

        // 3. If a probe is already in flight, check whether its confirmation budget or fault deadline has expired (never overlap probes).
        if let Some(sent_at) = self.in_flight_probe {
            let confirm_expired = now >= sent_at + budget;
            let fault_expired = now >= self.last_feedback_at + self.cfg.fault_deadline;
            if (confirm_expired || fault_expired) && !self.degraded {
                self.degraded = true;
                return H3ProbeAction::MarkDegraded;
            }
            return H3ProbeAction::None;
        }

        // 4. Per-turn scheduling: draw a new time if unscheduled; pull forward immediately if the new upper bound is earlier (e.g., shorter peer idle timeout or higher RTT).
        let scheduled = match self.next_probe_at {
            Some(existing) if existing <= latest => existing,
            Some(_) => {
                let tightened = self.draw_probe_at(latest, rand_u16).min(latest);
                self.next_probe_at = Some(tightened);
                tightened
            }
            None => {
                let drawn = self.draw_probe_at(latest, rand_u16);
                self.next_probe_at = Some(drawn);
                drawn
            }
        };

        // 5. Once the scheduled time (or latest bound) is reached, emit the single in-flight probe.
        if now >= scheduled || now >= latest {
            self.in_flight_probe = Some(now);
            self.next_probe_at = None;
            return H3ProbeAction::SendPing;
        }

        H3ProbeAction::None
    }

    /// Computes the next instant at which the driver task should wake up (for `tokio::time::sleep_until`).
    pub fn next_wakeup(
        &self,
        now: Instant,
        active_streams: usize,
        negotiated_idle_timeout: Option<Duration>,
        rtt: Duration,
    ) -> Option<Instant> {
        if active_streams == 0 {
            return None;
        }
        let budget = self.confirm_budget(rtt);
        if let Some(sent_at) = self.in_flight_probe {
            if self.degraded {
                // Poll at a low frequency while degraded to detect recovery replies.
                return Some(now + Duration::from_secs(1));
            }
            let by_confirm = sent_at + budget;
            let by_fault = self.last_feedback_at + self.cfg.fault_deadline;
            return Some(by_confirm.min(by_fault));
        }
        let latest = self.latest_probe_at(negotiated_idle_timeout, rtt);
        Some(self.next_probe_at.map_or(latest, |s| s.min(latest)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_feedback_postpones_probe_and_idle_stops_keepalive() {
        let t0 = Instant::now();
        let mut st = H3ProbeState::new(t0, Some(10), H3ProbeConfig::default());
        let idle = Some(Duration::from_secs(45));
        let rtt = Duration::from_millis(50);

        // Initially active stream schedules a probe in [15s, 25s].
        assert_eq!(st.poll(t0, 1, Some(10), idle, rtt, 5000), H3ProbeAction::None);
        let first_sched = st.next_probe_at().unwrap();
        assert!(first_sched >= t0 + Duration::from_secs(15));
        assert!(first_sched <= t0 + Duration::from_secs(25));

        // Fresh ACK at t=10s (largest_acked advances) must postpone the pending probe.
        let t10 = t0 + Duration::from_secs(10);
        assert_eq!(st.poll(t10, 1, Some(11), idle, rtt, 5000), H3ProbeAction::None);
        let postponed = st.next_probe_at().unwrap();
        assert!(postponed > first_sched);
        assert!(postponed >= t10 + Duration::from_secs(15));
        assert!(postponed <= t10 + Duration::from_secs(25));

        // After the last stream closes, stop active keepalive.
        let t12 = t0 + Duration::from_secs(12);
        assert_eq!(st.poll(t12, 0, Some(11), idle, rtt, 5000), H3ProbeAction::None);
        assert!(st.next_probe_at().is_none());
        assert!(st.next_wakeup(t12, 0, idle, rtt).is_none());
    }

    #[test]
    fn shorter_idle_timeout_and_higher_rtt_tighten_probe_schedule() {
        let t0 = Instant::now();
        let mut st = H3ProbeState::new(t0, Some(1), H3ProbeConfig::default());

        // Initial 45s idle + 50ms RTT -> 25s upper bound.
        assert_eq!(
            st.poll(
                t0,
                1,
                Some(1),
                Some(Duration::from_secs(45)),
                Duration::from_millis(50),
                u16::MAX
            ),
            H3ProbeAction::None
        );
        let initial = st.next_probe_at().unwrap();

        // Peer advertises a shorter 15s idle_timeout -> upper bound tightens to 10s (15s - 5s confirm budget; below 15s floor so scheduled at latest).
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(
            st.poll(
                t1,
                1,
                Some(1),
                Some(Duration::from_secs(15)),
                Duration::from_millis(50),
                u16::MAX
            ),
            H3ProbeAction::None
        );
        let tightened_idle = st.next_probe_at().unwrap();
        assert!(tightened_idle < initial);
        assert!(tightened_idle <= t0 + Duration::from_secs(10));

        // RTT rises to 2s (4*RTT = 8s confirm budget) -> upper bound tightens further to 15s - 8s = 7s.
        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(
            st.poll(
                t2,
                1,
                Some(1),
                Some(Duration::from_secs(15)),
                Duration::from_secs(2),
                u16::MAX
            ),
            H3ProbeAction::None
        );
        let tightened_rtt = st.next_probe_at().unwrap();
        assert!(tightened_rtt <= t0 + Duration::from_secs(7));
    }

    #[test]
    fn dropped_replies_mark_degraded_and_recovery_clears_unless_draining() {
        let t0 = Instant::now();
        let mut st = H3ProbeState::new(t0, Some(5), H3ProbeConfig::default());
        let idle = Some(Duration::from_secs(45));
        let rtt = Duration::from_millis(50);

        // Schedule a probe.
        assert_eq!(st.poll(t0, 1, Some(5), idle, rtt, 0), H3ProbeAction::None);
        let sched = st.next_probe_at().unwrap();

        // Emit a single PING at the scheduled time.
        assert_eq!(st.poll(sched, 1, Some(5), idle, rtt, 0), H3ProbeAction::SendPing);
        assert!(st.has_in_flight_probe());
        // Do not emit duplicate PINGs while one is in flight.
        assert_eq!(
            st.poll(sched + Duration::from_secs(2), 1, Some(5), idle, rtt, 0),
            H3ProbeAction::None
        );

        // Confirmation budget (5s) expires without a fresh ACK -> mark degraded.
        let t_fail = sched + Duration::from_secs(5);
        assert_eq!(st.poll(t_fail, 1, Some(5), idle, rtt, 0), H3ProbeAction::MarkDegraded);
        assert!(st.is_degraded());

        // Bidirectional confirmation resumes -> clear degraded state.
        let t_recover = t_fail + Duration::from_secs(2);
        assert_eq!(st.poll(t_recover, 1, Some(6), idle, rtt, 0), H3ProbeAction::Recovered);
        assert!(!st.is_degraded());

        // Once Draining, subsequent replies must not clear degraded state.
        let t_sched2 = st.next_probe_at().unwrap();
        assert_eq!(st.poll(t_sched2, 1, Some(6), idle, rtt, 0), H3ProbeAction::SendPing);
        assert_eq!(
            st.poll(t_sched2 + Duration::from_secs(5), 1, Some(6), idle, rtt, 0),
            H3ProbeAction::MarkDegraded
        );
        st.mark_draining();
        assert_eq!(
            st.poll(t_sched2 + Duration::from_secs(7), 1, Some(7), idle, rtt, 0),
            H3ProbeAction::None
        );
        assert!(st.is_degraded());
    }

    #[test]
    fn duplicate_out_of_order_and_old_path_acks_do_not_refresh_feedback() {
        let t0 = Instant::now();
        let mut st = H3ProbeState::new(t0, Some(122), H3ProbeConfig::default());
        let idle = Some(Duration::from_secs(45));
        let rtt = Duration::from_millis(50);

        assert_eq!(st.poll(t0, 1, Some(122), idle, rtt, 0), H3ProbeAction::None);
        let sched = st.next_probe_at().unwrap();

        // 1. Duplicate ACK(122) and out-of-order older ACK(120) must never postpone probing or refresh feedback.
        assert_eq!(
            st.poll(t0 + Duration::from_secs(5), 1, Some(122), idle, rtt, 0),
            H3ProbeAction::None
        );
        assert_eq!(st.next_probe_at().unwrap(), sched);
        assert_eq!(
            st.poll(t0 + Duration::from_secs(10), 1, Some(120), idle, rtt, 0),
            H3ProbeAction::None
        );
        assert_eq!(st.next_probe_at().unwrap(), sched);

        // 2. Send PING on schedule; continued duplicate ACK(122) must still mark degraded once the budget expires.
        assert_eq!(st.poll(sched, 1, Some(122), idle, rtt, 0), H3ProbeAction::SendPing);
        let t_fail = sched + Duration::from_secs(5);
        assert_eq!(
            st.poll(t_fail, 1, Some(122), idle, rtt, 0),
            H3ProbeAction::MarkDegraded
        );
        assert!(st.is_degraded());

        // 3. Path switch / source-port migration (new path starts at next_data_pn = 130):
        // a delayed ACK(125) (< 130) from the old path must never clear degradation on the new path.
        st.on_path_changed(t_fail, 130);
        assert_eq!(
            st.poll(t_fail + Duration::from_secs(1), 1, Some(125), idle, rtt, 0),
            H3ProbeAction::SendPing
        );
        assert!(st.is_degraded());

        // 4. Only an ACK covering a packet sent on the new path (pn >= 130) counts as recovery.
        assert_eq!(
            st.poll(t_fail + Duration::from_secs(2), 1, Some(130), idle, rtt, 0),
            H3ProbeAction::Recovered
        );
        assert!(!st.is_degraded());
    }

    #[test]
    fn conn_health_separates_reachability_write_stall_and_draining() {
        let h = ConnHealth::new();
        assert!(h.is_dispatchable());
        let epoch0 = h.path_epoch();

        // Non-dispatchable while write-stalled; PING ACK confirms reachability without clearing the write stall until writes progress.
        h.mark_write_stalled(true);
        assert!(!h.is_dispatchable());
        assert!(h.mark_path_confirmed(epoch0));
        assert!(h.is_path_reachable());
        assert!(!h.is_dispatchable());

        // Dispatchable again once application writes make progress.
        h.record_write_progress(Duration::from_millis(10));
        assert!(h.is_dispatchable());

        // Delayed reply from an old epoch must not clear a fault on the new path.
        h.mark_path_unreachable();
        let epoch1 = h.advance_path_epoch();
        assert!(!h.mark_path_confirmed(epoch0));
        assert!(!h.is_path_reachable());
        assert!(h.mark_path_confirmed(epoch1));
        assert!(h.is_dispatchable());

        // Draining is irreversible: subsequent path confirmation must not restore dispatchability.
        h.mark_draining();
        assert!(!h.mark_path_confirmed(epoch1));
        assert!(!h.is_dispatchable());
    }

    #[test]
    fn h3_route_cooldown_ignores_repeated_alt_svc_and_resets_on_new_network() {
        let t0 = Instant::now();
        let mut route = H3RouteState::default();
        assert!(!route.can_try_h3(t0));

        route.on_alt_svc();
        assert!(route.can_try_h3(t0));

        // First H3 connect failure enters a 30s cooldown.
        let cd1 = route.on_transport_failure(t0);
        assert_eq!(cd1, Duration::from_secs(30));
        assert!(!route.can_try_h3(t0 + Duration::from_secs(10)));

        // Repeated Alt-Svc during cooldown must not cancel it.
        route.on_alt_svc();
        assert!(!route.can_try_h3(t0 + Duration::from_secs(15)));

        // Retry allowed after expiry; another failure backs off exponentially to 60s.
        assert!(route.can_try_h3(t0 + Duration::from_secs(30)));
        let cd2 = route.on_transport_failure(t0 + Duration::from_secs(30));
        assert_eq!(cd2, Duration::from_secs(60));
        assert!(!route.can_try_h3(t0 + Duration::from_secs(50)));

        // Switching networks resets cooldown and immediately allows independent probing.
        route.reset_for_new_network();
        assert!(route.can_try_h3(t0 + Duration::from_secs(50)));
    }
}
