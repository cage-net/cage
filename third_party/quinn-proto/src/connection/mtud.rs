use crate::{Duration, Instant, MAX_UDP_PAYLOAD, MtuDiscoveryConfig, packet::SpaceId};
use std::cmp;
use tracing::trace;

/// Implements Datagram Packetization Layer Path Maximum Transmission Unit Discovery
///
/// See [`MtuDiscoveryConfig`] for details
#[derive(Clone)]
pub(crate) struct MtuDiscovery {
    /// Detected MTU for the path
    current_mtu: u16,
    /// The state of the MTU discovery, if enabled
    state: Option<EnabledMtuDiscovery>,
    /// Legacy suspicious-burst black hole detector
    black_hole_detector: BlackHoleDetector,
    /// Optional size-bucketed black hole detector
    bucketed_black_hole: Option<BucketedBlackHoleDetector>,
}

impl MtuDiscovery {
    pub(crate) fn new(
        initial_plpmtu: u16,
        min_mtu: u16,
        peer_max_udp_payload_size: Option<u16>,
        config: MtuDiscoveryConfig,
    ) -> Self {
        debug_assert!(
            initial_plpmtu >= min_mtu,
            "initial_max_udp_payload_size must be at least {min_mtu}"
        );

        let bucketed = config
            .bucketed_black_hole_detection
            .then(|| BucketedBlackHoleDetector::new(min_mtu));
        let mut mtud = Self {
            current_mtu: initial_plpmtu,
            state: Some(EnabledMtuDiscovery::new(config)),
            black_hole_detector: BlackHoleDetector::new(min_mtu),
            bucketed_black_hole: bucketed,
        };

        // We might be migrating an existing connection to a new path, in which case the transport
        // parameters have already been transmitted, and we already know the value of
        // `peer_max_udp_payload_size`
        if let Some(peer_max_udp_payload_size) = peer_max_udp_payload_size {
            mtud.on_peer_max_udp_payload_size_received(peer_max_udp_payload_size);
        }

        mtud
    }

    /// MTU discovery will be disabled and the current MTU will be fixed to the provided value
    pub(crate) fn disabled(plpmtu: u16, min_mtu: u16) -> Self {
        Self::with_state(plpmtu, min_mtu, None)
    }

    fn with_state(current_mtu: u16, min_mtu: u16, state: Option<EnabledMtuDiscovery>) -> Self {
        let bucketed = state
            .as_ref()
            .filter(|s| s.config.bucketed_black_hole_detection)
            .map(|_| BucketedBlackHoleDetector::new(min_mtu));
        Self {
            current_mtu,
            state,
            black_hole_detector: BlackHoleDetector::new(min_mtu),
            bucketed_black_hole: bucketed,
        }
    }

    pub(super) fn reset(&mut self, current_mtu: u16, min_mtu: u16) {
        self.current_mtu = current_mtu;
        let bucketed = self.bucketed_black_hole.is_some();
        if let Some(state) = self.state.take() {
            self.state = Some(EnabledMtuDiscovery::new(state.config));
            self.on_peer_max_udp_payload_size_received(state.peer_max_udp_payload_size);
        }
        self.black_hole_detector = BlackHoleDetector::new(min_mtu);
        self.bucketed_black_hole = bucketed.then(|| BucketedBlackHoleDetector::new(min_mtu));
    }

    /// Returns the current MTU
    pub(crate) fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// Whether probes should ride on real STREAM data optimistically instead of empty PING+PADDING.
    pub(crate) fn uses_optimistic_data_probe(&self) -> bool {
        self.state
            .as_ref()
            .is_some_and(|s| s.config.optimistic_data_probe)
    }

    /// Peek at the next probe size without mutating state, for checking cwnd/pacing/stream data.
    pub(crate) fn peek_transmit(&self, now: Instant) -> Option<u16> {
        let state = self.state.as_ref()?;
        let mut preview = state.clone();
        preview.poll_transmit(now, self.current_mtu, 0)
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    pub(crate) fn poll_transmit(&mut self, now: Instant, next_pn: u64) -> Option<u16> {
        self.state
            .as_mut()
            .and_then(|state| state.poll_transmit(now, self.current_mtu, next_pn))
    }

    /// Record a kernel/router PTB UDP payload hint lazily (never emits a packet immediately).
    ///
    /// Returns `true` if the hint passed validation and was recorded.
    pub(crate) fn on_ptb_hint(&mut self, hint_payload: u16, has_in_flight_oversized: bool) -> bool {
        let min_mtu = self.black_hole_detector.min_mtu;
        // 4-byte alignment preserves every real-world Ethernet/tunnel UDP payload (1472, 1452,
        // 1420, 1400, 1372, 1352, 1280, 1252, 1232) while quantizing odd adversarial probes.
        let aligned = hint_payload & !3;
        if !has_in_flight_oversized || aligned < min_mtu {
            return false;
        }
        let Some(state) = self.state.as_mut() else {
            return false;
        };
        let search_ceiling = state
            .config
            .upper_bound
            .min(state.peer_max_udp_payload_size);
        if aligned >= search_ceiling {
            return false;
        }
        state.on_ptb_hint(aligned);
        true
    }

    /// Whether the bucketed detector requests one normal packet to stay at `<= min_mtu` as a
    /// control sample (zero dummy anchor packets).
    pub(crate) fn needs_base_control_packet(&self) -> bool {
        self.bucketed_black_hole
            .as_ref()
            .is_some_and(|b| b.needs_base_control)
    }

    /// Clear the pending base-size control request once a `<= min_mtu` packet is transmitted.
    pub(crate) fn clear_base_control_request(&mut self) {
        if let Some(bucketed) = self.bucketed_black_hole.as_mut() {
            bucketed.needs_base_control = false;
        }
    }

    /// Notifies the [`MtuDiscovery`] that the peer's `max_udp_payload_size` transport parameter has
    /// been received
    pub(crate) fn on_peer_max_udp_payload_size_received(&mut self, peer_max_udp_payload_size: u16) {
        self.current_mtu = self.current_mtu.min(peer_max_udp_payload_size);

        if let Some(state) = self.state.as_mut() {
            // It is possible for black hole detection to trigger before the connection has been
            // fully established, if the initial MTU is greater the minimum MTU. We should never
            // send probes before the connection has been fully established and we have received
            // the peer's transport parameters though.
            debug_assert!(
                !matches!(state.phase, Phase::Searching(_)),
                "Transport parameters received after MTU probing started"
            );
            state.peer_max_udp_payload_size = peer_max_udp_payload_size;
        }
    }

    /// Notifies the [`MtuDiscovery`] that a packet has been ACKed
    ///
    /// Returns true if the packet was an MTU probe
    pub(crate) fn on_acked(&mut self, space: SpaceId, pn: u64, len: u16) -> bool {
        // MTU probes are only sent in application data space
        if space != SpaceId::Data {
            return false;
        }

        if let Some(state) = self.state.as_mut() {
            state.on_packet_acked_size(len);
        }

        // Update the state of the MTU search
        if let Some(new_mtu) = self
            .state
            .as_mut()
            .and_then(|state| state.on_probe_acked(pn))
        {
            self.current_mtu = new_mtu;
            trace!(current_mtu = self.current_mtu, "new MTU detected");

            self.black_hole_detector.on_probe_acked(pn, len);
            if let Some(bucketed) = self.bucketed_black_hole.as_mut() {
                bucketed.on_acked(pn, len);
            }
            true
        } else {
            self.black_hole_detector.on_non_probe_acked(pn, len);
            if let Some(bucketed) = self.bucketed_black_hole.as_mut() {
                bucketed.on_acked(pn, len);
            }
            false
        }
    }

    /// Returns the packet number of the in-flight MTU probe, if any
    pub(crate) fn in_flight_mtu_probe(&self) -> Option<u64> {
        match &self.state {
            Some(EnabledMtuDiscovery {
                phase: Phase::Searching(search_state),
                ..
            }) => search_state.in_flight_probe,
            _ => None,
        }
    }

    /// Notifies the [`MtuDiscovery`] that the in-flight MTU probe was lost
    #[cfg(test)]
    pub(crate) fn on_probe_lost(&mut self) {
        self.on_probe_lost_with_context(false);
    }

    /// Notifies the [`MtuDiscovery`] that the in-flight MTU probe was lost.
    ///
    /// When `isolated` is true (no regular packets were declared lost in the same event) and
    /// `optimistic_data_probe` is enabled, the probe size is narrowed immediately without waiting
    /// for 3 retries.
    pub(crate) fn on_probe_lost_with_context(&mut self, isolated: bool) {
        if let Some(state) = &mut self.state {
            state.on_probe_lost(isolated);
        }
    }

    /// Notifies the [`MtuDiscovery`] that a non-probe packet was lost
    ///
    /// When done notifying of lost packets, [`MtuDiscovery::black_hole_detected`] must be called, to
    /// ensure the last loss burst is properly processed and to trigger black hole recovery logic if
    /// necessary.
    pub(crate) fn on_non_probe_lost(&mut self, now: Instant, pn: u64, len: u16) {
        self.black_hole_detector.on_non_probe_lost(pn, len);
        if let Some(bucketed) = self.bucketed_black_hole.as_mut() {
            bucketed.on_non_probe_lost(now, pn, len);
        }
    }

    /// Returns true if a black hole was detected
    ///
    /// Calling this function will close the previous loss burst. If a black hole is detected, the
    /// current MTU will be reset to `min_mtu`.
    pub(crate) fn black_hole_detected(&mut self, now: Instant, rtt: Duration) -> bool {
        let detected = if let Some(bucketed) = self.bucketed_black_hole.as_mut() {
            bucketed.black_hole_detected(now, rtt)
        } else {
            self.black_hole_detector.black_hole_detected()
        };
        if !detected {
            return false;
        }

        self.current_mtu = self.black_hole_detector.min_mtu;

        if let Some(state) = &mut self.state {
            state.on_black_hole_detected(now);
        }

        true
    }
}

/// Additional state for enabled MTU discovery
#[derive(Debug, Clone)]
struct EnabledMtuDiscovery {
    phase: Phase,
    peer_max_udp_payload_size: u16,
    config: MtuDiscoveryConfig,
    /// Validated lazy PTB candidate to try on the next probe opportunity (cleared if a larger
    /// packet is acknowledged, defending against forged ICMP).
    pending_ptb_hint: Option<u16>,
}

impl EnabledMtuDiscovery {
    fn new(config: MtuDiscoveryConfig) -> Self {
        Self {
            phase: Phase::Initial,
            peer_max_udp_payload_size: MAX_UDP_PAYLOAD,
            config,
            pending_ptb_hint: None,
        }
    }

    fn on_ptb_hint(&mut self, aligned_hint: u16) {
        self.pending_ptb_hint = Some(match self.pending_ptb_hint {
            Some(prev) => prev.min(aligned_hint),
            None => aligned_hint,
        });
    }

    fn on_packet_acked_size(&mut self, len: u16) {
        // Receiving an encrypted ACK for a packet larger than the pending PTB hint disproves it
        // (forged or stale ICMP).
        if self.pending_ptb_hint.is_some_and(|hint| len > hint) {
            self.pending_ptb_hint = None;
        }
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    fn poll_transmit(&mut self, now: Instant, current_mtu: u16, next_pn: u64) -> Option<u16> {
        if let Phase::Initial = &self.phase {
            // Start the first search
            self.phase = Phase::Searching(SearchState::new(
                current_mtu,
                self.peer_max_udp_payload_size,
                &self.config,
            ));
        } else if let Phase::Complete(next_mtud_activation) = &self.phase {
            if now < *next_mtud_activation {
                return None;
            }

            // Start a new search (we have reached the next activation time)
            self.phase = Phase::Searching(SearchState::new(
                current_mtu,
                self.peer_max_udp_payload_size,
                &self.config,
            ));
        }

        if let Phase::Searching(state) = &mut self.phase {
            // Nothing to do while there is a probe in flight
            if state.in_flight_probe.is_some() {
                return None;
            }

            // Retransmit lost probes, if any
            if 0 < state.lost_probe_count && state.lost_probe_count < MAX_PROBE_RETRANSMITS {
                // If a validated PTB hint arrived below the failing probe size, test it lazily
                // instead of wasting retries on the oversized probe.
                if let Some(hint) = self.pending_ptb_hint.take() {
                    if hint >= state.lower_bound && hint < state.last_probed_mtu {
                        state.upper_bound = state.upper_bound.min(state.last_probed_mtu - 1);
                        state.lost_probe_count = 0;
                        if hint.saturating_sub(state.lower_bound) >= state.minimum_change
                            || (hint > state.lower_bound && self.config.optimistic_data_probe)
                        {
                            state.in_flight_probe = Some(next_pn);
                            state.last_probed_mtu = hint;
                            return Some(hint);
                        }
                    }
                }
                state.in_flight_probe = Some(next_pn);
                return Some(state.last_probed_mtu);
            }

            let last_probe_succeeded = state.lost_probe_count == 0;

            // The probe is definitely lost (we reached the MAX_PROBE_RETRANSMITS threshold or
            // observed an isolated oversized drop in optimistic data-probe mode).
            if !last_probe_succeeded {
                state.lost_probe_count = 0;
                state.in_flight_probe = None;
            }

            let ptb_hint = self.pending_ptb_hint.take();
            if let Some(probe_udp_payload_size) =
                state.next_mtu_to_probe(last_probe_succeeded, ptb_hint)
            {
                state.in_flight_probe = Some(next_pn);
                state.last_probed_mtu = probe_udp_payload_size;
                return Some(probe_udp_payload_size);
            } else {
                let next_mtud_activation = now + self.config.interval;
                self.phase = Phase::Complete(next_mtud_activation);
                return None;
            }
        }

        None
    }

    /// Called when a packet is acknowledged in [`SpaceId::Data`]
    ///
    /// Returns the new `current_mtu` if the packet number corresponds to the in-flight MTU probe
    fn on_probe_acked(&mut self, pn: u64) -> Option<u16> {
        match &mut self.phase {
            Phase::Searching(state) if state.in_flight_probe == Some(pn) => {
                state.in_flight_probe = None;
                state.lost_probe_count = 0;
                Some(state.last_probed_mtu)
            }
            _ => None,
        }
    }

    /// Called when the in-flight MTU probe was lost
    fn on_probe_lost(&mut self, isolated: bool) {
        // We might no longer be searching, e.g. if a black hole was detected
        if let Phase::Searching(state) = &mut self.phase {
            state.in_flight_probe = None;
            if self.config.optimistic_data_probe && isolated {
                // Isolated oversized loss while regular packets succeeded: skip redundant retries
                // and narrow immediately.
                state.lost_probe_count = MAX_PROBE_RETRANSMITS;
            } else {
                state.lost_probe_count += 1;
            }
        }
    }

    /// Called when a black hole is detected
    fn on_black_hole_detected(&mut self, now: Instant) {
        // Stop searching, if applicable, and reset the timer
        let cooldown = if self.config.bucketed_black_hole_detection {
            self.config.black_hole_cooldown.min(Duration::from_secs(10))
        } else {
            self.config.black_hole_cooldown
        };
        let next_mtud_activation = now + cooldown;
        self.phase = Phase::Complete(next_mtud_activation);
    }
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// We haven't started polling yet
    Initial,
    /// We are currently searching for a higher PMTU
    Searching(SearchState),
    /// Searching has completed and will be triggered again at the provided instant
    Complete(Instant),
}

#[derive(Debug, Clone, Copy)]
struct SearchState {
    /// The lower bound for the current binary search
    lower_bound: u16,
    /// The upper bound for the current binary search
    upper_bound: u16,
    /// The minimum change to stop the current binary search
    minimum_change: u16,
    /// The UDP payload size we last sent a probe for
    last_probed_mtu: u16,
    /// Packet number of an in-flight probe (if any)
    in_flight_probe: Option<u64>,
    /// Lost probes at the current probe size
    lost_probe_count: usize,
    /// Optimistic first probe candidate (if any) when `optimistic_data_probe` is enabled
    optimistic_first: Option<u16>,
    /// Whether `optimistic_data_probe` is active
    optimistic_mode: bool,
    /// Whether the most recently issued probe came from a lazy PTB hint
    last_probe_was_ptb_hint: bool,
}

impl SearchState {
    /// Creates a new search state, with the specified lower bound (the upper bound is derived from
    /// the config and the peer's `max_udp_payload_size` transport parameter)
    fn new(
        mut lower_bound: u16,
        peer_max_udp_payload_size: u16,
        config: &MtuDiscoveryConfig,
    ) -> Self {
        lower_bound = lower_bound.min(peer_max_udp_payload_size);
        let upper_bound = config
            .upper_bound
            .clamp(lower_bound, peer_max_udp_payload_size);
        let optimistic_first = if config.optimistic_data_probe && upper_bound > lower_bound {
            let candidate = config
                .initial_probe_hint
                .filter(|&h| h > lower_bound && h <= upper_bound)
                .unwrap_or(upper_bound);
            (candidate.saturating_sub(lower_bound) >= config.minimum_change).then_some(candidate)
        } else {
            None
        };

        Self {
            in_flight_probe: None,
            lost_probe_count: 0,
            lower_bound,
            upper_bound,
            minimum_change: config.minimum_change,
            // During initialization, we consider the lower bound to have already been
            // successfully probed
            last_probed_mtu: lower_bound,
            optimistic_first,
            optimistic_mode: config.optimistic_data_probe,
            last_probe_was_ptb_hint: false,
        }
    }

    /// Determines the next MTU to probe using binary search (or optimistic first / lazy PTB jump)
    fn next_mtu_to_probe(
        &mut self,
        last_probe_succeeded: bool,
        ptb_hint: Option<u16>,
    ) -> Option<u16> {
        debug_assert_eq!(self.in_flight_probe, None);

        let confirmed_ptb_hint = self.last_probe_was_ptb_hint && last_probe_succeeded;
        self.last_probe_was_ptb_hint = false;

        if last_probe_succeeded {
            self.lower_bound = self.last_probed_mtu;
        } else {
            self.upper_bound = self.last_probed_mtu - 1;
        }

        // First probe in optimistic mode jumps directly to the cached hint or upper bound
        // (1 RTT convergence on clean paths with zero dummy probes).
        if let Some(first) = self.optimistic_first.take() {
            if first > self.lower_bound && first <= self.upper_bound {
                return Some(first);
            }
        }

        // If a validated lazy PTB hint lies inside the remaining search interval, verify it next.
        if let Some(hint) = ptb_hint {
            if hint > self.lower_bound
                && hint <= self.upper_bound
                && (hint.saturating_sub(self.lower_bound) >= self.minimum_change
                    || self.optimistic_mode)
            {
                self.last_probe_was_ptb_hint = true;
                return Some(hint);
            }
        }

        // After confirming a PTB hint, test just `lower + minimum_change` once to verify the tight
        // ceiling in 1 probe (if it fails we're done; if it succeeds we keep searching upward).
        if confirmed_ptb_hint {
            let tight_check = self.lower_bound.saturating_add(self.minimum_change);
            if tight_check <= self.upper_bound {
                return Some(tight_check);
            }
            return None;
        }

        let next_mtu = (self.lower_bound as i32 + self.upper_bound as i32) / 2;

        // Binary search stopping condition
        if ((next_mtu - self.last_probed_mtu as i32).unsigned_abs() as u16) < self.minimum_change {
            // Special case: if the upper bound is far enough, we want to probe it as a last
            // step (otherwise we will never achieve the upper bound)
            if self.upper_bound.saturating_sub(self.last_probed_mtu) >= self.minimum_change {
                return Some(self.upper_bound);
            }

            return None;
        }

        Some(next_mtu as u16)
    }
}

/// Size-bucketed black hole detector comparing base-size (`<= min_mtu`) and oversized (`> min_mtu`)
/// delivery health. Resistant to high random loss (e.g. 12% WAN loss) while catching genuine
/// mid-flight MTU reductions promptly without emitting empty anchor packets.
#[derive(Clone)]
struct BucketedBlackHoleDetector {
    min_mtu: u16,
    largest_acked_pn_large: u64,
    large_lost_since_ack: u32,
    large_loss_events: u32,
    saw_large_loss_this_batch: bool,
    first_large_loss_at: Option<Instant>,
    base_acked: u32,
    base_lost: u32,
    needs_base_control: bool,
}

impl BucketedBlackHoleDetector {
    fn new(min_mtu: u16) -> Self {
        Self {
            min_mtu,
            largest_acked_pn_large: 0,
            large_lost_since_ack: 0,
            large_loss_events: 0,
            saw_large_loss_this_batch: false,
            first_large_loss_at: None,
            base_acked: 0,
            base_lost: 0,
            needs_base_control: false,
        }
    }

    fn on_acked(&mut self, pn: u64, len: u16) {
        if len > self.min_mtu {
            if pn >= self.largest_acked_pn_large {
                self.largest_acked_pn_large = pn;
                self.large_lost_since_ack = 0;
                self.large_loss_events = 0;
                self.saw_large_loss_this_batch = false;
                self.first_large_loss_at = None;
                self.base_acked = 0;
                self.base_lost = 0;
                self.needs_base_control = false;
            }
        } else {
            self.base_acked = self.base_acked.saturating_add(1);
            self.needs_base_control = false;
        }
    }

    fn on_non_probe_lost(&mut self, now: Instant, pn: u64, len: u16) {
        if len > self.min_mtu {
            if pn > self.largest_acked_pn_large {
                self.large_lost_since_ack = self.large_lost_since_ack.saturating_add(1);
                self.saw_large_loss_this_batch = true;
                self.first_large_loss_at.get_or_insert(now);
            }
        } else {
            self.base_lost = self.base_lost.saturating_add(1);
        }
    }

    fn black_hole_detected(&mut self, now: Instant, rtt: Duration) -> bool {
        if self.saw_large_loss_this_batch {
            self.large_loss_events = self.large_loss_events.saturating_add(1);
            self.saw_large_loss_this_batch = false;
        }
        if self.large_lost_since_ack >= 3 && self.base_acked == 0 {
            self.needs_base_control = true;
        }
        let span_ok = self.large_loss_events >= 2
            || self
                .first_large_loss_at
                .is_some_and(|t| now.saturating_duration_since(t) >= rtt.max(Duration::from_millis(20)));
        let base_total = self.base_acked.saturating_add(self.base_lost);
        // Require >= 60% base-size delivery while 0% oversized packets were delivered since the
        // first large loss.
        let base_healthy = self.base_acked >= 1 && self.base_acked * 5 >= base_total * 3;
        if self.large_lost_since_ack >= 4 && span_ok && base_healthy {
            self.large_lost_since_ack = 0;
            self.large_loss_events = 0;
            self.first_large_loss_at = None;
            self.base_acked = 0;
            self.base_lost = 0;
            self.needs_base_control = false;
            return true;
        }
        false
    }
}

/// Judges whether packet loss might indicate a drop in MTU
///
/// Our MTU black hole detection scheme is a heuristic based on the order in which packets were sent
/// (the packet number order), their sizes, and which are deemed lost.
///
/// First, contiguous groups of lost packets ("loss bursts") are aggregated, because a group of
/// packets all lost together were probably lost for the same reason.
///
/// A loss burst is deemed "suspicious" if it contains no packets that are (a) smaller than the
/// minimum MTU or (b) smaller than a more recent acknowledged packet, because such a burst could be
/// fully explained by a reduction in MTU.
///
/// When the number of suspicious loss bursts exceeds [`BLACK_HOLE_THRESHOLD`], we judge the
/// evidence for an MTU black hole to be sufficient.
#[derive(Clone)]
struct BlackHoleDetector {
    /// Packet loss bursts currently considered suspicious
    suspicious_loss_bursts: Vec<LossBurst>,
    /// Loss burst currently being aggregated, if any
    current_loss_burst: Option<CurrentLossBurst>,
    /// Packet number of the biggest packet larger than `min_mtu` which we've received
    /// acknowledgment of more recently than any suspicious loss burst, if any
    largest_post_loss_packet: u64,
    /// The maximum of `min_mtu` and the size of `largest_post_loss_packet`, or exactly `min_mtu` if
    /// no larger packets have been received since the most recent loss burst.
    acked_mtu: u16,
    /// The UDP payload size guaranteed to be supported by the network
    min_mtu: u16,
}

impl BlackHoleDetector {
    fn new(min_mtu: u16) -> Self {
        Self {
            suspicious_loss_bursts: Vec::with_capacity(BLACK_HOLE_THRESHOLD + 1),
            current_loss_burst: None,
            largest_post_loss_packet: 0,
            acked_mtu: min_mtu,
            min_mtu,
        }
    }

    fn on_probe_acked(&mut self, pn: u64, len: u16) {
        // MTU probes are always larger than the previous MTU, so no previous loss bursts are
        // suspicious. At most one MTU probe is in flight at a time, so we don't need to worry about
        // reordering between them.
        self.suspicious_loss_bursts.clear();
        self.acked_mtu = len;
        // This might go backwards, but that's okay: a successful ACK means we haven't yet judged a
        // more recently sent packet lost, and we just want to track the largest packet that's been
        // successfully delivered more recently than a loss.
        self.largest_post_loss_packet = pn;
    }

    fn on_non_probe_acked(&mut self, pn: u64, len: u16) {
        if len < self.acked_mtu {
            // We've already seen a larger packet since the most recent suspicious loss burst;
            // nothing to do.
            return;
        }
        if len == self.acked_mtu {
            // Another delivery of the largest size seen since the most recent suspicious loss
            // burst. It doesn't raise `acked_mtu`, but loss bursts that precede it cannot be
            // explained by an MTU reduction either, so remember it as the newest such delivery.
            self.largest_post_loss_packet = self.largest_post_loss_packet.max(pn);
            return;
        }
        self.acked_mtu = len;
        // This might go backwards, but that's okay as described in `on_probe_acked`.
        self.largest_post_loss_packet = pn;
        // Loss bursts packets smaller than this are retroactively deemed non-suspicious.
        self.suspicious_loss_bursts
            .retain(|burst| burst.smallest_packet_size > len);
    }

    fn on_non_probe_lost(&mut self, pn: u64, len: u16) {
        // A loss burst is a group of consecutive packets that are declared lost, so a distance
        // greater than 1 indicates a new burst
        let end_last_burst = self
            .current_loss_burst
            .as_ref()
            .is_some_and(|current| pn - current.latest_non_probe != 1);

        if end_last_burst {
            self.finish_loss_burst();
        }

        self.current_loss_burst = Some(CurrentLossBurst {
            latest_non_probe: pn,
            smallest_packet_size: self
                .current_loss_burst
                .map_or(len, |prev| cmp::min(prev.smallest_packet_size, len)),
        });
    }

    fn black_hole_detected(&mut self) -> bool {
        self.finish_loss_burst();

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            return false;
        }

        self.suspicious_loss_bursts.clear();

        true
    }

    /// Marks the end of the current loss burst, checking whether it was suspicious
    fn finish_loss_burst(&mut self) {
        let Some(burst) = self.current_loss_burst.take() else {
            return;
        };
        // If a loss burst contains a packet smaller than the minimum MTU or a more recently
        // transmitted packet, it is not suspicious.
        if burst.smallest_packet_size <= self.min_mtu
            || (burst.latest_non_probe < self.largest_post_loss_packet
                && burst.smallest_packet_size <= self.acked_mtu)
        {
            return;
        }
        // The loss burst is now deemed suspicious.

        // A suspicious loss burst more recent than `largest_post_loss_packet` invalidates it. This
        // makes `acked_mtu` a conservative approximation. Ideally we'd update `safe_mtu` and
        // `largest_post_loss_packet` to describe the largest acknowledged packet sent later than
        // this burst, but that would require tracking the size of an unpredictable number of
        // recently acknowledged packets, and erring on the side of false positives is safe.
        if burst.latest_non_probe > self.largest_post_loss_packet {
            self.acked_mtu = self.min_mtu;
        }

        let burst = LossBurst {
            smallest_packet_size: burst.smallest_packet_size,
        };

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            self.suspicious_loss_bursts.push(burst);
            return;
        }

        // To limit memory use, only track the most suspicious loss bursts.
        let smallest = self
            .suspicious_loss_bursts
            .iter_mut()
            .min_by_key(|prev| prev.smallest_packet_size)
            .filter(|prev| prev.smallest_packet_size < burst.smallest_packet_size);
        if let Some(smallest) = smallest {
            *smallest = burst;
        }
    }

    #[cfg(test)]
    fn suspicious_loss_burst_count(&self) -> usize {
        self.suspicious_loss_bursts.len()
    }

    #[cfg(test)]
    fn largest_non_probe_lost(&self) -> Option<u64> {
        self.current_loss_burst.as_ref().map(|x| x.latest_non_probe)
    }
}

#[derive(Copy, Clone)]
struct LossBurst {
    smallest_packet_size: u16,
}

#[derive(Copy, Clone)]
struct CurrentLossBurst {
    smallest_packet_size: u16,
    latest_non_probe: u64,
}

// Corresponds to the RFC's `MAX_PROBES` constant (see
// https://www.rfc-editor.org/rfc/rfc8899#section-5.1.2)
const MAX_PROBE_RETRANSMITS: usize = 3;
/// Maximum number of suspicious loss bursts that will not trigger black hole detection
const BLACK_HOLE_THRESHOLD: usize = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Duration;
    use crate::MAX_UDP_PAYLOAD;
    use crate::packet::SpaceId;
    use assert_matches::assert_matches;

    fn default_mtud() -> MtuDiscovery {
        let config = MtuDiscoveryConfig::default();
        MtuDiscovery::new(1_200, 1_200, None, config)
    }

    fn completed(mtud: &MtuDiscovery) -> bool {
        matches!(mtud.state.as_ref().unwrap().phase, Phase::Complete(_))
    }

    /// Drives mtud until it reaches `Phase::Completed`
    fn drive_to_completion(
        mtud: &mut MtuDiscovery,
        now: Instant,
        link_payload_size_limit: u16,
    ) -> Vec<u16> {
        let mut probed_sizes = Vec::new();
        for probe_pn in 1..100 {
            let result = mtud.poll_transmit(now, probe_pn);

            if completed(mtud) {
                break;
            }

            // "Send" next probe
            assert!(result.is_some());
            let probe_size = result.unwrap();
            probed_sizes.push(probe_size);

            if probe_size <= link_payload_size_limit {
                mtud.on_acked(SpaceId::Data, probe_pn, probe_size);
            } else {
                mtud.on_probe_lost();
            }
        }
        probed_sizes
    }

    #[test]
    fn black_hole_detector_ignores_burst_containing_non_suspicious_packet() {
        let mut mtud = default_mtud();
        let now = Instant::now();
        mtud.on_non_probe_lost(now, 2, 1300);
        mtud.on_non_probe_lost(now, 3, 1300);
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), Some(3));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);

        mtud.on_non_probe_lost(now, 4, 800);
        assert!(!mtud.black_hole_detected(now, Duration::from_millis(50)));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), None);
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);
    }

    #[test]
    fn black_hole_detector_counts_burst_containing_only_suspicious_packets() {
        let mut mtud = default_mtud();
        let now = Instant::now();
        mtud.on_non_probe_lost(now, 2, 1300);
        mtud.on_non_probe_lost(now, 3, 1300);
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), Some(3));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);

        assert!(!mtud.black_hole_detected(now, Duration::from_millis(50)));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), None);
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 1);
    }

    #[test]
    fn black_hole_detector_ignores_empty_burst() {
        let mut mtud = default_mtud();
        assert!(!mtud.black_hole_detected(Instant::now(), Duration::from_millis(50)));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);
    }

    #[test]
    fn mtu_discovery_disabled_does_nothing() {
        let mut mtud = MtuDiscovery::disabled(1_200, 1_200);
        let probe_size = mtud.poll_transmit(Instant::now(), 0);
        assert_eq!(probe_size, None);
    }

    #[test]
    fn mtu_discovery_disabled_lost_four_packet_bursts_triggers_black_hole_detection() {
        let mut mtud = MtuDiscovery::disabled(1_400, 1_250);
        let now = Instant::now();

        for i in 0..4 {
            // The packets are never contiguous, so each one has its own burst
            mtud.on_non_probe_lost(now, i * 2, 1300);
        }

        assert!(mtud.black_hole_detected(now, Duration::from_millis(50)));
        assert_eq!(mtud.current_mtu, 1250);
        assert_matches!(mtud.state, None);
    }

    #[test]
    fn mtu_discovery_lost_two_packet_bursts_does_not_trigger_black_hole_detection() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..2 {
            mtud.on_non_probe_lost(now, i, 1300);
            assert!(!mtud.black_hole_detected(now, Duration::from_millis(50)));
        }
    }

    #[test]
    fn mtu_discovery_lost_four_packet_bursts_triggers_black_hole_detection_and_resets_timer() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..4 {
            // The packets are never contiguous, so each one has its own burst
            mtud.on_non_probe_lost(now, i * 2, 1300);
        }

        assert!(mtud.black_hole_detected(now, Duration::from_millis(50)));
        assert_eq!(mtud.current_mtu, 1200);
        if let Phase::Complete(next_mtud_activation) = mtud.state.unwrap().phase {
            assert_eq!(next_mtud_activation, now + Duration::from_secs(60));
        } else {
            panic!("Unexpected MTUD phase!");
        }
    }

    #[test]
    fn mtu_discovery_after_complete_reactivates_when_interval_elapsed() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9_000);
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config);
        let now = Instant::now();
        drive_to_completion(&mut mtud, now, 1_500);

        // Polling right after completion does not cause new packets to be sent
        assert_eq!(mtud.poll_transmit(now, 42), None);
        assert!(completed(&mtud));
        assert_eq!(mtud.current_mtu, 1_471);

        // Polling after the interval has passed does (taking the current mtu as lower bound)
        assert_eq!(
            mtud.poll_transmit(now + Duration::from_secs(600), 43),
            Some(5235)
        );

        match mtud.state.unwrap().phase {
            Phase::Searching(state) => {
                assert_eq!(state.lower_bound, 1_471);
                assert_eq!(state.upper_bound, 9_000);
            }
            _ => {
                panic!("Unexpected MTUD phase!")
            }
        }
    }

    #[test]
    fn mtu_discovery_lost_three_probes_lowers_probe_size() {
        let mut mtud = default_mtud();

        let mut probe_sizes = (0..4).map(|i| {
            let probe_size = mtud.poll_transmit(Instant::now(), i);
            assert!(probe_size.is_some(), "no probe returned for packet {i}");

            mtud.on_probe_lost();
            probe_size.unwrap()
        });

        // After the first probe is lost, it gets retransmitted twice
        let first_probe_size = probe_sizes.next().unwrap();
        for _ in 0..2 {
            assert_eq!(probe_sizes.next().unwrap(), first_probe_size)
        }

        // After the third probe is lost, we decrement our probe size
        let fourth_probe_size = probe_sizes.next().unwrap();
        assert!(fourth_probe_size < first_probe_size);
        assert_eq!(
            fourth_probe_size,
            first_probe_size - (first_probe_size - 1_200) / 2 - 1
        );
    }

    #[test]
    fn mtu_discovery_with_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = default_mtud();

        mtud.on_peer_max_udp_payload_size_received(1300);
        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1300);
        assert_eq!(mtud.current_mtu, 1300);
        let expected_probed_sizes = &[1250, 1275, 1300];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_with_previous_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = MtuDiscovery::new(1500, 1_200, Some(1400), MtuDiscoveryConfig::default());

        assert_eq!(mtud.current_mtu, 1400);
        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1400);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.current_mtu, 1400);
        assert!(probed_sizes.is_empty());
        assert!(completed(&mtud));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Transport parameters received after MTU probing started")]
    fn mtu_discovery_with_peer_max_udp_payload_size_during_search_panics() {
        let mut mtud = default_mtud();
        assert!(mtud.poll_transmit(Instant::now(), 0).is_some());
        assert!(matches!(
            mtud.state.as_ref().unwrap().phase,
            Phase::Searching(_)
        ));
        mtud.on_peer_max_udp_payload_size_received(1300);
    }

    #[test]
    fn mtu_discovery_with_1500_limit() {
        let mut mtud = default_mtud();

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        let expected_probed_sizes = &[1326, 1389, 1420, 1452];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert_eq!(mtud.current_mtu, 1452);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_with_1500_limit_and_10000_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(10_000);
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        let expected_probed_sizes = &[
            5600, 5600, 5600, 3399, 3399, 3399, 2299, 2299, 2299, 1749, 1749, 1749, 1474, 1611,
            1611, 1611, 1542, 1542, 1542, 1507, 1507, 1507,
        ];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert_eq!(mtud.current_mtu, 1474);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_no_lost_probes_finds_maximum_udp_payload() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(MAX_UDP_PAYLOAD);
        let mut mtud = MtuDiscovery::new(1200, 1200, None, config);

        drive_to_completion(&mut mtud, Instant::now(), u16::MAX);

        assert_eq!(mtud.current_mtu, 65527);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_lost_half_of_probes_finds_maximum_udp_payload() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(MAX_UDP_PAYLOAD);
        let mut mtud = MtuDiscovery::new(1200, 1200, None, config);

        let now = Instant::now();
        let mut iterations = 0;
        for i in 1..100 {
            iterations += 1;

            let probe_pn = i * 2 - 1;
            let other_pn = i * 2;

            let result = mtud.poll_transmit(Instant::now(), probe_pn);

            if completed(&mtud) {
                break;
            }

            // "Send" next probe
            assert!(result.is_some());
            assert!(mtud.in_flight_mtu_probe().is_some());

            // Nothing else to send while the probe is in-flight
            assert_matches!(mtud.poll_transmit(now, other_pn), None);

            if i % 2 == 0 {
                // ACK probe and ensure it results in an increase of current_mtu
                let previous_max_size = mtud.current_mtu;
                mtud.on_acked(SpaceId::Data, probe_pn, result.unwrap());
                println!(
                    "ACK packet {}. Previous MTU = {previous_max_size}. New MTU = {}",
                    result.unwrap(),
                    mtud.current_mtu
                );
                // assert!(mtud.current_mtu > previous_max_size);
            } else {
                mtud.on_probe_lost();
            }
        }

        assert_eq!(iterations, 25);
        assert_eq!(mtud.current_mtu, 65527);
        assert!(completed(&mtud));
    }

    #[test]
    fn search_state_lower_bound_higher_than_upper_bound_clamps_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(1400);

        let state = SearchState::new(1500, u16::MAX, &config);
        assert_eq!(state.lower_bound, 1500);
        assert_eq!(state.upper_bound, 1500);
    }

    #[test]
    fn search_state_lower_bound_higher_than_peer_max_udp_payload_size_clamps_lower_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9000);

        let state = SearchState::new(1500, 1300, &config);
        assert_eq!(state.lower_bound, 1300);
        assert_eq!(state.upper_bound, 1300);
    }

    #[test]
    fn search_state_upper_bound_higher_than_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9000);

        let state = SearchState::new(1200, 1450, &config);
        assert_eq!(state.lower_bound, 1200);
        assert_eq!(state.upper_bound, 1450);
    }

    // Loss of packets larger than have been acknowledged should indicate a black hole
    #[test]
    fn simple_black_hole_detection() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1300);
        for i in 0..BLACK_HOLE_THRESHOLD {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        // But not before `BLACK_HOLE_THRESHOLD + 1` bursts
        assert!(!bhd.black_hole_detected());
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 2, 1400);
        assert!(bhd.black_hole_detected());
    }

    // Loss of packets followed in transmission order by confirmation of a larger packet should not
    // indicate a black hole
    #[test]
    fn non_suspicious_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1500);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        assert!(!bhd.black_hole_detected());
    }

    // Loss of packets smaller than have been acknowledged previously should still indicate a black
    // hole
    #[test]
    fn dynamic_mtu_reduction() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked(0, 1500);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        assert!(bhd.black_hole_detected());
    }

    // Bursts containing heterogeneous packets are judged based on the smallest
    #[test]
    fn mixed_non_suspicious_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 3, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 3, 1500);
            bhd.on_non_probe_lost(i as u64 * 3 + 1, 1300);
        }
        assert!(!bhd.black_hole_detected());
    }

    // Multi-packet bursts are only counted once
    #[test]
    fn bursts_count_once() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 3, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD) {
            bhd.on_non_probe_lost(i as u64 * 3, 1500);
            bhd.on_non_probe_lost(i as u64 * 3 + 1, 1500);
        }
        assert!(!bhd.black_hole_detected());
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 3, 1500);
        assert!(bhd.black_hole_detected());
    }

    // Non-suspicious bursts don't interfere with detection of suspicious bursts
    #[test]
    fn interleaved_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 4, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 4, 1500);
            bhd.on_non_probe_lost(i as u64 * 4 + 2, 1300);
        }
        assert!(bhd.black_hole_detected());
    }

    // Bursts that are non-suspicious before a delivered packet become suspicious past it
    #[test]
    fn suspicious_after_acked() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1300);
        }
        assert!(
            !bhd.black_hole_detected(),
            "1300 byte losses preceding a 1400 byte delivery are not suspicious"
        );
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost((BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2, 1300);
        }
        assert!(
            bhd.black_hole_detected(),
            "1300 byte losses following a 1400 byte delivery are suspicious"
        );
    }

    // Loss bursts that precede the delivery of another packet of the largest size seen so far
    // are not suspicious: that delivery proves the path still carries packets of that size, even
    // though it does not raise `acked_mtu`. This is the steady state of a bulk transfer, where
    // every packet is full-size and one ACK typically both confirms new packets and reveals
    // older losses.
    #[test]
    fn equal_size_delivery_clears_preceding_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        // A full-size packet was delivered long ago...
        bhd.on_non_probe_acked(0, 1400);
        // ...and a newer full-size packet is delivered now, before loss detection runs
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1400);
        // Loss detection then reveals bursts that were transmitted before that delivery
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 1, 1400);
        }
        assert!(
            !bhd.black_hole_detected(),
            "full-size losses preceding a full-size delivery are not suspicious"
        );
        // Full-size losses transmitted after the last delivery are still suspicious
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost((BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2 + 1, 1400);
        }
        assert!(
            bhd.black_hole_detected(),
            "full-size losses following the last full-size delivery are suspicious"
        );
    }

    // Acknowledgment of a packet marks prior loss bursts with the same packet size as
    // non-suspicious
    #[test]
    fn retroactively_non_suspicious() {
        let mut bhd = BlackHoleDetector::new(1200);
        for i in 0..BLACK_HOLE_THRESHOLD {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        bhd.on_non_probe_acked(BLACK_HOLE_THRESHOLD as u64 * 2, 1400);
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 2 + 1, 1400);
        assert!(!bhd.black_hole_detected());
    }

    #[test]
    fn optimistic_probe_converges_in_one_step_on_clean_path() {
        let mut config = MtuDiscoveryConfig::default();
        config.optimistic_data_probe(true);
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config);
        let now = Instant::now();

        let probed_sizes = drive_to_completion(&mut mtud, now, 1_500);
        assert_eq!(probed_sizes, &[1_452]);
        assert_eq!(mtud.current_mtu(), 1_452);
        assert!(completed(&mtud));
    }

    #[test]
    fn optimistic_probe_uses_fail_safe_cached_hint_and_recovers_if_stale() {
        // Fresh cached hint hits 1372 on first probe, then checks remaining headroom once.
        let mut config = MtuDiscoveryConfig::default();
        config
            .optimistic_data_probe(true)
            .initial_probe_hint(Some(1_372));
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config.clone());
        let now = Instant::now();
        let first = mtud.poll_transmit(now, 1);
        assert_eq!(first, Some(1_372));
        assert!(mtud.on_acked(SpaceId::Data, 1, 1_372));
        assert_eq!(mtud.current_mtu(), 1_372);

        // Stale cached hint (1452 on a narrowed 1280 path): current_mtu stays 1200 while probe
        // fails isolated and narrows cleanly without blackholing regular packets.
        let mut stale_cfg = MtuDiscoveryConfig::default();
        stale_cfg
            .optimistic_data_probe(true)
            .initial_probe_hint(Some(1_452));
        let mut stale = MtuDiscovery::new(1_200, 1_200, None, stale_cfg);
        assert_eq!(stale.current_mtu(), 1_200);
        assert_eq!(stale.poll_transmit(now, 1), Some(1_452));
        stale.on_probe_lost_with_context(true);
        assert_eq!(stale.current_mtu(), 1_200);
        let next = stale.poll_transmit(now, 2).unwrap();
        assert!(next < 1_452);
    }

    #[test]
    fn lazy_ptb_hint_validates_in_flight_and_jumps_on_next_probe() {
        let mut config = MtuDiscoveryConfig::default();
        config.optimistic_data_probe(true);
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config);
        let now = Instant::now();

        // Out-of-the-blue forged PTB without an in-flight oversized packet is rejected.
        assert!(!mtud.on_ptb_hint(1_372, false));

        // Probe 1452 is in flight; router returns PTB 1373 (4-byte aligned to 1372).
        assert_eq!(mtud.poll_transmit(now, 10), Some(1_452));
        assert!(mtud.on_ptb_hint(1_373, true));
        // Hint is lazy: current_mtu is NOT blindly changed before verification.
        assert_eq!(mtud.current_mtu(), 1_200);

        // Oversized probe fails -> next probe jumps directly to 1372 instead of binary midpoint.
        mtud.on_probe_lost_with_context(true);
        assert_eq!(mtud.poll_transmit(now, 11), Some(1_372));
        assert!(mtud.on_acked(SpaceId::Data, 11, 1_372));
        assert_eq!(mtud.current_mtu(), 1_372);

        // Forged PTB smaller than confirmed packets is cleared as soon as a larger packet is ACKed.
        assert!(mtud.on_ptb_hint(1_260, true));
        mtud.on_acked(SpaceId::Data, 12, 1_372);
        assert_eq!(mtud.state.as_ref().unwrap().pending_ptb_hint, None);
    }

    #[test]
    fn bucketed_black_hole_survives_12_percent_random_loss_and_detects_real_drop() {
        let mut config = MtuDiscoveryConfig::default();
        config.bucketed_black_hole_detection(true);
        let mut mtud = MtuDiscovery::new(1_452, 1_200, None, config);
        let start = Instant::now();
        let rtt = Duration::from_millis(100);

        // Deterministic 12% random loss over 400 full-size packets: must never falsely drop MTU.
        let mut t = start;
        for pn in 1..=400u64 {
            t += Duration::from_millis(5);
            if pn % 8 == 0 {
                mtud.on_non_probe_lost(t, pn, 1_452);
                assert!(!mtud.black_hole_detected(t, rtt));
            } else {
                mtud.on_acked(SpaceId::Data, pn, 1_452);
            }
        }
        assert_eq!(mtud.current_mtu(), 1_452);

        // Real mid-flight MTU drop: large packets drop 100%, no base packets yet -> requests base
        // control sample.
        t += Duration::from_millis(20);
        for pn in 401..=403u64 {
            mtud.on_non_probe_lost(t, pn, 1_452);
        }
        assert!(!mtud.black_hole_detected(t, rtt));
        assert!(mtud.needs_base_control_packet());

        // Control packet <= 1200 B succeeds while large packets continue dropping across RTT.
        mtud.clear_base_control_request();
        mtud.on_acked(SpaceId::Data, 404, 1_200);
        t += rtt;
        mtud.on_non_probe_lost(t, 405, 1_452);
        assert!(mtud.black_hole_detected(t, rtt));
        assert_eq!(mtud.current_mtu(), 1_200);
        if let Phase::Complete(next_at) = mtud.state.unwrap().phase {
            assert_eq!(next_at, t + Duration::from_secs(10));
        } else {
            panic!("expected Phase::Complete after black hole");
        }
    }
}
