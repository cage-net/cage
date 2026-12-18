use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_CONNECTIONS: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

#[derive(Clone, Copy, Debug)]
pub(super) enum Carrier {
    Tcp,
    Quic,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Handshake,
    Idle,
    Active,
    Closing,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct CarrierStats {
    pub handshaking: usize,
    pub idle: usize,
    pub active: usize,
    pub closing: usize,
    pub accepted: u64,
    pub rejected: u64,
}

impl CarrierStats {
    fn current(self) -> usize {
        self.handshaking + self.idle + self.active + self.closing
    }

    fn at(&mut self, stage: Stage) -> &mut usize {
        match stage {
            Stage::Handshake => &mut self.handshaking,
            Stage::Idle => &mut self.idle,
            Stage::Active => &mut self.active,
            Stage::Closing => &mut self.closing,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ConnectionStats {
    pub tcp: CarrierStats,
    pub quic: CarrierStats,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct FallbackStats {
    pub active_fallback_requests: usize,
    pub total_fallback_requests: u64,
    pub active_fallback_tcp_connections: usize,
    pub total_fallback_tcp_connections: u64,
}

#[derive(Default)]
struct State {
    connections: ConnectionStats,
    fallback: FallbackStats,
    last_warning: Option<Instant>,
    last_report: Option<(Instant, ConnectionStats, FallbackStats)>,
}

impl State {
    fn for_carrier(&mut self, carrier: Carrier) -> &mut CarrierStats {
        match carrier {
            Carrier::Tcp => &mut self.connections.tcp,
            Carrier::Quic => &mut self.connections.quic,
        }
    }
}

/// Shared connection admission budget across all listeners of an inbound.
pub struct ConnectionAdmission {
    max: usize,
    per_carrier: usize,
    state: Mutex<State>,
}

impl ConnectionAdmission {
    pub fn new(max_connections: NonZeroUsize, supports_quic: bool) -> Self {
        let max = max_connections.get();
        // Reserve at least one slot for each carrier; remaining capacity is shared across both.
        let reserved = if supports_quic && max > 1 {
            (max / 16).max(1)
        } else {
            0
        };
        Self {
            max,
            per_carrier: max - reserved,
            state: Mutex::new(State::default()),
        }
    }

    pub(super) fn admit(self: &Arc<Self>, carrier: Carrier, local: SocketAddr) -> Option<Permit> {
        let mut state = self.state.lock().unwrap();
        let total = state.connections.tcp.current() + state.connections.quic.current();
        let counts = state.for_carrier(carrier);
        if total < self.max && counts.current() < self.per_carrier {
            counts.handshaking += 1;
            counts.accepted = counts.accepted.saturating_add(1);
            return Some(Permit {
                admission: self.clone(),
                carrier,
                stage: Stage::Handshake,
            });
        }

        counts.rejected = counts.rejected.saturating_add(1);
        let now = Instant::now();
        if state
            .last_warning
            .is_none_or(|last| now - last >= Duration::from_secs(30))
        {
            state.last_warning = Some(now);
            let ConnectionStats { tcp, quic } = state.connections;
            drop(state);
            tracing::warn!(%local, ?carrier, total, limit = self.max,
                carrier_limit = self.per_carrier, ?tcp, ?quic, "Cage Cable inbound reached connection limit");
        }
        None
    }

    pub fn snapshot(&self) -> ConnectionStats {
        self.state.lock().unwrap().connections
    }

    pub fn fallback_snapshot(&self) -> FallbackStats {
        self.state.lock().unwrap().fallback
    }

    pub(crate) fn fallback(self: &Arc<Self>) -> FallbackGuard {
        let mut state = self.state.lock().unwrap();
        state.fallback.active_fallback_requests += 1;
        state.fallback.total_fallback_requests =
            state.fallback.total_fallback_requests.saturating_add(1);
        FallbackGuard::Request(self.clone())
    }

    pub(crate) fn fallback_tcp(self: &Arc<Self>) -> FallbackGuard {
        let mut state = self.state.lock().unwrap();
        state.fallback.active_fallback_tcp_connections += 1;
        state.fallback.total_fallback_tcp_connections = state
            .fallback
            .total_fallback_tcp_connections
            .saturating_add(1);
        FallbackGuard::Tcp(self.clone())
    }

    pub(super) fn report(&self, local: SocketAddr, interval: Duration) {
        let mut state = self.state.lock().unwrap();
        let connections = state.connections;
        let fallback = state.fallback;
        let now = Instant::now();
        if state
            .last_report
            .is_some_and(|(previous, old_connections, old_fallback)| {
                now - previous < interval
                    || (connections == old_connections && fallback == old_fallback)
            })
        {
            return;
        }
        state.last_report = Some((now, connections, fallback));
        drop(state);
        tracing::info!(%local, ?connections, ?fallback, "Cage Cable admission and fallback stats");
    }
}

pub(crate) enum FallbackGuard {
    Request(Arc<ConnectionAdmission>),
    Tcp(Arc<ConnectionAdmission>),
}

impl Drop for FallbackGuard {
    fn drop(&mut self) {
        match self {
            Self::Request(admission) => {
                admission
                    .state
                    .lock()
                    .unwrap()
                    .fallback
                    .active_fallback_requests -= 1;
            }
            Self::Tcp(admission) => {
                admission
                    .state
                    .lock()
                    .unwrap()
                    .fallback
                    .active_fallback_tcp_connections -= 1;
            }
        }
    }
}

pub(super) struct Permit {
    admission: Arc<ConnectionAdmission>,
    carrier: Carrier,
    stage: Stage,
}

impl Permit {
    pub(super) fn set_stage(&mut self, stage: Stage) {
        if self.stage != stage {
            let mut state = self.admission.state.lock().unwrap();
            let counts = state.for_carrier(self.carrier);
            *counts.at(self.stage) -= 1;
            *counts.at(stage) += 1;
            self.stage = stage;
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.admission.state.lock().unwrap();
        *state.for_carrier(self.carrier).at(self.stage) -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carriers_reserve_capacity_and_release_it_on_drop() {
        let admission = Arc::new(ConnectionAdmission::new(3.try_into().unwrap(), true));
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        for (busy, other) in [(Carrier::Tcp, Carrier::Quic), (Carrier::Quic, Carrier::Tcp)] {
            let mut first = admission.admit(busy, local).unwrap();
            first.set_stage(Stage::Active);
            let second = admission.admit(busy, local).unwrap();
            assert!(admission.admit(busy, local).is_none());

            let reserved = admission.admit(other, local).unwrap();
            assert!(admission.admit(other, local).is_none());

            first.set_stage(Stage::Closing);
            drop(first);
            assert!(admission.admit(busy, local).is_some());
            drop((second, reserved));
        }
    }
}
