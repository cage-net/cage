use std::collections::HashMap;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_LIMIT: usize = 1024;
pub(crate) const REPORT_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FlowStats {
    pub(crate) admitted_flows: usize,
    pub(crate) active_flows: usize,
    pub(crate) pending_dials: usize,
    pub(crate) total_admitted_flows: u64,
    pub(crate) total_dials: u64,
    pub(crate) rejected_node_limit: u64,
    pub(crate) rejected_user_limit: u64,
}

struct State {
    limit: usize,
    stats: FlowStats,
    users: HashMap<Arc<str>, usize>,
    static_user_limits: HashMap<String, NonZeroU32>,
    last_report: Option<(Instant, usize, FlowStats)>,
}

impl State {
    fn load_hint(&self) -> u32 {
        (255u128 * self.stats.admitted_flows as u128 / self.limit as u128).min(255) as u32
    }
}

pub(crate) struct FlowAdmission {
    state: Mutex<State>,
    load_hint: std::sync::atomic::AtomicU32,
}

impl FlowAdmission {
    pub(crate) fn new(limit: Option<NonZeroUsize>) -> Self {
        Self {
            state: Mutex::new(State {
                limit: limit.map_or(DEFAULT_LIMIT, NonZeroUsize::get),
                stats: FlowStats::default(),
                users: HashMap::new(),
                static_user_limits: HashMap::new(),
                last_report: None,
            }),
            load_hint: std::sync::atomic::AtomicU32::new(0),
        }
    }

    pub(crate) fn for_config(config: &engine::ProxyConfig) -> Self {
        let admission = Self::new(config.max_inbound_flows);
        admission.update_users(&config.inbounds);
        admission
    }

    pub(crate) fn update_users(&self, inbounds: &[engine::InboundConfig]) {
        let mut limits = HashMap::<String, NonZeroU32>::new();
        for inbound in inbounds {
            for (index, user) in inbound.users.iter().enumerate() {
                if let Some(limit) = user.max_connections.and_then(NonZeroU32::new) {
                    let id = super::protocol_listener::static_user_id(&inbound.name, index, user);
                    limits
                        .entry(id)
                        .and_modify(|other| *other = (*other).min(limit))
                        .or_insert(limit);
                }
            }
        }
        self.state.lock().unwrap().static_user_limits = limits;
    }

    #[cfg(any(feature = "agent", test))]
    pub(crate) fn set_limit(&self, limit: Option<NonZeroUsize>) {
        self.state.lock().unwrap().limit = limit.map_or(DEFAULT_LIMIT, NonZeroUsize::get);
    }

    pub(crate) fn admit(
        self: &Arc<Self>,
        user: Option<&str>,
        authorization: Option<&inbound::users::Authorization>,
    ) -> Option<FlowPermit> {
        let mut state = self.state.lock().unwrap();
        if state.stats.admitted_flows >= state.limit {
            state.stats.rejected_node_limit = state.stats.rejected_node_limit.saturating_add(1);
            return None;
        }
        if let Some(user) = user {
            let count = state.users.get(user).copied().unwrap_or_default();
            let limit =
                state.static_user_limits.get(user).copied().or_else(|| {
                    authorization.and_then(inbound::users::Authorization::max_connections)
                });
            if limit.is_some_and(|limit| count >= limit.get() as usize) {
                state.stats.rejected_user_limit = state.stats.rejected_user_limit.saturating_add(1);
                return None;
            }
        }
        let user: Option<Arc<str>> = user.map(Into::into);
        if let Some(user) = &user {
            *state.users.entry(user.clone()).or_default() += 1;
        }
        state.stats.admitted_flows += 1;
        state.stats.total_admitted_flows = state.stats.total_admitted_flows.saturating_add(1);
        Some(FlowPermit {
            admission: self.clone(),
            user,
            active: false,
        })
    }

    pub(crate) fn current_load_hint(&self) -> u32 {
        self.state.lock().unwrap().load_hint()
    }

    pub(crate) fn refresh_load_hint(&self) {
        let state = self.state.lock().unwrap();
        self.load_hint
            .store(state.load_hint(), std::sync::atomic::Ordering::Relaxed);
    }
    pub(crate) fn load_hint(&self) -> u32 {
        self.load_hint.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn report(&self) {
        let mut state = self.state.lock().unwrap();
        let (limit, stats) = (state.limit, state.stats);
        let now = Instant::now();
        if state
            .last_report
            .is_some_and(|(last, old_limit, old_stats)| {
                now - last < REPORT_INTERVAL || (limit == old_limit && stats == old_stats)
            })
        {
            return;
        }
        state.last_report = Some((now, limit, stats));
        drop(state);
        tracing::info!(limit, ?stats, "Node business flow concurrency stats");
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> FlowStats {
        self.state.lock().unwrap().stats
    }
}

pub(crate) struct FlowPermit {
    admission: Arc<FlowAdmission>,
    user: Option<Arc<str>>,
    active: bool,
}

impl FlowPermit {
    pub(crate) fn activate(&mut self) {
        debug_assert!(!self.active);
        self.admission.state.lock().unwrap().stats.active_flows += 1;
        self.active = true;
    }

    pub(crate) fn begin_dial(&self) -> PendingDial<'_> {
        let mut state = self.admission.state.lock().unwrap();
        state.stats.pending_dials += 1;
        state.stats.total_dials = state.stats.total_dials.saturating_add(1);
        PendingDial(&self.admission)
    }
}

impl Drop for FlowPermit {
    fn drop(&mut self) {
        let mut state = self.admission.state.lock().unwrap();
        state.stats.admitted_flows -= 1;
        if self.active {
            state.stats.active_flows -= 1;
        }
        if let Some(user) = self.user.as_deref() {
            let count = state.users.get_mut(user).unwrap();
            *count -= 1;
            if *count == 0 {
                state.users.remove(user);
            }
        }
    }
}

pub(crate) struct PendingDial<'a>(&'a FlowAdmission);

impl Drop for PendingDial<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().stats.pending_dials -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_account_limit_and_dial_counters_follow_the_flow_lifetime() {
        let config: engine::ProxyConfig = serde_json::from_value(serde_json::json!({"tweak":{"inbound":{"maxFlows":4}},"inbounds":[{"name":"first","type":"vless","listen":"127.0.0.1:10100","users":[{"id":"a","uuid":"","maxConnections":1}]},{"name":"second","type":"trojan","listen":"127.0.0.1:10101","users":[{"id":"a","password":"pw"}]}]}))
        .unwrap();
        let admission = Arc::new(FlowAdmission::for_config(&config));
        let mut flow = admission.admit(Some("a"), None).unwrap();
        let dial = flow.begin_dial();
        assert_eq!(admission.snapshot().pending_dials, 1);
        assert!(admission.admit(Some("a"), None).is_none());
        drop(dial);
        flow.activate();
        assert_eq!(admission.snapshot().active_flows, 1);
        admission.set_limit(NonZeroUsize::new(1));
        assert!(admission.admit(Some("b"), None).is_none());
        drop(flow);
        assert!(admission.admit(Some("a"), None).is_some());
        assert_eq!(
            admission.snapshot(),
            FlowStats {
                total_admitted_flows: 2,
                total_dials: 1,
                rejected_node_limit: 1,
                rejected_user_limit: 1,
                ..FlowStats::default()
            }
        );
    }
}
