//! Member health probing and active node selection for auto-selection groups.
//!
//! Results are kept in memory only. The active node is written into [`engine::auto_group`]'s registry slot
//! and read during routing decisions so switching does not rebuild the engine.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use engine::auto_group::{self, Candidate, Health};
use engine::{GroupType, ProxyConfig};

use crate::events;

/// Timeout for a single health probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum number of concurrent health probes.
const CONCURRENCY: usize = 4;
const TICK: Duration = Duration::from_millis(200);

#[derive(Clone, Default)]
pub(crate) struct Context {
    pub revision: u64,
    pub enabled: bool,
    pub config: Option<ProxyConfig>,
}

pub use runtime_api::group_health::{GroupStatus, MemberStatus};

struct Shared {
    context: Mutex<Context>,
    status: Mutex<Vec<GroupStatus>>,
    stop: AtomicBool,
}

pub(crate) struct Monitor {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Monitor {
    pub(crate) fn start(context: Context, sink: events::Sink) -> Self {
        Self::start_on_interface(context, sink, None)
    }

    fn start_on_interface(context: Context, sink: events::Sink, interface: Option<u32>) -> Self {
        let shared = Arc::new(Shared {
            context: Mutex::new(context),
            status: Mutex::new(Vec::new()),
            stop: AtomicBool::new(false),
        });
        let worker_shared = shared.clone();
        let worker = std::thread::Builder::new()
            .name("cage-group-health".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name("cage-group-probe")
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        tracing::warn!("Auto-select group health monitor failed to start: {error}");
                        return;
                    }
                };
                let mut worker = Worker::new(worker_shared.clone(), sink);
                worker.interface = interface;
                while !worker_shared.stop.load(Ordering::Acquire) {
                    worker.tick(&runtime);
                    std::thread::park_timeout(TICK);
                }
                runtime.shutdown_timeout(Duration::from_secs(1));
            })
            .expect("Failed to create auto-select group health monitor thread");
        Self {
            shared,
            worker: Mutex::new(Some(worker)),
        }
    }

    pub(crate) fn update(&self, context: Context) {
        *self.shared.context.lock().unwrap() = context;
    }

    pub(crate) fn status(&self) -> Vec<GroupStatus> {
        self.shared.status.lock().unwrap().clone()
    }

    pub(crate) fn stop(&self) {
        if let Some(worker) = self.worker.lock().unwrap().take() {
            self.shared.stop.store(true, Ordering::Release);
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Group health for a packet tunnel with a dedicated physical egress interface.
pub struct MobileMonitor(Monitor);

impl MobileMonitor {
    pub fn start(config: ProxyConfig, interface: Option<u32>) -> Option<Self> {
        if !config
            .effective()
            .ok()?
            .proxy_groups
            .iter()
            .any(|group| group.kind.is_auto())
        {
            return None;
        }
        let context = Context {
            revision: 0,
            enabled: true,
            config: Some(config),
        };
        Some(Self(Monitor::start_on_interface(
            context,
            Default::default(),
            interface,
        )))
    }

    pub fn update(&self, config: ProxyConfig, revision: u64) {
        self.0.update(Context {
            revision,
            enabled: true,
            config: Some(config),
        });
    }

    pub fn status(&self) -> Vec<GroupStatus> {
        self.0.status()
    }
}

/// Probe target key: node's quality identity, connection parameter revision, and probe target. Resets history when connection parameters change.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    id: String,
    revision: String,
    url: String,
    status: u16,
}

struct Node {
    /// Outbound name looked up when running a probe.
    name: String,
    interval: Duration,
    due: Instant,
    running: bool,
}

struct Member {
    name: String,
    key: Key,
    load: auto_group::LoadMember,
}

struct Group {
    name: String,
    kind: GroupType,
    members: Vec<Member>,
}

enum Outcome {
    Latency(u64),
    Failed,
    /// Local network is unavailable; does not indicate node failure and is not counted.
    Skipped,
}

struct Worker {
    shared: Arc<Shared>,
    sink: events::Sink,
    interface: Option<u32>,
    revision: Option<u64>,
    config: Option<Arc<ProxyConfig>>,
    groups: Vec<Group>,
    nodes: HashMap<Key, Node>,
    health: HashMap<Key, Health>,
    sender: mpsc::Sender<(Key, Outcome)>,
    results: mpsc::Receiver<(Key, Outcome)>,
    epoch: Instant,
    selected_at: Instant,
}

impl Worker {
    fn new(shared: Arc<Shared>, sink: events::Sink) -> Self {
        let (sender, results) = mpsc::channel();
        Self {
            shared,
            sink,
            interface: None,
            revision: None,
            config: None,
            groups: Vec::new(),
            nodes: HashMap::new(),
            health: HashMap::new(),
            sender,
            results,
            epoch: Instant::now(),
            selected_at: Instant::now(),
        }
    }

    fn tick(&mut self, runtime: &tokio::runtime::Runtime) {
        let context = self.shared.context.lock().unwrap().clone();
        let mut changed = false;
        if self.revision != Some(context.revision) {
            self.revision = Some(context.revision);
            self.plan(context.config.as_ref());
            changed = true;
        }
        while let Ok((key, outcome)) = self.results.try_recv() {
            // Discard the result if the config changed during probing and this target is no longer tracked.
            let Some(node) = self.nodes.get_mut(&key) else {
                continue;
            };
            node.running = false;
            node.due = Instant::now() + node.interval;
            let latency = match outcome {
                Outcome::Latency(latency) => Some(latency),
                Outcome::Failed => None,
                Outcome::Skipped => continue,
            };
            self.record(&key, latency);
            changed = true;
        }
        if changed || self.selected_at.elapsed() >= Duration::from_secs(1) {
            self.selected_at = Instant::now();
            self.select();
        }
        if context.enabled {
            self.probe(runtime);
        }
    }

    fn record(&mut self, key: &Key, latency: Option<u64>) {
        let now = self.epoch.elapsed().as_millis() as u64;
        self.health
            .entry(key.clone())
            .or_default()
            .record(latency, now);
    }

    /// Rebuilds groups and probe targets from the new config, retaining results and deadlines for targets that still exist.
    fn plan(&mut self, config: Option<&ProxyConfig>) {
        let config = config
            .and_then(|config| config.effective().ok())
            .map(|config| Arc::new(config.into_owned()));
        let mut groups = Vec::new();
        let mut nodes: HashMap<Key, Node> = HashMap::new();
        if let Some(config) = &config {
            let identities = config.quality_identities();
            for group in config
                .proxy_groups
                .iter()
                .filter(|group| group.kind.is_auto())
            {
                let check = group.check();
                let interval = Duration::from_secs(check.interval_seconds);
                let members = group
                    .members(&config.proxies)
                    .into_iter()
                    .filter_map(|proxy| {
                        let index = config
                            .proxies
                            .iter()
                            .position(|item| std::ptr::eq(item, proxy))?;
                        let identity = &identities[index];
                        let key = Key {
                            id: identity.id.clone(),
                            revision: identity.revision.clone(),
                            url: check.url.clone(),
                            status: check.expected_status,
                        };
                        let previous = self.nodes.remove(&key);
                        let node = nodes.entry(key.clone()).or_insert_with(|| Node {
                            name: proxy.name.clone(),
                            interval,
                            due: previous.as_ref().map_or_else(Instant::now, |node| node.due),
                            running: previous.as_ref().is_some_and(|node| node.running),
                        });
                        node.name = proxy.name.clone();
                        node.interval = node.interval.min(interval);
                        Some(Member {
                            name: proxy.name.clone(),
                            key,
                            load: auto_group::LoadMember::new(proxy, identity),
                        })
                    })
                    .collect();
                groups.push(Group {
                    name: group.name.clone(),
                    kind: group.kind,
                    members,
                });
            }
        }
        self.health.retain(|key, _| nodes.contains_key(key));
        let names: Vec<String> = groups
            .iter()
            .map(|group| group.name.to_lowercase())
            .collect();
        auto_group::retain(|group| names.iter().any(|name| name == group));
        self.nodes = nodes;
        self.groups = groups;
        self.config = config;
    }

    fn probe(&mut self, runtime: &tokio::runtime::Runtime) {
        let Some(config) = &self.config else {
            return;
        };
        let mut running = self.nodes.values().filter(|node| node.running).count();
        let now = Instant::now();
        for (key, node) in &mut self.nodes {
            if running >= CONCURRENCY {
                break;
            }
            if node.running || node.due > now {
                continue;
            }
            node.running = true;
            running += 1;
            let (config, name, key, sender) = (
                (**config).clone(),
                node.name.clone(),
                key.clone(),
                self.sender.clone(),
            );
            let interface = self.interface;
            runtime.spawn(async move {
                let result = tokio::time::timeout(
                    PROBE_TIMEOUT,
                    engine::link_check::probe_bound(
                        config,
                        Some(name),
                        key.url.clone(),
                        key.status,
                        interface,
                    ),
                )
                .await;
                let outcome = match result {
                    Ok(Ok(latency)) => Outcome::Latency(latency),
                    Ok(Err(engine::link_check::ProbeError::NetworkUnavailable)) => Outcome::Skipped,
                    _ => Outcome::Failed,
                };
                let _ = sender.send((key, outcome));
            });
        }
    }

    /// Recomputes each group's active node and updates published status.
    fn select(&mut self) {
        let unchecked = Health::default();
        let mut status = Vec::with_capacity(self.groups.len());
        for group in &self.groups {
            let candidates: Vec<Candidate> = group
                .members
                .iter()
                .map(|member| Candidate {
                    name: &member.name,
                    health: self.health.get(&member.key).unwrap_or(&unchecked),
                    bandwidth: member.load.estimated_download(),
                })
                .collect();
            let slot = auto_group::slot(&group.name);
            slot.publish_health(&candidates);
            let previous = slot.get();
            let pick = match group.kind {
                GroupType::LoadBalance => None,
                GroupType::Latency => auto_group::latency(&candidates, previous.as_deref()),
                _ => auto_group::fallback(&candidates, previous.as_deref()),
            };
            let current = pick.map(|index| group.members[index].name.as_str());
            let same = match (previous.as_deref(), current) {
                (Some(previous), Some(current)) => previous.eq_ignore_ascii_case(current),
                (previous, current) => previous.is_none() && current.is_none(),
            };
            if !same {
                slot.set(current);
                // Do not record the initial selection after daemon startup as a switch.
                if let Some(previous) = &previous {
                    let mut event = self
                        .sink
                        .event(events::Kind::GroupChanged, events::Source::Backend);
                    event.revision = self.revision;
                    event.subject = Some(group.name.clone());
                    event.previous = Some(previous.to_string());
                    event.current = current.map(str::to_owned);
                    self.sink.emit(event);
                }
            }
            status.push(GroupStatus {
                name: group.name.clone(),
                kind: group.kind,
                current: current.map(str::to_owned),
                members: candidates
                    .iter()
                    .enumerate()
                    .map(|(index, candidate)| MemberStatus {
                        name: candidate.name.to_owned(),
                        state: if !candidate.health.checked() {
                            "unchecked"
                        } else if candidate.health.healthy() {
                            "healthy"
                        } else {
                            "unhealthy"
                        }
                        .into(),
                        latency_ms: candidate.health.latency(),
                        bandwidth: Some(
                            group.members[index]
                                .load
                                .node
                                .snapshot(outbound::bandwidth::now()),
                        ),
                    })
                    .collect(),
            });
        }
        *self.shared.status.lock().unwrap() = status;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each Worker clears global group registrations, so serialize tests to avoid removing each other's slots.
    static GROUP_TESTS: Mutex<()> = Mutex::new(());

    #[test]
    fn results_switch_fallback_member_and_update_status() {
        let _guard = GROUP_TESTS.lock().unwrap();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,fallback-switch-test"],"proxies":[{"id":"a","name":"alpha","type":"socks5","server":"localhost","port":1080},{"id":"b","name":"beta","type":"socks5","server":"localhost","port":1081}],"groups":[{"name":"fallback-switch-test","type":"fallback","source":{"type":"all"}}]}))
        .unwrap();
        let shared = Arc::new(Shared {
            context: Mutex::new(Context {
                revision: 1,
                enabled: false,
                config: Some(config),
            }),
            status: Mutex::new(Vec::new()),
            stop: AtomicBool::new(false),
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut worker = Worker::new(shared.clone(), Default::default());
        worker.tick(&runtime);
        let status = shared.status.lock().unwrap().clone();
        assert_eq!(status[0].current.as_deref(), Some("alpha"));
        assert_eq!(status[0].members[0].state, "unchecked");

        let first = worker.groups[0].members[0].key.clone();
        for _ in 0..3 {
            worker
                .sender
                .send((first.clone(), Outcome::Failed))
                .unwrap();
        }
        worker
            .sender
            .send((first.clone(), Outcome::Skipped))
            .unwrap();
        worker.tick(&runtime);
        let status = shared.status.lock().unwrap().clone();
        assert_eq!(status[0].current.as_deref(), Some("beta"));
        assert_eq!(status[0].members[0].state, "unhealthy");
        assert_eq!(
            auto_group::slot("fallback-switch-test").get().as_deref(),
            Some("beta")
        );
    }
    #[test]
    fn balance_health_is_published_without_a_current_node() {
        let _guard = GROUP_TESTS.lock().unwrap();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"proxies":[{"name":"a","type":"socks5","server":"localhost","port":1080},{"name":"b","type":"socks5","server":"localhost","port":1081}],"groups":[{"name":"balance-health-test","type":"load-balance","source":{"type":"all"}}]})).unwrap();
        let shared = Arc::new(Shared {
            context: Mutex::new(Context {
                revision: 1,
                enabled: false,
                config: Some(config),
            }),
            status: Mutex::new(Vec::new()),
            stop: AtomicBool::new(false),
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut worker = Worker::new(shared.clone(), Default::default());
        worker.tick(&runtime);
        let key = worker.groups[0].members[0].key.clone();
        let slot = auto_group::slot("balance-health-test");
        for _ in 0..3 {
            worker.sender.send((key.clone(), Outcome::Failed)).unwrap();
        }
        worker.tick(&runtime);
        assert!(shared.status.lock().unwrap()[0].current.is_none());
        assert_eq!(
            shared.status.lock().unwrap()[0].members[0].state,
            "unhealthy"
        );
        for _ in 0..5 {
            assert_eq!(
                slot.pick(engine::BalanceStrategy::RoundRobin, &["a", "b"], "", true),
                Some(1)
            );
        }
        worker
            .sender
            .send((key.clone(), Outcome::Latency(10)))
            .unwrap();
        worker.tick(&runtime);
        assert_eq!(
            shared.status.lock().unwrap()[0].members[0].state,
            "unhealthy"
        );
        worker.sender.send((key, Outcome::Latency(10))).unwrap();
        worker.tick(&runtime);
        assert_eq!(shared.status.lock().unwrap()[0].members[0].state, "healthy");
        let picks: std::collections::HashSet<_> = (0..2)
            .map(|_| slot.pick(engine::BalanceStrategy::RoundRobin, &["a", "b"], "", true))
            .collect();
        assert_eq!(picks.len(), 2);
    }
}
