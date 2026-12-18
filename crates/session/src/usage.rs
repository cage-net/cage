//! Application usage accounting: attribution is fixed at registration time, and relaying only increments shared atomic counters.
//! Usage is also recorded by outbound and destination region, sharing the same collection cycle as application series.
use crate::ConnectionMeta;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

/// Identity prefix for outbound breakdowns; application identities start with `id:`, `path:`, `name:`, or equal `unknown`, so they never collide.
pub const OUTBOUND_PREFIX: &str = "outbound:";
/// Identity prefix for region breakdowns followed by the region code (`LAN` for private networks, empty if unrecognized).
pub const REGION_PREFIX: &str = "region:";
type RegionLookup = Box<dyn Fn(IpAddr) -> Option<String> + Send + Sync>;

const SERIES: usize = 2048;

#[derive(Clone, Copy)]
pub(super) struct Context<'a> {
    pub matched_rule: Option<&'a str>,
    pub rule_identity: Option<&'a flow::RuleIdentity>,
    pub app_name: &'a str,
    pub app_identifier: &'a str,
    pub app_path: &'a str,
    pub target_host: &'a str,
    pub outbound: Option<&'a str>,
}

impl<'a> From<&'a ConnectionMeta> for Context<'a> {
    fn from(flow: &'a ConnectionMeta) -> Self {
        Self {
            matched_rule: flow.matched_rule.as_deref(),
            rule_identity: flow.rule_identity.as_ref(),
            app_name: &flow.app_name,
            app_identifier: &flow.app_identifier,
            app_path: &flow.app_path,
            target_host: &flow.target_host,
            outbound: flow.outbound_name.as_deref(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Key {
    pub application: String,
    pub route: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Stats {
    pub connections: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connected: u64,
    pub connect_failed: u64,
    pub cancelled: u64,
    pub transfer_errors: u64,
}
impl Stats {
    pub fn merge(&mut self, other: &Self) {
        self.connections += other.connections;
        self.upload_bytes += other.upload_bytes;
        self.download_bytes += other.download_bytes;
        self.connected += other.connected;
        self.connect_failed += other.connect_failed;
        self.cancelled += other.cancelled;
        self.transfer_errors += other.transfer_errors;
    }
    pub fn is_empty(&self) -> bool {
        self.connections == 0
            && self.upload_bytes == 0
            && self.download_bytes == 0
            && self.connected == 0
            && self.connect_failed == 0
            && self.cancelled == 0
            && self.transfer_errors == 0
    }
}

#[derive(Clone, Debug)]
pub struct Delta {
    pub key: Key,
    pub name: String,
    pub identifier: String,
    pub stats: Stats,
}
#[derive(Default)]
struct Counters {
    connections: AtomicU64,
    upload: AtomicU64,
    download: AtomicU64,
    connected: AtomicU64,
    connect_failed: AtomicU64,
    cancelled: AtomicU64,
    transfer_errors: AtomicU64,
}
struct Entry {
    name: String,
    identifier: String,
    counters: Arc<Counters>,
}
#[derive(Default)]
pub struct Collector {
    rules: bool,
    enabled: Arc<AtomicBool>,
    region: OnceLock<RegionLookup>,
    entries: Mutex<BTreeMap<Key, Entry>>,
    pub dropped: AtomicU64,
}
pub struct Tracker {
    connected: AtomicBool,
    enabled: Arc<AtomicBool>,
    counters: Vec<Arc<Counters>>,
}
impl Tracker {
    pub fn connected(&self) {
        if !self.connected.swap(true, Ordering::Relaxed) && self.enabled.load(Ordering::Relaxed) {
            for counters in &self.counters {
                counters.connected.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    pub fn close(&self, error: bool, cancelled: bool) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let connected = self.connected.load(Ordering::Relaxed);
        for counters in &self.counters {
            let counter = if cancelled {
                &counters.cancelled
            } else if !error {
                continue;
            } else if connected {
                &counters.transfer_errors
            } else {
                &counters.connect_failed
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn upload(&self, bytes: u64) {
        if self.enabled.load(Ordering::Relaxed) {
            for counters in &self.counters {
                counters.upload.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }
    pub fn download(&self, bytes: u64) {
        if self.enabled.load(Ordering::Relaxed) {
            for counters in &self.counters {
                counters.download.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }
}
impl Collector {
    pub fn for_rules() -> Self {
        Self {
            rules: true,
            ..Default::default()
        }
    }
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }
    /// Enables per-region usage breakdown using the given destination lookup; only the first call takes effect.
    pub fn set_region_lookup(&self, lookup: impl Fn(IpAddr) -> Option<String> + Send + Sync + 'static) {
        let _ = self.region.set(Box::new(lookup));
    }
    pub fn has_region_lookup(&self) -> bool {
        self.region.get().is_some()
    }
    pub fn register(&self, flow: &ConnectionMeta, route: &str) -> Option<Tracker> {
        self.register_context(Context::from(flow), route)
    }

    pub(super) fn register_context(&self, flow: Context<'_>, route: &str) -> Option<Tracker> {
        if !self.enabled() || matches!(flow.matched_rule, Some("DNS" | "CONTROLLER")) {
            return None;
        }
        let (kind, value) = if !flow.app_identifier.is_empty() {
            ("id", flow.app_identifier)
        } else if !flow.app_path.is_empty() {
            ("path", flow.app_path)
        } else {
            ("name", flow.app_name)
        };
        // Never truncate overly long identities into another application; count them as dropped explicitly.
        if !self.rules && value.len() > 1024 {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut key = Key {
            application: if value.is_empty() {
                "unknown".into()
            } else {
                format!("{kind}:{value}")
            },
            route: route.into(),
        };
        let mut name = flow.app_name.chars().take(128).collect();
        let mut identifier = flow.app_identifier.chars().take(256).collect();
        if self.rules {
            let Some(rule) = flow.rule_identity else {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            if !(rule.id == "default"
                || rule.id.len() == 64 && rule.id.bytes().all(|b| b.is_ascii_hexdigit()))
                || rule.revision.len() != 64
                || !rule.revision.bytes().all(|b| b.is_ascii_hexdigit())
                || rule.text.len() > 4096
                || rule.target.len() > 256
            {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            key.application = format!("{}:{}", rule.id, rule.revision);
            name = rule.text.clone();
            identifier = rule.target.clone();
        }
        let mut series = vec![(key, name, identifier)];
        if !self.rules {
            if matches!(route, "proxy" | "direct") {
                let outbound = crate::outbound_label(flow.outbound, if route == "proxy" { "" } else { "DIRECT" });
                if !outbound.is_empty() {
                    let name = outbound.chars().take(128).collect();
                    series.push((Key { application: format!("{OUTBOUND_PREFIX}{outbound}"), route: route.into() }, name, String::new()));
                }
            }
            if let Some(lookup) = self.region.get() {
                let code = flow.target_host.parse().ok().and_then(lookup).unwrap_or_default();
                series.push((Key { application: format!("{REGION_PREFIX}{code}"), route: route.into() }, code.clone(), code));
            }
        }
        let mut entries = self.entries.lock().unwrap();
        let mut counters = Vec::with_capacity(series.len());
        for (key, name, identifier) in series {
            if !entries.contains_key(&key) && entries.len() >= SERIES {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                // Skip breakdown series if the primary application series was dropped, preventing breakdown totals from exceeding application totals.
                if counters.is_empty() {
                    return None;
                }
                continue;
            }
            let entry = entries.entry(key).or_insert_with(|| Entry {
                name,
                identifier,
                counters: Default::default(),
            });
            entry.counters.connections.fetch_add(1, Ordering::Relaxed);
            counters.push(entry.counters.clone());
        }
        Some(Tracker {
            connected: AtomicBool::new(false),
            enabled: self.enabled.clone(),
            counters,
        })
    }
    pub fn drain(&self) -> Vec<Delta> {
        let mut entries = self.entries.lock().unwrap();
        let mut deltas = Vec::with_capacity(entries.len());
        entries.retain(|key, entry| {
            let stats = Stats {
                connections: entry.counters.connections.swap(0, Ordering::Relaxed),
                upload_bytes: entry.counters.upload.swap(0, Ordering::Relaxed),
                download_bytes: entry.counters.download.swap(0, Ordering::Relaxed),
                connected: entry.counters.connected.swap(0, Ordering::Relaxed),
                connect_failed: entry.counters.connect_failed.swap(0, Ordering::Relaxed),
                cancelled: entry.counters.cancelled.swap(0, Ordering::Relaxed),
                transfer_errors: entry.counters.transfer_errors.swap(0, Ordering::Relaxed),
            };
            if !stats.is_empty() {
                deltas.push(Delta {
                    key: key.clone(),
                    name: entry.name.clone(),
                    identifier: entry.identifier.clone(),
                    stats,
                });
            }
            Arc::strong_count(&entry.counters) > 1
        });
        deltas
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn opt_in_incremental_bytes_short_connections_and_pause() {
        let collector = Collector::default();
        let flow = ConnectionMeta {
            app_identifier: "app.test".into(),
            ..Default::default()
        };
        assert!(collector.register(&flow, "proxy").is_none());
        collector.set_enabled(true);
        let tracker = collector.register(&flow, "proxy").unwrap();
        tracker.upload(12);
        assert_eq!(collector.drain()[0].stats.upload_bytes, 12);
        tracker.download(27);
        collector.set_enabled(false);
        tracker.download(99);
        drop(tracker);
        let delta = collector.drain().remove(0);
        assert_eq!(delta.stats.connections, 0);
        assert_eq!(delta.stats.download_bytes, 27);
        assert!(collector.drain().is_empty());
    }
    #[test]
    fn capacity_does_not_merge_unknown_identities_or_block() {
        let collector = Collector::default();
        collector.set_enabled(true);
        for i in 0..SERIES {
            collector.register(
                &ConnectionMeta {
                    app_name: i.to_string(),
                    ..Default::default()
                },
                "blocked",
            );
        }
        assert!(
            collector
                .register(&Default::default(), "observed")
                .is_none()
        );
        assert_eq!(collector.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(collector.drain().len(), SERIES);
        assert!(
            collector
                .register(&Default::default(), "observed")
                .is_some()
        );
    }
}
