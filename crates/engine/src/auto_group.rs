//! Automatic selection groups: member health evaluation, selection policies, and active member registry.

use crate::BalanceStrategy;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{
    Arc, LazyLock, RwLock,
    atomic::{AtomicU64, Ordering},
};

/// Number of consecutive failures before marking a member unhealthy.
const UNHEALTHY_AFTER: u32 = 3;
/// Number of consecutive successes required to mark an unhealthy member recovered.
const RECOVERED_AFTER: u32 = 2;
/// Number of recent successful latency samples used for comparison.
const LATENCY_SAMPLES: usize = 3;
/// Switch tolerance for lowest-latency groups: the greater of this value and the percentage of current latency.
const TOLERANCE_MS: u64 = 30;
const TOLERANCE_PERCENT: u64 = 15;

/// Accumulated health-check history for a single member.
#[derive(Debug, Clone, Default)]
pub struct Health {
    failures: u32,
    successes: u32,
    unhealthy: bool,
    latencies: VecDeque<u64>,
    /// Timestamp of the most recent success, in milliseconds.
    last_success: Option<u64>,
    checked: bool,
}

impl Health {
    /// Record one probe result: latency in milliseconds on success, or `None` on failure.
    pub fn record(&mut self, latency: Option<u64>, now: u64) {
        self.checked = true;
        match latency {
            Some(latency) => {
                self.failures = 0;
                self.successes += 1;
                if self.unhealthy && self.successes >= RECOVERED_AFTER {
                    self.unhealthy = false;
                }
                if self.latencies.len() == LATENCY_SAMPLES {
                    self.latencies.pop_front();
                }
                self.latencies.push_back(latency);
                self.last_success = Some(now);
            }
            None => {
                self.successes = 0;
                self.failures += 1;
                if self.failures >= UNHEALTHY_AFTER {
                    self.unhealthy = true;
                    // Stale pre-outage latencies no longer reflect current conditions.
                    self.latencies.clear();
                }
            }
        }
    }

    /// Unchecked members are treated as healthy.
    pub fn healthy(&self) -> bool {
        !self.unhealthy
    }

    pub fn checked(&self) -> bool {
        self.checked
    }

    /// Median of recent successful latency samples.
    pub fn latency(&self) -> Option<u64> {
        let mut sorted: Vec<_> = self.latencies.iter().copied().collect();
        sorted.sort_unstable();
        sorted.get(sorted.len() / 2).copied()
    }

    pub fn last_latency(&self) -> Option<u64> {
        self.latencies.back().copied()
    }
}

/// Member participating in selection.
#[derive(Debug, Clone, Copy)]
pub struct Candidate<'a> {
    pub name: &'a str,
    pub health: &'a Health,
    /// Effective download bandwidth in bytes per second; 0 means unknown.
    pub bandwidth: u64,
}

fn position(members: &[Candidate], name: Option<&str>) -> Option<usize> {
    let name = name?;
    members
        .iter()
        .position(|member| member.name.eq_ignore_ascii_case(name))
}

/// Fallback when no healthy member is available: keep the current member, else the most recently healthy member, else the first member.
fn keep(members: &[Candidate], current: Option<&str>) -> Option<usize> {
    if members.is_empty() {
        return None;
    }
    position(members, current).or_else(|| {
        members
            .iter()
            .enumerate()
            .filter_map(|(index, member)| member.health.last_success.map(|time| (time, index)))
            .max_by_key(|(time, index)| (*time, std::cmp::Reverse(*index)))
            .map(|(_, index)| index)
            .or(Some(0))
    })
}

/// Failover: pick the first healthy member in order.
pub fn fallback(members: &[Candidate], current: Option<&str>) -> Option<usize> {
    members
        .iter()
        .position(|member| member.health.healthy())
        .or_else(|| keep(members, current))
}

fn tolerance(latency: u64) -> u64 {
    TOLERANCE_MS.max(latency * TOLERANCE_PERCENT / 100)
}

/// Lowest latency: keep the current member if within tolerance; otherwise among members tied with the fastest, prefer higher bandwidth.
pub fn latency(members: &[Candidate], current: Option<&str>) -> Option<usize> {
    let measured: Vec<(usize, u64)> = members
        .iter()
        .enumerate()
        .filter(|(_, member)| member.health.healthy())
        .filter_map(|(index, member)| member.health.latency().map(|latency| (index, latency)))
        .collect();
    let Some(best) = measured.iter().map(|(_, latency)| *latency).min() else {
        return keep(members, current);
    };
    if let Some(current) = position(members, current)
        && let Some((_, latency)) = measured.iter().find(|(index, _)| *index == current)
        && latency - best <= tolerance(*latency)
    {
        return Some(current);
    }
    measured
        .iter()
        .filter(|(_, latency)| *latency <= best + tolerance(best))
        .min_by_key(|(index, latency)| {
            let bandwidth = members[*index].bandwidth;
            // Prefer members with known bandwidth, then higher bandwidth, then lower latency, then member order.
            (
                bandwidth == 0,
                std::cmp::Reverse(bandwidth),
                *latency,
                *index,
            )
        })
        .map(|(index, _)| *index)
}

/// Shared bandwidth estimate and live connection count for consumers referencing the same node.
#[derive(Debug, Clone)]
pub struct LoadMember {
    pub node: Arc<outbound::bandwidth::Node>,
    pub upload: u64,
    pub download: u64,
    pub upload_limit: u64,
    pub download_limit: u64,
}
impl LoadMember {
    pub fn new(proxy: &crate::ProxyNode, identity: &outbound::QualityIdentity) -> Self {
        Self {
            node: outbound::bandwidth::node(identity),
            upload: proxy.bandwidth.as_ref().map_or(0, crate::Bandwidth::upload),
            download: proxy
                .bandwidth
                .as_ref()
                .map_or(0, crate::Bandwidth::download),
            upload_limit: proxy
                .rate_limit
                .as_ref()
                .map_or(0, config_model::NodeRateLimit::upload_bytes),
            download_limit: proxy
                .rate_limit
                .as_ref()
                .map_or(0, config_model::NodeRateLimit::download_bytes),
        }
    }
    pub fn estimated_download(&self) -> u64 {
        let nominal = if self.download > 0 {
            self.download
        } else {
            self.node
                .snapshot(outbound::bandwidth::now())
                .download
                .filter(|estimate| estimate.confident)
                .map_or(0, |estimate| estimate.sample.bytes_per_second)
        };
        match (nominal, self.download_limit) {
            (0, value) | (value, 0) => value,
            (nominal, limit) => nominal.min(limit),
        }
    }
    fn pressure(&self, snapshot: &outbound::bandwidth::Snapshot) -> Option<f64> {
        let estimate = |configured, measured: &Option<outbound::bandwidth::Estimate>, limit| {
            let capacity = if configured > 0 {
                configured
            } else {
                measured
                    .as_ref()
                    .filter(|estimate| estimate.confident)
                    .map_or(0, |estimate| estimate.sample.bytes_per_second)
            };
            if limit > 0 {
                capacity.min(limit)
            } else {
                capacity
            }
        };
        let up = estimate(self.upload, &snapshot.upload, self.upload_limit);
        let down = estimate(self.download, &snapshot.download, self.download_limit);
        if (up == 0 && down == 0)
            || (up == 0 && snapshot.upload_speed > 0)
            || (down == 0 && snapshot.download_speed > 0)
        {
            return None;
        }
        Some(
            (if up > 0 {
                snapshot.upload_speed as f64 / up as f64
            } else {
                0.0
            })
            .max(if down > 0 {
                snapshot.download_speed as f64 / down as f64
            } else {
                0.0
            }),
        )
    }
}

/// Active member slot for a group, written by health-check tasks and read by the engine during routing decisions.
#[derive(Debug, Default)]
pub struct Slot {
    current: RwLock<Option<Arc<str>>>,
    unhealthy: RwLock<HashSet<String>>,
    sequence: AtomicU64,
}

impl Slot {
    /// Publish the full set of unhealthy members; unchecked members remain eligible.
    pub fn publish_health(&self, members: &[Candidate]) {
        *self.unhealthy.write().unwrap_or_else(|e| e.into_inner()) = members
            .iter()
            .filter(|member| !member.health.healthy())
            .map(|member| member.name.to_lowercase())
            .collect();
    }

    /// Falls back to all members if all are unhealthy so connections still have a chance. Dry-run previews do not consume round-robin turns.
    pub fn pick(
        &self,
        strategy: BalanceStrategy,
        names: &[&str],
        key: &str,
        advance: bool,
    ) -> Option<usize> {
        self.pick_with_load(strategy, names, key, advance, &[])
    }

    pub fn pick_with_load(
        &self,
        strategy: BalanceStrategy,
        names: &[&str],
        key: &str,
        advance: bool,
        loads: &[LoadMember],
    ) -> Option<usize> {
        let unhealthy = self.unhealthy.read().unwrap_or_else(|e| e.into_inner());
        let mut eligible: Vec<usize> = names
            .iter()
            .enumerate()
            .filter(|(_, name)| !unhealthy.contains(&name.to_lowercase()))
            .map(|(index, _)| index)
            .collect();
        if eligible.is_empty() {
            eligible.extend(0..names.len());
        }
        if eligible.is_empty() {
            return None;
        }
        match strategy {
            BalanceStrategy::LeastLoad if loads.len() == names.len() => {
                // All groups share one scheduling lock so comparison and reservation cannot interleave across concurrent decisions.
                static SCHEDULE: std::sync::Mutex<()> = std::sync::Mutex::new(());
                let _guard = SCHEDULE.lock().unwrap();
                let time = outbound::bandwidth::now();
                let mut views: Vec<_> = eligible
                    .iter()
                    .map(|&index| {
                        let snapshot = loads[index].node.snapshot(time);
                        let pressure = loads[index].pressure(&snapshot);
                        (
                            index,
                            pressure,
                            snapshot.active.saturating_add(snapshot.pending),
                        )
                    })
                    .collect();
                let sequence = if advance {
                    self.sequence.fetch_add(1, Ordering::Relaxed)
                } else {
                    self.sequence.load(Ordering::Relaxed)
                };
                let has_known = views.iter().any(|(_, pressure, _)| pressure.is_some());
                let has_unknown = views.iter().any(|(_, pressure, _)| pressure.is_none());
                // With mixed members, reserve 1 in 8 picks for probing unknown-capacity nodes without letting them drag down group scheduling.
                let learning = !has_known || (has_unknown && sequence % 8 == 0);
                views.retain(|(_, pressure, _)| pressure.is_none() == learning);
                let known = !learning;
                let minimum = views
                    .iter()
                    .filter_map(|(_, pressure, _)| *pressure)
                    .fold(f64::INFINITY, f64::min);
                let least_connections = views
                    .iter()
                    .filter(|(_, pressure, _)| !known || pressure.unwrap() <= minimum + 0.05)
                    .map(|(_, _, active)| *active)
                    .min()
                    .unwrap_or(0);
                let choices: Vec<_> = views
                    .iter()
                    .filter(|(_, pressure, active)| {
                        (!known || pressure.unwrap() <= minimum + 0.05)
                            && *active == least_connections
                    })
                    .map(|(index, _, _)| *index)
                    .collect();
                let selected = choices[(sequence % choices.len() as u64) as usize];
                if advance {
                    loads[selected].node.reserve();
                }
                Some(selected)
            }
            BalanceStrategy::RoundRobin | BalanceStrategy::LeastLoad => {
                let sequence = if advance {
                    self.sequence.fetch_add(1, Ordering::Relaxed)
                } else {
                    self.sequence.load(Ordering::Relaxed)
                };
                Some(eligible[(sequence % eligible.len() as u64) as usize])
            }
            BalanceStrategy::ConsistentHash => {
                let key = canonical_key(key);
                // Rendezvous hashing: separate key and member with a fixed algorithm so mapping stays stable across restarts and member reordering.
                eligible.into_iter().max_by_key(|&index| {
                    let mut hash = Sha256::new();
                    hash.update(key.as_bytes());
                    hash.update([0]);
                    hash.update(names[index].to_lowercase().as_bytes());
                    (
                        hash.finalize(),
                        std::cmp::Reverse(names[index].to_lowercase()),
                    )
                })
            }
        }
    }

    pub fn get(&self) -> Option<Arc<str>> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn set(&self, member: Option<&str>) {
        *self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = member.map(Arc::from);
    }
}

/// Domains ignore case and trailing root dot; IPs use canonical string form.
fn canonical_key(key: &str) -> String {
    key.parse::<std::net::IpAddr>()
        .map(|ip| ip.to_canonical().to_string())
        .unwrap_or_else(|_| key.trim_end_matches('.').to_lowercase())
}

/// Registry of active members keyed by case-insensitive group name; preserved across engine generations so hot reloads do not re-select.
static SLOTS: LazyLock<RwLock<HashMap<String, Arc<Slot>>>> = LazyLock::new(Default::default);

/// Returns the active-member slot for a group, creating one if absent.
pub fn slot(group: &str) -> Arc<Slot> {
    let key = group.to_lowercase();
    if let Some(slot) = SLOTS
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&key)
    {
        return slot.clone();
    }
    SLOTS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(key)
        .or_default()
        .clone()
}

/// Remove slots for groups that no longer exist.
pub fn retain(mut keep: impl FnMut(&str) -> bool) {
    SLOTS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|group, _| keep(group));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health(results: &[Option<u64>]) -> Health {
        let mut health = Health::default();
        for (time, result) in results.iter().enumerate() {
            health.record(*result, time as u64 + 1);
        }
        health
    }

    fn candidates<'a>(members: &'a [(&'a str, Health, u64)]) -> Vec<Candidate<'a>> {
        members
            .iter()
            .map(|(name, health, bandwidth)| Candidate {
                name,
                health,
                bandwidth: *bandwidth,
            })
            .collect()
    }

    #[test]
    fn health_needs_three_failures_and_two_recoveries() {
        let mut health = health(&[Some(10), None, None]);
        assert!(health.healthy());
        health.record(None, 4);
        assert!(!health.healthy());
        assert_eq!(health.latency(), None);
        health.record(Some(20), 5);
        assert!(!health.healthy());
        health.record(Some(30), 6);
        assert!(health.healthy());
        assert_eq!(health.latency(), Some(30));
    }

    #[test]
    fn fallback_uses_first_healthy_and_keeps_current_when_all_fail() {
        let down = health(&[None, None, None]);
        let members = [
            ("a", down.clone(), 0),
            ("b", health(&[Some(50)]), 0),
            ("c", Health::default(), 0),
        ];
        assert_eq!(fallback(&candidates(&members), Some("c")), Some(1));

        let earlier = health(&[Some(10), None, None, None]);
        let all_down = [("a", down.clone(), 0), ("b", earlier, 0), ("c", down, 0)];
        let all_down = candidates(&all_down);
        assert_eq!(fallback(&all_down, Some("C")), Some(2));
        // When unselected, pick the most recently healthy member.
        assert_eq!(fallback(&all_down, None), Some(1));
        assert_eq!(fallback(&[], None), None);
    }

    #[test]
    fn latency_keeps_current_within_tolerance_and_prefers_bandwidth() {
        let members = [
            ("slow", health(&[Some(300), Some(320), Some(310)]), 0),
            ("fast", health(&[Some(100)]), 0),
            ("wide", health(&[Some(120)]), 125_000_000),
            ("narrow", health(&[Some(105)]), 1_250_000),
        ];
        let members = candidates(&members);
        // Current member is within 5 ms of fastest; do not switch.
        assert_eq!(latency(&members, Some("narrow")), Some(3));
        // Current member exceeds tolerance; among equally fast members, pick the highest bandwidth.
        assert_eq!(latency(&members, Some("slow")), Some(2));
        assert_eq!(latency(&members, None), Some(2));

        let unknown = [
            ("a", health(&[Some(100)]), 0),
            ("b", health(&[Some(90)]), 0),
        ];
        assert_eq!(latency(&candidates(&unknown), None), Some(1));
        // With no successful probes yet, fall back to failover retention rules.
        let unchecked = [("a", Health::default(), 0), ("b", Health::default(), 0)];
        assert_eq!(latency(&candidates(&unchecked), Some("b")), Some(1));
    }
    #[test]
    fn rendezvous_is_stable_and_only_remaps_affected_targets() {
        let slot = Slot::default();
        let names = ["a", "b", "c"];
        let reversed = ["c", "a", "b"];
        let mut counts = [0; 3];
        for i in 0..3000 {
            let key = format!("site-{i}.example");
            let pick = slot
                .pick(BalanceStrategy::ConsistentHash, &names, &key, true)
                .unwrap();
            counts[pick] += 1;
            let again = slot
                .pick(BalanceStrategy::ConsistentHash, &reversed, &key, true)
                .unwrap();
            assert_eq!(names[pick], reversed[again]);
            if pick != 2 {
                assert_eq!(
                    slot.pick(BalanceStrategy::ConsistentHash, &names[..2], &key, true),
                    Some(pick)
                );
            }
        }
        assert!(
            counts.iter().all(|&count| count > 800 && count < 1200),
            "{counts:?}"
        );
        assert_eq!(
            slot.pick(
                BalanceStrategy::ConsistentHash,
                &names,
                "EXAMPLE.COM.",
                true
            ),
            slot.pick(BalanceStrategy::ConsistentHash, &names, "example.com", true)
        );
        assert_eq!(
            canonical_key("::ffff:192.0.2.1"),
            canonical_key("192.0.2.1")
        );
    }

    #[test]
    fn round_robin_concurrency_preview_health_and_all_down() {
        let slot = Arc::new(Slot::default());
        let names = ["a", "b", "c"];
        for _ in 0..10 {
            assert_eq!(
                slot.pick(BalanceStrategy::RoundRobin, &names, "", false),
                Some(0)
            );
        }
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let slot = slot.clone();
                std::thread::spawn(move || {
                    let mut counts = [0; 3];
                    for _ in 0..300 {
                        counts[slot
                            .pick(BalanceStrategy::RoundRobin, &names, "", true)
                            .unwrap()] += 1;
                    }
                    counts
                })
            })
            .collect();
        let mut counts = [0; 3];
        for thread in threads {
            for (i, count) in thread.join().unwrap().into_iter().enumerate() {
                counts[i] += count;
            }
        }
        assert_eq!(counts, [800; 3]);
        let down = health(&[None, None, None]);
        let members = [
            ("a", down.clone(), 0),
            ("b", Health::default(), 0),
            ("c", down.clone(), 0),
        ];
        slot.publish_health(&candidates(&members));
        for strategy in [BalanceStrategy::RoundRobin, BalanceStrategy::ConsistentHash] {
            for _ in 0..10 {
                assert_eq!(slot.pick(strategy, &names, "example.com", true), Some(1));
            }
        }
        slot.publish_health(&candidates(&[
            ("a", down.clone(), 0),
            ("b", down.clone(), 0),
            ("c", down, 0),
        ]));
        assert!(
            slot.pick(BalanceStrategy::RoundRobin, &names, "", true)
                .is_some()
        );
        assert_eq!(slot.pick(BalanceStrategy::RoundRobin, &[], "", true), None);
        slot.publish_health(&[]);
        let picks: HashSet<_> = (0..3)
            .map(|_| slot.pick(BalanceStrategy::RoundRobin, &names, "", true))
            .collect();
        assert_eq!(picks.len(), 3);
    }
    #[test]
    fn least_load_uses_capacity_and_shares_reservations_across_groups() {
        let config: crate::ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies":[
            {"id":"load-schedule-a","name":"a","type":"socks5","server":"localhost","port":1080},
            {"id":"load-schedule-b","name":"b","type":"socks5","server":"localhost","port":1081}
        ]}))
        .unwrap();
        let identities = config.quality_identities();
        let loads: Vec<_> = config
            .proxies
            .iter()
            .zip(&identities)
            .map(|(proxy, identity)| LoadMember::new(proxy, identity))
            .collect();
        let first = Slot::default();
        let second = Slot::default();
        let names = ["a", "b"];
        for _ in 0..5 {
            assert_eq!(
                first.pick_with_load(BalanceStrategy::LeastLoad, &names, "", false, &loads),
                Some(0)
            );
        }
        let selected = first
            .pick_with_load(BalanceStrategy::LeastLoad, &names, "", true, &loads)
            .unwrap();
        let other = second
            .pick_with_load(BalanceStrategy::LeastLoad, &names, "", true, &loads)
            .unwrap();
        assert_ne!(selected, other);
        let time = outbound::bandwidth::now();
        for load in &loads {
            load.node
                .observe(10_000, 10_000, outbound::bandwidth::Source::Speedtest, time);
        }
        for i in 0..5 {
            loads[0].node.sample(1.0, 0, 8000, time + i * 1000);
            loads[1].node.sample(1.0, 0, 1000, time + i * 1000);
        }
        assert_eq!(
            first.pick_with_load(BalanceStrategy::LeastLoad, &names, "", true, &loads),
            Some(1)
        );
        let down = health(&[None, None, None]);
        first.publish_health(&[Candidate {
            name: "b",
            health: &down,
            bandwidth: 0,
        }]);
        assert_eq!(
            first.pick_with_load(BalanceStrategy::LeastLoad, &names, "", true, &loads),
            Some(0)
        );
        assert_eq!(loads[0].estimated_download(), 10_000);
        let mut limited = loads[0].clone();
        limited.download_limit = 5000;
        assert_eq!(limited.estimated_download(), 5000);
        let mut view = limited.node.snapshot(time);
        view.upload_speed = 0;
        view.download_speed = 5000;
        assert_eq!(limited.pressure(&view), Some(1.0));
        view.download.as_mut().unwrap().confident = false;
        assert_eq!(limited.pressure(&view), None);
        limited.download = 10_000;
        assert_eq!(limited.pressure(&view), Some(1.0));
    }
    #[test]
    fn mixed_capacities_keep_unknown_node_exploration_bounded() {
        let config: crate::ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies":[
            {"id":"mixed-load-a","name":"a","type":"socks5","server":"localhost","port":1080,"bandwidth":"100mbps"},
            {"id":"mixed-load-b","name":"b","type":"socks5","server":"localhost","port":1081,"bandwidth":"100mbps"},
            {"id":"mixed-load-c","name":"c","type":"socks5","server":"localhost","port":1082}
        ]})).unwrap();
        let identities = config.quality_identities();
        let loads: Vec<_> = config
            .proxies
            .iter()
            .zip(&identities)
            .map(|(proxy, identity)| LoadMember::new(proxy, identity))
            .collect();
        let slot = Slot::default();
        let mut counts = [0; 3];
        for _ in 0..32 {
            counts[slot
                .pick_with_load(
                    BalanceStrategy::LeastLoad,
                    &["a", "b", "c"],
                    "",
                    true,
                    &loads,
                )
                .unwrap()] += 1;
        }
        assert_eq!(counts, [14, 14, 4]);
    }
}
