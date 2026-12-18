//! DNS quality telemetry facts: bounded non-blocking queue; omits query names, addresses, responses, and error text.
use crate::{Config, Upstream};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    pub resolver_id: String,
    pub name: String,
    pub protocol: String,
    pub revision: String,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Key {
    pub identity: Identity,
    pub network: Option<String>,
    pub kind: String,
    pub source: String,
}
pub use crate::Outcome;
#[derive(Debug, Clone)]
pub struct Event {
    pub epoch: u64,
    pub time: u64,
    pub key: Key,
    pub outcome: Outcome,
    pub elapsed_ms: f64,
}

const HOUR_MS: u64 = 3_600_000;

/// Routing rule hit counts; `rules` matches configured rule order and `fallback` counts unmatched queries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleHitCounts {
    pub rules: Vec<u64>,
    pub fallback: u64,
}

/// Accumulated hourly in memory only; resets when rule definitions change because rule indices shift.
#[derive(Default)]
struct RuleHits {
    revision: String,
    slots: usize,
    hours: BTreeMap<u64, Vec<u64>>,
}

pub struct Collector {
    sender: mpsc::SyncSender<Event>,
    dropped: AtomicU64,
    epoch: AtomicU64,
    rule_hits: Mutex<RuleHits>,
}
impl Collector {
    pub fn new() -> (Arc<Self>, mpsc::Receiver<Event>) {
        let (sender, receiver) = mpsc::sync_channel(2048);
        (
            Arc::new(Self {
                sender,
                dropped: AtomicU64::new(0),
                epoch: AtomicU64::new(0),
                rule_hits: Mutex::default(),
            }),
            receiver,
        )
    }
    pub fn push(&self, mut event: Event) {
        event.epoch = self.epoch();
        if self.sender.try_send(event).is_err() {
            self.discard(1);
        }
    }
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
    pub fn reset_epoch(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }
    pub fn discard(&self, count: u64) {
        self.dropped.fetch_add(count, Ordering::Relaxed);
    }
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    /// Resets accumulated hit counts whenever routing rules change.
    pub fn configure_rules(&self, revision: &str, slots: usize) {
        let mut hits = self.rule_hits.lock().unwrap();
        if hits.revision != revision || hits.slots != slots {
            *hits = RuleHits {
                revision: revision.into(),
                slots,
                hours: BTreeMap::new(),
            };
        }
    }
    pub fn clear_rule_hits(&self) {
        self.rule_hits.lock().unwrap().hours.clear();
    }
    /// `None` indicates the query did not match any routing rule.
    pub fn rule_hit(&self, rule: Option<usize>, time: u64) {
        let mut hits = self.rule_hits.lock().unwrap();
        let slots = hits.slots;
        let slot = rule.unwrap_or(slots);
        if slot > slots {
            return;
        }
        let hour = time / HOUR_MS;
        hits.hours.entry(hour).or_insert_with(|| vec![0; slots + 1])[slot] += 1;
        // Query window is at most one day; keep one extra hour to cover queries spanning hour boundaries.
        let keep = hour.saturating_sub(25);
        hits.hours = hits.hours.split_off(&keep);
    }
    /// Hit counts since `since` (Unix timestamp in milliseconds), at hourly granularity.
    pub fn rule_hits(&self, since: u64) -> RuleHitCounts {
        let hits = self.rule_hits.lock().unwrap();
        let mut counts = vec![0; hits.slots + 1];
        for (_, bucket) in hits.hours.range(since / HOUR_MS..) {
            for (total, count) in counts.iter_mut().zip(bucket) {
                *total += count;
            }
        }
        let fallback = counts.pop().unwrap_or_default();
        RuleHitCounts {
            rules: counts,
            fallback,
        }
    }
}

/// Resolves backend identities by index; query facts are emitted by `fact::Query`.
pub(crate) struct Observer {
    collector: Arc<Collector>,
    identities: Vec<Identity>,
    service: Identity,
}
impl Observer {
    pub fn new(collector: Arc<Collector>, configuration: &[u8], config: &Config) -> Self {
        let revision = format!("{:x}", Sha256::digest(configuration));
        let rules = config
            .routing
            .as_ref()
            .map(|routing| serde_json::to_vec(routing).expect("DNS routing serializes"))
            .unwrap_or_default();
        collector.configure_rules(
            &format!("{:x}", Sha256::digest(rules)),
            config.routing.as_ref().map_or(0, |routing| routing.rules.len()),
        );
        let identities = config
            .upstream
            .iter()
            .map(|upstream| identity(upstream, &revision))
            .collect();
        Self {
            collector,
            identities,
            service: Identity {
                resolver_id: String::new(),
                name: "DNS service".into(),
                protocol: "service".into(),
                revision,
            },
        }
    }
    pub fn rule_hit(&self, rule: Option<usize>) {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.collector.rule_hit(rule, time);
    }
    /// Attributes events without an upstream index to the DNS service itself.
    pub fn emit(
        &self,
        index: Option<usize>,
        network: Option<String>,
        kind: &str,
        source: &str,
        outcome: Outcome,
        elapsed_ms: f64,
    ) {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.collector.push(Event {
            epoch: 0,
            time,
            key: Key {
                identity: index
                    .and_then(|index| self.identities.get(index))
                    .unwrap_or(&self.service)
                    .clone(),
                network,
                kind: kind.into(),
                source: source.into(),
            },
            outcome,
            elapsed_ms,
        });
    }
}
fn identity(upstream: &Upstream, revision: &str) -> Identity {
    let mut settings = upstream.clone();
    settings.name.clear();
    Identity {
        resolver_id: format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&settings).expect("DNS upstream serializes"))
        ),
        name: upstream.name.chars().take(128).collect(),
        protocol: format!("{:?}", upstream.kind).to_ascii_lowercase(),
        revision: revision.into(),
    }
}

// Preserve legacy bucket boundaries for historical data rather than fabricating fine-grained samples.
const LEGACY_BOUNDS: [f64; 20] = [
    1.,
    2.,
    3.,
    5.,
    8.,
    12.,
    20.,
    35.,
    60.,
    100.,
    180.,
    300.,
    500.,
    1000.,
    2000.,
    5000.,
    15000.,
    60000.,
    300000.,
    f64::MAX,
];
// Compile-time buckets: starting at 1 ms, growing by 5% per step up to 60 s, with the final bucket capturing all larger finite values.
const BOUNDS: [f64; 228] = {
    let mut bounds = [0.; 228];
    let mut index = 0;
    let mut bound = 1.;
    while index < 226 {
        bounds[index] = bound;
        bound *= 1.05;
        index += 1;
    }
    bounds[226] = 60_000.;
    bounds[227] = f64::MAX;
    bounds
};
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Stats {
    pub count: u64,
    pub answers: u64,
    pub nx_domain: u64,
    pub no_data: u64,
    pub server_errors: u64,
    pub refused: u64,
    pub timeouts: u64,
    pub transport_errors: u64,
    pub invalid_responses: u64,
    pub cancelled: u64,
    pub network_unavailable: u64,
    pub overloaded: u64,
    pub latency_count: u64,
    pub latency_bins: Vec<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fine_latency_bins: Vec<u64>,
    pub max_ms: f64,
}
impl Stats {
    pub fn record(&mut self, event: &Event) {
        self.count += 1;
        let counter = match event.outcome {
            Outcome::Answer => &mut self.answers,
            Outcome::NxDomain => &mut self.nx_domain,
            Outcome::NoData => &mut self.no_data,
            Outcome::ServerError => &mut self.server_errors,
            Outcome::Refused => &mut self.refused,
            Outcome::Timeout => &mut self.timeouts,
            Outcome::TransportError => &mut self.transport_errors,
            Outcome::InvalidResponse => &mut self.invalid_responses,
            Outcome::Cancelled => &mut self.cancelled,
            Outcome::NetworkUnavailable => &mut self.network_unavailable,
            Outcome::Overloaded => &mut self.overloaded,
        };
        *counter += 1;
        // Latency distribution includes only valid DNS responses so failure waits are not counted as resolution latency.
        if matches!(
            event.outcome,
            Outcome::Answer
                | Outcome::NxDomain
                | Outcome::NoData
                | Outcome::ServerError
                | Outcome::Refused
        ) && event.elapsed_ms.is_finite()
            && event.elapsed_ms >= 0.0
        {
            self.fine_latency_bins.resize(BOUNDS.len(), 0);
            let index = BOUNDS.partition_point(|bound| *bound < event.elapsed_ms);
            self.fine_latency_bins[index] += 1;
            self.latency_count += 1;
            self.max_ms = self.max_ms.max(event.elapsed_ms);
        }
    }
    pub fn merge(&mut self, other: &Self) {
        macro_rules! merge { ($($field:ident),*) => { $(self.$field += other.$field;)* }; }
        merge!(
            count,
            answers,
            nx_domain,
            no_data,
            server_errors,
            refused,
            timeouts,
            transport_errors,
            invalid_responses,
            cancelled,
            network_unavailable,
            overloaded,
            latency_count
        );
        for (ours, theirs) in [
            (&mut self.latency_bins, &other.latency_bins),
            (&mut self.fine_latency_bins, &other.fine_latency_bins),
        ] {
            if !theirs.is_empty() {
                ours.resize(ours.len().max(theirs.len()), 0);
                for (ours, theirs) in ours.iter_mut().zip(theirs) {
                    *ours += theirs;
                }
            }
        }
        self.max_ms = self.max_ms.max(other.max_ms);
    }
    pub fn percentile(&self, fraction: f64) -> Option<f64> {
        if self.latency_count == 0 {
            return None;
        }
        let rank = (self.latency_count as f64 * fraction).ceil().max(1.) as u64;
        let mut count = 0;
        // Merge legacy and fine histograms by their true upper bounds, preserving historical bucket precision.
        let mut bins: Vec<_> = self
            .latency_bins
            .iter()
            .zip(LEGACY_BOUNDS)
            .chain(self.fine_latency_bins.iter().zip(BOUNDS))
            .filter(|(count, _)| **count != 0)
            .collect();
        bins.sort_unstable_by(|a, b| a.1.total_cmp(&b.1));
        for (bin, bound) in bins {
            count += bin;
            if count >= rank {
                return Some(bound.min(self.max_ms));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests;
