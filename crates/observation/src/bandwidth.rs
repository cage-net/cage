//! Shared bandwidth estimation and lightweight load snapshots. Raw traffic is sampled once by the quality collector; the forwarding path never accesses storage.
use crate::QualityIdentity;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, LazyLock, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
const HOUR_MS: u64 = 60 * 60 * 1000;
const LIMIT: usize = 2048;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Owned by the quality collector and held via weak references by estimators to share connection counters.
#[derive(Debug, Default)]
pub struct Activity {
    pub active: AtomicU64,
    pub connecting: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Source {
    Passive,
    Speedtest,
    History,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub bytes_per_second: u64,
    pub observed_at: u64,
    pub samples: u64,
    pub source: Source,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Estimate {
    #[serde(flatten)]
    pub sample: Sample,
    pub confident: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub identity: QualityIdentity,
    pub upload: Vec<Sample>,
    pub download: Vec<Sample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub identity: QualityIdentity,
    pub upload: Option<Estimate>,
    pub download: Option<Estimate>,
    pub upload_speed: u64,
    pub download_speed: u64,
    /// Includes connections still being established; do not add `connecting` again.
    pub active: u64,
    pub connecting: u64,
    pub pending: u64,
}

#[derive(Debug, Default)]
struct State {
    upload: Vec<Sample>,
    download: Vec<Sample>,
    window: VecDeque<(f64, u64, u64)>,
    upload_speed: f64,
    download_speed: f64,
    sampled_at: u64,
    reservations: VecDeque<Instant>,
}

#[derive(Debug)]
pub struct Node {
    identity: QualityIdentity,
    state: Mutex<State>,
    activity: Mutex<Vec<Weak<Activity>>>,
    version: AtomicU64,
}

fn fresh(sample: &Sample, time: u64) -> bool {
    sample.bytes_per_second > 0
        && sample.observed_at <= time
        && time - sample.observed_at <= MAX_AGE_MS
}

fn insert(samples: &mut Vec<Sample>, sample: Sample, time: u64) {
    // Backfilling older history must not prune newer speed-test samples using an older timestamp.
    let time = time.max(
        samples
            .iter()
            .map(|sample| sample.observed_at)
            .max()
            .unwrap_or(time),
    );
    samples.retain(|item| fresh(item, time));
    if !fresh(&sample, time) {
        return;
    }
    if let Some(old) = samples.iter_mut().find(|old| {
        old.source == sample.source && old.observed_at / HOUR_MS == sample.observed_at / HOUR_MS
    }) {
        let count = old.samples.saturating_add(sample.samples);
        if sample.bytes_per_second >= old.bytes_per_second {
            *old = sample;
        }
        old.samples = count;
    } else {
        samples.push(sample);
    }
    // Keep at most one peak value per hour per source to bound memory usage.
    samples.sort_by_key(|sample| sample.observed_at);
    if samples.len() > 78 {
        samples.drain(..samples.len() - 78);
    }
}

fn estimate(samples: &[Sample], time: u64) -> Option<Estimate> {
    let recent = samples
        .iter()
        .filter(|sample| fresh(sample, time) && time - sample.observed_at <= HOUR_MS)
        .max_by_key(|sample| (sample.bytes_per_second, sample.observed_at));
    let sample = recent
        .or_else(|| {
            samples
                .iter()
                .filter(|sample| fresh(sample, time))
                .max_by_key(|sample| (sample.bytes_per_second, sample.observed_at))
        })?
        .clone();
    let count: u64 = samples
        .iter()
        .filter(|item| {
            fresh(item, time)
                && time - item.observed_at <= HOUR_MS
                && item.source != Source::History
        })
        .map(|item| item.samples)
        .sum();
    let confident =
        time - sample.observed_at <= HOUR_MS && (sample.source == Source::Speedtest || count >= 3);
    Some(Estimate { sample, confident })
}

impl Node {
    pub fn identity(&self) -> &QualityIdentity {
        &self.identity
    }

    pub fn attach(&self, activity: &Arc<Activity>) {
        let weak = Arc::downgrade(activity);
        let mut items = self.activity.lock().unwrap();
        items.retain(|item| item.strong_count() > 0);
        if !items.iter().any(|item| item.ptr_eq(&weak)) {
            items.push(weak);
        }
    }

    /// Short-lived reservation between routing decision and connection registration; abandoned reservations expire automatically after 1 second.
    pub fn reserve(&self) {
        let mut state = self.state.lock().unwrap();
        prune_reservations(&mut state);
        if state.reservations.len() < 65536 {
            state.reservations.push_back(Instant::now());
        }
    }

    pub fn admitted(&self) {
        let mut state = self.state.lock().unwrap();
        prune_reservations(&mut state);
        state.reservations.pop_front();
    }

    pub fn observe(&self, upload: u64, download: u64, source: Source, time: u64) {
        if upload == 0 && download == 0 {
            return;
        }
        let mut state = self.state.lock().unwrap();
        insert(
            &mut state.upload,
            Sample {
                bytes_per_second: upload,
                observed_at: time,
                samples: 1,
                source,
            },
            time,
        );
        insert(
            &mut state.download,
            Sample {
                bytes_per_second: download,
                observed_at: time,
                samples: 1,
                source,
            },
            time,
        );
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    /// Feed combined TCP and UDP bytes from the same sampling tick to avoid summing historical peaks from different times.
    pub fn sample(&self, seconds: f64, upload: u64, download: u64, time: u64) {
        let mut state = self.state.lock().unwrap();
        if !seconds.is_finite() || seconds <= 0.0 || seconds > 3.0 {
            state.window.clear();
            state.upload_speed = 0.0;
            state.download_speed = 0.0;
            state.sampled_at = time;
            return;
        }
        let alpha = seconds / (5.0 + seconds);
        state.upload_speed += alpha * (upload as f64 / seconds - state.upload_speed);
        state.download_speed += alpha * (download as f64 / seconds - state.download_speed);
        state.sampled_at = time;
        state.window.push_back((seconds, upload, download));
        let duration: f64 = state.window.iter().map(|point| point.0).sum();
        if duration >= 10.0 {
            let up =
                (state.window.iter().map(|point| point.1 as f64).sum::<f64>() / duration) as u64;
            let down =
                (state.window.iter().map(|point| point.2 as f64).sum::<f64>() / duration) as u64;
            state.window.clear();
            insert(
                &mut state.upload,
                Sample {
                    bytes_per_second: up,
                    observed_at: time,
                    samples: 1,
                    source: Source::Passive,
                },
                time,
            );
            insert(
                &mut state.download,
                Sample {
                    bytes_per_second: down,
                    observed_at: time,
                    samples: 1,
                    source: Source::Passive,
                },
                time,
            );
            if up > 0 || down > 0 {
                self.version.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn snapshot(&self, time: u64) -> Snapshot {
        let (active, connecting) = self
            .activity
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .fold((0, 0), |(active, connecting), item| {
                (
                    active + item.active.load(Ordering::Relaxed),
                    connecting + item.connecting.load(Ordering::Relaxed),
                )
            });
        let mut state = self.state.lock().unwrap();
        prune_reservations(&mut state);
        let recent = time.saturating_sub(state.sampled_at) <= 3000;
        Snapshot {
            identity: self.identity.clone(),
            upload: estimate(&state.upload, time),
            download: estimate(&state.download, time),
            upload_speed: if recent { state.upload_speed as u64 } else { 0 },
            download_speed: if recent {
                state.download_speed as u64
            } else {
                0
            },
            active,
            connecting,
            pending: state.reservations.len() as u64,
        }
    }

    /// Version tracks in-memory observation state; persistence progress is maintained independently by subscribers.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    pub fn record(&self) -> (u64, Record) {
        let state = self.state.lock().unwrap();
        (
            self.version(),
            Record {
                identity: self.identity.clone(),
                upload: state.upload.clone(),
                download: state.download.clone(),
            },
        )
    }

    pub fn restore(&self, record: Record, time: u64) {
        let mut state = self.state.lock().unwrap();
        fn merge_restored(samples: &mut Vec<Sample>, sample: Sample, time: u64) {
            if !fresh(&sample, time) {
                return;
            }
            if let Some(old) = samples.iter_mut().find(|old| {
                old.source == sample.source
                    && old.observed_at / HOUR_MS == sample.observed_at / HOUR_MS
            }) {
                let count = old.samples.max(sample.samples);
                if (sample.bytes_per_second, sample.observed_at)
                    > (old.bytes_per_second, old.observed_at)
                {
                    *old = sample;
                }
                old.samples = count;
            } else {
                insert(samples, sample, time);
            }
        }
        for sample in record.upload {
            merge_restored(&mut state.upload, sample, time);
        }
        for sample in record.download {
            merge_restored(&mut state.download, sample, time);
        }
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    pub fn reset(&self) {
        *self.state.lock().unwrap() = State::default();
        self.version.fetch_add(1, Ordering::Relaxed);
    }
}

fn prune_reservations(state: &mut State) {
    while state
        .reservations
        .front()
        .is_some_and(|time| time.elapsed() >= Duration::from_secs(1))
    {
        state.reservations.pop_front();
    }
}

/// Each runtime context can hold an isolated registry; the default instance exists only for legacy entry points.
#[derive(Debug, Default)]
pub struct Registry(Mutex<BTreeMap<(String, String), Arc<Node>>>);
impl Registry {
    pub fn node(&self, identity: &QualityIdentity) -> Arc<Node> {
        let mut nodes = self.0.lock().unwrap();
        let key = (identity.id.clone(), identity.revision.clone());
        if let Some(node) = nodes.get(&key) {
            return node.clone();
        }
        if nodes.len() >= LIMIT {
            nodes.retain(|_, node| Arc::strong_count(node) > 1 || node.snapshot(now()).active > 0);
        }
        let node = Arc::new(Node {
            identity: identity.clone(),
            state: Mutex::new(State::default()),
            activity: Mutex::new(Vec::new()),
            version: AtomicU64::new(0),
        });
        if nodes.len() < LIMIT {
            nodes.insert(key, node.clone());
        }
        node
    }
    pub fn nodes(&self) -> Vec<Arc<Node>> {
        self.0.lock().unwrap().values().cloned().collect()
    }
    pub fn reset(&self) {
        for node in self.nodes() {
            node.reset();
        }
    }
}
static DEFAULT: LazyLock<Arc<Registry>> = LazyLock::new(|| Arc::new(Registry::default()));
pub fn default_registry() -> Arc<Registry> {
    DEFAULT.clone()
}
pub fn node(identity: &QualityIdentity) -> Arc<Node> {
    DEFAULT.node(identity)
}
pub fn nodes() -> Vec<Arc<Node>> {
    DEFAULT.nodes()
}
pub fn reset() {
    DEFAULT.reset();
}

/// DNS query accounting is decoupled from connection-pool lifetime; reused connections are still counted per request.
pub struct RequestGuard(Arc<Activity>);
impl RequestGuard {
    pub fn new(node: &Node, activity: Arc<Activity>) -> Self {
        node.attach(&activity);
        activity.active.fetch_add(1, Ordering::Relaxed);
        node.admitted();
        Self(activity)
    }
}
impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn local() -> Node {
        Node {
            identity: QualityIdentity {
                id: "bandwidth-test".into(),
                revision: "v1".into(),
                name: "test".into(),
                protocol: "socks5".into(),
                core_version: "test".into(),
            },
            state: Mutex::new(State::default()),
            activity: Mutex::new(Vec::new()),
            version: AtomicU64::new(0),
        }
    }

    #[test]
    fn sustained_samples_learn_without_idle_lowering_capacity_and_expire() {
        let node = local();
        let time = 1_000_000;
        for second in 1..=30 {
            node.sample(1.0, 100, 1000, time + second * 1000);
        }
        let view = node.snapshot(time + 30_000);
        assert_eq!(view.upload.unwrap().sample.bytes_per_second, 100);
        assert!(view.download.as_ref().unwrap().confident);
        assert_eq!(view.download.unwrap().sample.bytes_per_second, 1000);
        for second in 31..=60 {
            node.sample(1.0, 0, 0, time + second * 1000);
        }
        assert_eq!(
            node.snapshot(time + 60_000)
                .download
                .unwrap()
                .sample
                .bytes_per_second,
            1000
        );
        assert!(
            !node
                .snapshot(time + 30_000 + HOUR_MS + 1)
                .download
                .unwrap()
                .confident
        );
        assert!(
            node.snapshot(time + 30_000 + MAX_AGE_MS + 1)
                .download
                .is_none()
        );
        assert_eq!(node.snapshot(time + 70_000).download_speed, 0);
    }

    #[test]
    fn gaps_never_become_sustained_samples_and_directions_are_independent() {
        let node = local();
        for second in 1..=9 {
            node.sample(1.0, 0, 1000, second * 1000);
        }
        node.sample(4.0, 0, 100_000, 13_000);
        node.sample(1.0, 0, 1000, 14_000);
        assert!(node.snapshot(14_000).download.is_none());
        node.observe(0, 2000, Source::Speedtest, 15_000);
        assert!(node.snapshot(15_000).download.unwrap().confident);
        assert!(node.snapshot(15_000).upload.is_none());
    }

    #[test]
    fn history_is_conservative_and_serialization_preserves_measured_source() {
        let node = local();
        node.observe(1000, 2000, Source::History, 10_000);
        assert!(!node.snapshot(10_000).download.unwrap().confident);
        node.observe(2000, 3000, Source::Speedtest, 11_000);
        node.observe(1000, 2000, Source::History, 10_000);
        assert_eq!(
            node.snapshot(11_000)
                .download
                .unwrap()
                .sample
                .bytes_per_second,
            3000
        );
        let (version, record) = node.record();
        let record: Record =
            serde_json::from_str(&serde_json::to_string(&record).unwrap()).unwrap();
        let restored = local();
        restored.restore(record, 12_000);
        let estimate = restored.snapshot(12_000).download.unwrap();
        assert_eq!(estimate.sample.source, Source::Speedtest);
        assert_eq!(estimate.sample.bytes_per_second, 3000);
        assert!(estimate.confident);
        assert_eq!(node.version(), version);
        node.observe(2000, 4000, Source::Speedtest, 12_000);
        assert!(node.version() > version);
    }

    #[test]
    fn live_counters_are_shared_and_dns_request_guard_releases_on_drop() {
        let node = local();
        let activity = Arc::new(Activity::default());
        node.attach(&activity);
        node.attach(&activity);
        activity.active.store(3, Ordering::Relaxed);
        activity.connecting.store(1, Ordering::Relaxed);
        node.reserve();
        assert_eq!(node.snapshot(now()).pending, 1);
        node.admitted();
        assert_eq!(node.snapshot(now()).active, 3);
        assert_eq!(node.snapshot(now()).connecting, 1);
        let request = RequestGuard::new(&node, Arc::new(Activity::default()));
        assert_eq!(node.snapshot(now()).active, 4);
        drop(request);
        assert_eq!(node.snapshot(now()).active, 3);
        // Abandoned reservations must not permanently occupy capacity.
        node.state
            .lock()
            .unwrap()
            .reservations
            .push_back(Instant::now() - Duration::from_secs(2));
        assert_eq!(node.snapshot(now()).pending, 0);
        node.reset();
        assert_eq!(node.snapshot(now()).active, 3);
    }

    #[test]
    fn hourly_compaction_bounds_samples_and_ignores_future_records() {
        let node = local();
        for index in 0..1000 {
            node.observe(1, 1000, Source::Passive, 1000 + index * 1000);
        }
        assert!(node.record().1.download.len() <= 2);
        let record = Record {
            identity: node.identity.clone(),
            upload: vec![],
            download: vec![Sample {
                bytes_per_second: 9999,
                observed_at: 10_000_000,
                samples: 9,
                source: Source::Speedtest,
            }],
        };
        let clean = local();
        clean.restore(record, 100);
        assert!(clean.snapshot(100).download.is_none());
    }
}
