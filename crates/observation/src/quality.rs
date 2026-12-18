//! Passive quality collection. The forwarding path only updates atomic counters and never performs disk I/O.
use crate::QualityIdentity;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const LIMIT: usize = 2048;
const BOUNDS: [u64; 32] = [
    1,
    2,
    3,
    5,
    8,
    12,
    18,
    27,
    40,
    60,
    90,
    135,
    200,
    300,
    450,
    675,
    1000,
    1500,
    2250,
    3375,
    5000,
    7500,
    11250,
    17000,
    25000,
    38000,
    57000,
    85000,
    128000,
    192000,
    288000,
    u64::MAX,
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Histogram {
    pub bins: Vec<u64>,
    pub count: u64,
    pub sum_ms: f64,
    pub max_ms: f64,
}
impl Histogram {
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    pub fn record(&mut self, ms: f64) {
        if !ms.is_finite() || ms < 0.0 {
            return;
        }
        self.bins.resize(BOUNDS.len(), 0);
        let index = BOUNDS
            .iter()
            .position(|bound| ms <= *bound as f64)
            .unwrap_or(31);
        self.bins[index] += 1;
        self.count += 1;
        self.sum_ms += ms;
        self.max_ms = self.max_ms.max(ms);
    }
    pub fn merge(&mut self, other: &Self) {
        self.bins.resize(BOUNDS.len(), 0);
        for (own, count) in self.bins.iter_mut().zip(&other.bins) {
            *own += count;
        }
        self.count += other.count;
        self.sum_ms += other.sum_ms;
        self.max_ms = self.max_ms.max(other.max_ms);
    }
    pub fn percentile(&self, fraction: f64) -> Option<f64> {
        if self.count == 0 {
            return None;
        }
        let rank = (self.count as f64 * fraction).ceil().max(1.0) as u64;
        let mut count = 0;
        for (index, bin) in self.bins.iter().enumerate() {
            count += bin;
            if count >= rank {
                return Some((BOUNDS[index] as f64).min(self.max_ms));
            }
        }
        None
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RttSamples {
    count: u64,
    sum_ms: f64,
}
impl RttSamples {
    fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn mean_ms(&self) -> Option<f64> {
        (!self.is_empty()).then(|| self.sum_ms / self.count as f64)
    }

    pub fn record(&mut self, rtt: Duration) {
        self.count += 1;
        self.sum_ms += rtt.as_secs_f64() * 1000.0;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Stats {
    pub attempts: u64,
    pub connected: u64,
    pub connect_failed: u64,
    /// Explicit remote open/target failures, not failures of the proxy transport.
    pub remote_connect_failed: u64,
    pub connect_timeouts: u64,
    pub cancelled_connect: u64,
    pub normal_closed: u64,
    pub transfer_errors: u64,
    pub cancelled: u64,
    pub unknown_closed: u64,
    pub no_downstream: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub peak_upload: u64,
    pub peak_download: u64,
    pub peak_upload_10s: u64,
    pub peak_download_10s: u64,
    pub peak_active: u64,
    pub observed_ms: u64,
    pub gaps: u64,
    pub connect: Histogram,
    pub fresh_connect: Histogram,
    pub reused_connect: Histogram,
    pub first_downstream: Histogram,
    #[serde(skip_serializing_if = "RttSamples::is_empty")]
    pub node_rtt: RttSamples,
    #[serde(default, skip_serializing_if = "Histogram::is_empty")]
    pub node_rtt_hist: Histogram,
    #[serde(default)]
    pub tx_packets: u64,
    #[serde(default)]
    pub tx_retransmits: u64,
    /// Remote S2C Carrier-window estimates; never merged into local TX.
    pub remote_rx_packets:u64,
    pub remote_rx_retransmits:u64,
    pub remote_rx_samples:u64,
    pub remote_rx_approximate_samples:u64,
    pub stages: BTreeMap<String, Histogram>,
}
impl Stats {
    pub fn merge(&mut self, other: &Self) {
        macro_rules! sum { ($($field:ident),*) => { $(self.$field += other.$field;)* }; }
        macro_rules! max { ($($field:ident),*) => { $(self.$field = self.$field.max(other.$field);)* }; }
        sum!(
            attempts,
            connected,
            connect_failed,
            remote_connect_failed,
            connect_timeouts,
            cancelled_connect,
            normal_closed,
            transfer_errors,
            cancelled,
            unknown_closed,
            no_downstream,
            upload_bytes,
            download_bytes,
            observed_ms,
            gaps,
            tx_packets,
            tx_retransmits,remote_rx_packets,remote_rx_retransmits,remote_rx_samples,remote_rx_approximate_samples
        );
        max!(
            peak_upload,
            peak_download,
            peak_upload_10s,
            peak_download_10s,
            peak_active
        );
        self.connect.merge(&other.connect);
        self.fresh_connect.merge(&other.fresh_connect);
        self.reused_connect.merge(&other.reused_connect);
        self.first_downstream.merge(&other.first_downstream);
        self.node_rtt.count += other.node_rtt.count;
        self.node_rtt.sum_ms += other.node_rtt.sum_ms;
        self.node_rtt_hist.merge(&other.node_rtt_hist);
        for (name, histogram) in &other.stages {
            self.stages
                .entry(name.clone())
                .or_default()
                .merge(histogram);
        }
    }
    pub fn is_empty(&self) -> bool {
        self.attempts
            + self.connected
            + self.connect_failed
            + self.remote_connect_failed
            + self.cancelled_connect
            + self.normal_closed
            + self.transfer_errors
            + self.cancelled
            + self.unknown_closed
            + self.upload_bytes
            + self.download_bytes
            + self.observed_ms
            + self.tx_packets
            + self.remote_rx_samples
            + self.first_downstream.count
            == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Key {
    pub identity: QualityIdentity,
    pub transport: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    pub time: u64,
    pub proxy_id: String,
    pub revision: String,
    pub transport: String,
    pub connection_id: u64,
    pub instance_id: String,
    pub core_version: String,
    pub phase: String,
    pub category: String,
}

#[derive(Default)]
struct Series {
    stats: Mutex<Stats>,
    upload: AtomicU64,
    download: AtomicU64,
    activity: Arc<crate::bandwidth::Activity>,
    peak_active: AtomicU64,
    idle_ms: AtomicU64,
    window: Mutex<VecDeque<(f64, u64, u64)>>,
}

pub struct Collector {
    series: Mutex<BTreeMap<Key, Arc<Series>>>,
    failures: Mutex<VecDeque<Failure>>,
    dropped: AtomicU64,
    registry: Arc<crate::bandwidth::Registry>,
    pub(crate) observer: Mutex<std::sync::Weak<crate::Observer>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Live {
    pub key: Key,
    pub active: u64,
    pub connecting: u64,
}

tokio::task_local! {
    static ACTIVE_REPORTER: PathReporter;
}

/// Lightweight reporting handle bound to a single proxy quality series, allowing underlying TCP/QUIC transports to report node RTT and packet-loss deltas.
#[derive(Clone)]
pub struct PathReporter(Arc<Series>);

impl PathReporter {
    pub fn record_rtt(&self, rtt: Duration) {
        if rtt.is_zero() {
            return;
        }
        let mut stats = self.0.stats.lock().unwrap();
        stats.node_rtt.record(rtt);
        stats.node_rtt_hist.record(rtt.as_secs_f64() * 1000.0);
    }

    pub fn record_remote_tcp(&self,sent:u64,retrans:u64,flags:u8){
        if sent==0{return;}
        let mut stats=self.0.stats.lock().unwrap();
        stats.remote_rx_packets=stats.remote_rx_packets.saturating_add(sent);
        stats.remote_rx_retransmits=stats.remote_rx_retransmits.saturating_add(retrans);
        stats.remote_rx_samples=stats.remote_rx_samples.saturating_add(1);
        if flags&0x0d!=0{stats.remote_rx_approximate_samples=stats.remote_rx_approximate_samples.saturating_add(1);}
    }

    pub fn record_loss(&self, sent_packets: u64, lost_packets: u64) {
        if sent_packets == 0 {
            return;
        }
        let mut stats = self.0.stats.lock().unwrap();
        stats.tx_packets = stats.tx_packets.saturating_add(sent_packets);
        stats.tx_retransmits = stats
            .tx_retransmits
            .saturating_add(lost_packets.min(sent_packets));
    }
}

/// Binds the current connection's quality reporting handle to the async task context for automatic collection by outbound transports.
pub async fn scope<T>(reporter: PathReporter, future: impl std::future::Future<Output = T>) -> T {
    ACTIVE_REPORTER.scope(reporter, future).await
}

/// Returns the quality reporting handle bound to the current async task, or `None` if unbound or not a proxied connection.
pub fn current_reporter() -> Option<PathReporter> {
    ACTIVE_REPORTER.try_with(Clone::clone).ok()
}

pub struct Tracker {
    key: Key,
    series: Arc<Series>,
    start: Instant,
    ready: Mutex<Option<Instant>>,
    downloaded: AtomicBool,
    timed_out: AtomicBool,
}
impl Tracker {
    pub fn reporter(&self) -> PathReporter {
        PathReporter(self.series.clone())
    }
    pub fn upload(&self, bytes: u64) {
        self.series.upload.fetch_add(bytes, Ordering::Relaxed);
    }
    pub fn download(&self, bytes: u64) {
        self.series.download.fetch_add(bytes, Ordering::Relaxed);
        if bytes > 0
            && !self.downloaded.load(Ordering::Relaxed)
            && !self.downloaded.swap(true, Ordering::Relaxed)
            && self.key.transport == "TCP"
            && let Some(ready) = *self.ready.lock().unwrap()
        {
            self.series
                .stats
                .lock()
                .unwrap()
                .first_downstream
                .record(ready.elapsed().as_secs_f64() * 1000.0);
        }
    }
    pub fn connected(&self, reused: bool, node_rtt: Option<Duration>) -> bool {
        let mut ready = self.ready.lock().unwrap();
        if ready.is_some() {
            return false;
        }
        *ready = Some(Instant::now());
        self.series
            .activity
            .connecting
            .fetch_sub(1, Ordering::Relaxed);
        let mut stats = self.series.stats.lock().unwrap();
        stats.connected += 1;
        let ms = self.start.elapsed().as_secs_f64() * 1000.0;
        stats.connect.record(ms);
        if let Some(rtt) = node_rtt {
            stats.node_rtt.record(rtt);
            stats.node_rtt_hist.record(rtt.as_secs_f64() * 1000.0);
        }
        if reused {
            stats.reused_connect.record(ms);
        } else {
            stats.fresh_connect.record(ms);
        }
        true
    }
    pub fn stages(&self, snapshot: &crate::timing::Snapshot) {
        let mut stats = self.series.stats.lock().unwrap();
        for stage in &snapshot.stages {
            if stage.status == "completed"
                && (stats.stages.contains_key(&stage.name) || stats.stages.len() < 32)
            {
                stats
                    .stages
                    .entry(stage.name.clone())
                    .or_default()
                    .record(stage.duration_ms);
            }
        }
    }
    pub fn timeout(&self) {
        self.timed_out.store(true, Ordering::Relaxed);
    }
    pub fn close(
        &self,
        collector: &Collector,
        instance_id: &str,
        id: u64,
        error: bool,
        cancelled: bool,
        unknown: bool,
    ) {
        self.close_with_remote_failure(collector, instance_id, id, error, cancelled, unknown, None);
    }

    /// A validated remote failure is a business/open failure, not a failure to
    /// establish the carrier. Preserve it independently in stats and history.
    pub fn close_with_remote_failure(
        &self,
        collector: &Collector,
        instance_id: &str,
        id: u64,
        error: bool,
        cancelled: bool,
        unknown: bool,
        remote_failure: Option<&str>,
    ) {
        let connected = self.ready.lock().unwrap().is_some();
        if !connected {
            self.series
                .activity
                .connecting
                .fetch_sub(1, Ordering::Relaxed);
        }
        let timeout = self.timed_out.load(Ordering::Relaxed);
        let mut stats = self.series.stats.lock().unwrap();
        if cancelled {
            if connected {
                stats.cancelled += 1;
            } else {
                stats.cancelled_connect += 1;
            }
        } else if error {
            if remote_failure.is_some() {
                stats.remote_connect_failed += 1;
            } else if connected {
                stats.transfer_errors += 1;
            } else {
                stats.connect_failed += 1;
                stats.connect_timeouts += u64::from(timeout);
            }
        } else if unknown || !connected {
            stats.unknown_closed += 1;
        } else {
            stats.normal_closed += 1;
        }
        if connected && self.key.transport == "TCP" && !self.downloaded.load(Ordering::Relaxed) {
            stats.no_downstream += 1;
        }
        drop(stats);
        self.series.activity.active.fetch_sub(1, Ordering::Relaxed);
        if error && !cancelled {
            let mut failures = collector.failures.lock().unwrap();
            if failures.len() >= 1024 {
                failures.pop_front();
                collector.dropped.fetch_add(1, Ordering::Relaxed);
            }
            failures.push_back(Failure {
                time: crate::bandwidth::now(),
                proxy_id: self.key.identity.id.clone(),
                revision: self.key.identity.revision.clone(),
                transport: self.key.transport.clone(),
                connection_id: id,
                instance_id: instance_id.into(),
                core_version: self.key.identity.core_version.clone(),
                phase: if connected && remote_failure.is_none() { "transfer" } else { "connect" }.into(),
                category: match remote_failure {
                    Some(code) => format!("remote:{code}"),
                    None if timeout && !connected => "timeout".into(),
                    None => "error".into(),
                },
            });
        }
    }
}
impl Default for Collector {
    fn default() -> Self {
        Self::with_registry(crate::bandwidth::default_registry())
    }
}

impl Collector {
    pub fn with_registry(registry: Arc<crate::bandwidth::Registry>) -> Self {
        Self {
            series: Mutex::new(BTreeMap::new()),
            failures: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            registry,
            observer: Mutex::new(std::sync::Weak::new()),
        }
    }
    pub fn registry(&self) -> &Arc<crate::bandwidth::Registry> {
        &self.registry
    }

    /// Clears collected data while retaining active `Tracker` references and connection counters.
    /// Called by the observation sampling entry point, serialized with `sample`.
    pub fn reset(&self) {
        let mut all = self.series.lock().unwrap();
        all.retain(|_, series| {
            *series.stats.lock().unwrap() = Stats::default();
            series.upload.store(0, Ordering::Relaxed);
            series.download.store(0, Ordering::Relaxed);
            series.peak_active.store(
                series.activity.active.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            series.window.lock().unwrap().clear();
            series.idle_ms.store(0, Ordering::Relaxed);
            series.activity.active.load(Ordering::Relaxed) > 0
        });
        self.failures.lock().unwrap().clear();
        self.dropped.store(0, Ordering::Relaxed);
    }

    pub fn register(&self, identity: QualityIdentity, transport: &str) -> Option<Tracker> {
        let key = Key {
            identity,
            transport: transport.into(),
        };
        let mut series = self.series.lock().unwrap();
        if !series.contains_key(&key) && series.len() >= LIMIT {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let series = series.entry(key.clone()).or_default().clone();
        let node = self.registry.node(&key.identity);
        node.attach(&series.activity);
        let active = series.activity.active.fetch_add(1, Ordering::Relaxed) + 1;
        series.activity.connecting.fetch_add(1, Ordering::Relaxed);
        node.admitted();
        series.peak_active.fetch_max(active, Ordering::Relaxed);
        series.stats.lock().unwrap().attempts += 1;
        Some(Tracker {
            key,
            series,
            start: Instant::now(),
            ready: Mutex::new(None),
            downloaded: AtomicBool::new(false),
            timed_out: AtomicBool::new(false),
        })
    }
    /// Called only by the observation sampling entry point. Intervals longer than 3 seconds are treated as observation gaps and excluded from effective observation duration.
    pub fn sample(&self, seconds: f64) -> Vec<(Key, Stats)> {
        let mut all = self.series.lock().unwrap();
        let mut result = Vec::new();
        all.retain(|key, series| {
            let upload = series.upload.swap(0, Ordering::Relaxed);
            let download = series.download.swap(0, Ordering::Relaxed);
            let active = series.activity.active.load(Ordering::Relaxed);
            let mut stats = std::mem::take(&mut *series.stats.lock().unwrap());
            stats.upload_bytes = upload;
            stats.download_bytes = download;
            stats.peak_active = series.peak_active.swap(active, Ordering::Relaxed);
            let has_activity = active > 0 || !stats.is_empty();
            if has_activity {
                series.idle_ms.store(0, Ordering::Relaxed);
            } else {
                series
                    .idle_ms
                    .fetch_add((seconds * 1000.0) as u64, Ordering::Relaxed);
            }
            if has_activity || series.idle_ms.load(Ordering::Relaxed) <= 10_000 {
                if seconds > 0.0 && seconds <= 3.0 {
                    stats.observed_ms = if has_activity {
                        (seconds * 1000.0) as u64
                    } else {
                        0
                    };
                    // Account for trailing bytes on shutdown, but exclude partial ticks shorter than a normal sample from per-second peaks.
                    if seconds >= 0.9 {
                        stats.peak_upload = (upload as f64 / seconds) as u64;
                        stats.peak_download = (download as f64 / seconds) as u64;
                    }
                    let mut window = series.window.lock().unwrap();
                    window.push_back((seconds, upload, download));
                    while window.len() > 1
                        && window.iter().map(|v| v.0).sum::<f64>() - window[0].0 >= 10.0
                    {
                        window.pop_front();
                    }
                    let duration: f64 = window.iter().map(|v| v.0).sum();
                    if duration >= 10.0 {
                        stats.peak_upload_10s =
                            (window.iter().map(|v| v.1 as f64).sum::<f64>() / duration) as u64;
                        stats.peak_download_10s =
                            (window.iter().map(|v| v.2 as f64).sum::<f64>() / duration) as u64;
                    }
                } else {
                    stats.gaps += 1;
                    series.window.lock().unwrap().clear();
                }
                result.push((key.clone(), stats));
            }
            // Retain series still referenced by active connections; finished connections have their final traffic batch drained first.
            Arc::strong_count(series) > 1 || series.idle_ms.load(Ordering::Relaxed) < 10_000
        });
        result
    }
    pub fn failures(&self) -> Vec<Failure> {
        self.failures.lock().unwrap().drain(..).collect()
    }
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    pub fn live(&self) -> Vec<Live> {
        self.series
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(key, series)| {
                let active = series.activity.active.load(Ordering::Relaxed);
                (active > 0).then(|| Live {
                    key: key.clone(),
                    active,
                    connecting: series.activity.connecting.load(Ordering::Relaxed),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identity() -> QualityIdentity {
        QualityIdentity {
            id: "a".into(),
            revision: "v1".into(),
            name: "a".into(),
            protocol: "socks5".into(),
            core_version: "test".into(),
        }
    }
    #[test]
    fn remote_tcp_samples_are_separate_and_mergeable() {
        let collector = Collector::default();
        let tracker = collector.register(identity(), "TCP").unwrap();
        let reporter = tracker.reporter();
        reporter.record_loss(100, 2);
        reporter.record_remote_tcp(200, 4, 0);
        let mut first = collector.sample(1.0).pop().unwrap().1;
        reporter.record_remote_tcp(50, 3, 1);
        first.merge(&collector.sample(1.0).pop().unwrap().1);
        assert_eq!((first.tx_packets, first.tx_retransmits), (100, 2));
        assert_eq!((first.remote_rx_packets, first.remote_rx_retransmits,
            first.remote_rx_samples, first.remote_rx_approximate_samples), (250, 7, 2, 1));
    }
    #[test]
    fn long_connection_counts_deltas_and_finishes_once_without_recounting() {
        let collector = Collector::default();
        let tracker = collector.register(identity(), "TCP").unwrap();
        tracker.connected(true, Some(Duration::from_millis(180)));
        tracker.upload(100);
        let first = collector.sample(1.0).pop().unwrap().1;
        assert_eq!(
            (first.attempts, first.connected, first.upload_bytes),
            (1, 1, 100)
        );
        assert_eq!(first.reused_connect.count, 1);
        assert_eq!(first.node_rtt.mean_ms(), Some(180.0));
        assert!(!tracker.connected(true, Some(Duration::from_millis(200))));
        tracker.upload(50);
        tracker.download(30);
        let second = collector.sample(1.0).pop().unwrap().1;
        assert_eq!(second.node_rtt.mean_ms(), None);
        assert_eq!(
            (
                second.attempts,
                second.upload_bytes,
                second.first_downstream.count
            ),
            (0, 50, 1)
        );
        tracker.close(&collector, "test", 1, false, false, false);
        drop(tracker);
        assert_eq!(collector.sample(1.0).pop().unwrap().1.normal_closed, 1);
        assert_eq!(collector.sample(1.0).pop().unwrap().1.download_bytes, 0);
        for _ in 0..10 {
            collector.sample(1.0);
        }
        assert!(collector.sample(1.0).is_empty());
    }
    #[test]
    fn timeouts_cancellation_and_observation_gaps_remain_distinct() {
        let c = Collector::default();
        let a = c.register(identity(), "TCP").unwrap();
        a.timeout();
        a.close(&c, "test", 1, true, false, false);
        let b = c.register(identity(), "TCP").unwrap();
        b.close(&c, "test", 2, false, true, false);
        let stats = c.sample(60.0).pop().unwrap().1;
        assert_eq!(
            (
                stats.connect_failed,
                stats.connect_timeouts,
                stats.cancelled_connect,
                stats.connected
            ),
            (1, 1, 1, 0)
        );
        assert_eq!((stats.observed_ms, stats.gaps), (0, 1));
        assert_eq!(c.failures().len(), 1);
    }
    #[test]
    fn percentiles_merge_distributions_instead_of_averaging_percentiles() {
        let mut a = Histogram::default();
        for _ in 0..99 {
            a.record(10.0);
        }
        let mut b = Histogram::default();
        b.record(1000.0);
        a.merge(&b);
        assert_eq!(a.count, 100);
        assert!(a.percentile(0.95).unwrap() < 20.0);
    }

    #[test]
    fn aggregate_peak_survives_short_connection_gaps() {
        let c = Collector::default();
        let a = c.register(identity(), "TCP").unwrap();
        a.connected(false, None);
        a.download(1000);
        a.close(&c, "test", 1, false, false, false);
        drop(a);
        c.sample(1.0);
        for _ in 0..8 {
            c.sample(1.0);
        }
        let b = c.register(identity(), "TCP").unwrap();
        b.connected(false, None);
        b.download(1000);
        let stats = c.sample(1.0).pop().unwrap().1;
        assert_eq!(stats.peak_download_10s, 200);
        assert_eq!(stats.peak_download, 1000);
    }

    #[test]
    fn shared_bandwidth_reuses_quality_connection_counters_and_releases_failures() {
        let collector = Collector::default();
        let mut identity = identity();
        identity.id = "quality-shared-counters".into();
        let node = crate::bandwidth::node(&identity);
        node.reserve();
        let tracker = collector.register(identity, "TCP").unwrap();
        let view = node.snapshot(crate::bandwidth::now());
        assert_eq!((view.active, view.connecting, view.pending), (1, 1, 0));
        tracker.close(&collector, "test", 1, true, false, false);
        let view = node.snapshot(crate::bandwidth::now());
        assert_eq!((view.active, view.connecting), (0, 0));
    }
}
