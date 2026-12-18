//! Single logical sampling entry point with bounded broadcast. Each subscriber acknowledges progress independently, and snapshot reads do not drain counters.
use crate::{
    bandwidth,
    quality::{Collector, Failure, Key, Stats},
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub instance: String,
    pub epoch: u64,
    pub sequence: u64,
}

/// A batch contains only statistical facts, with no traffic payload or storage handles.
#[derive(Clone)]
pub struct Batch {
    pub cursor: Cursor,
    pub time: u64,
    pub seconds: f64,
    pub reset: bool,
    pub samples: Vec<(Key, Stats)>,
    pub failures: Vec<Failure>,
    pub bandwidth: Vec<bandwidth::Record>,
}
impl Batch {
    fn weight(&self) -> usize {
        // Each series' histogram and stage map are bounded; queues cap both batch count and conservatively estimated memory usage.
        self.samples
            .iter()
            .map(|(key, stats)| {
                let identity = &key.identity;
                let strings = identity.id.len()
                    + identity.revision.len()
                    + identity.name.len()
                    + identity.protocol.len()
                    + identity.core_version.len()
                    + key.transport.len();
                let histograms = [
                    &stats.connect,
                    &stats.fresh_connect,
                    &stats.reused_connect,
                    &stats.first_downstream,
                ];
                std::mem::size_of::<(Key, Stats)>()
                    + strings
                    + histograms
                        .iter()
                        .map(|histogram| histogram.bins.len() * 8)
                        .sum::<usize>()
                    + stats
                        .stages
                        .iter()
                        .map(|(name, histogram)| name.len() + histogram.bins.len() * 8 + 128)
                        .sum::<usize>()
            })
            .sum::<usize>()
            .saturating_add(
                self.failures
                    .iter()
                    .map(|failure| {
                        2048 + failure.category.len()
                            + failure.instance_id.len()
                            + failure.proxy_id.len()
                            + failure.revision.len()
                    })
                    .sum::<usize>(),
            )
            .saturating_add(
                self.bandwidth
                    .iter()
                    .map(|record| 1024 + (record.upload.len() + record.download.len()) * 128)
                    .sum::<usize>(),
            )
            .saturating_add(256)
    }
    fn facts(&self) -> u64 {
        (self.samples.len() + self.failures.len() + self.bandwidth.len()) as u64
            + u64::from(self.reset)
    }
}

struct Queue {
    items: VecDeque<Arc<Batch>>,
    bytes: usize,
}
struct Subscriber {
    queue: Mutex<Queue>,
    capacity: usize,
    dropped: AtomicU64,
    resync: AtomicBool,
}

/// `peek` is retryable; the subscription cursor only advances on acknowledgment. Persistence acknowledgments are managed by the runtime.
pub struct Subscription(Arc<Subscriber>);
impl Subscription {
    pub fn peek(&self) -> Option<Arc<Batch>> {
        self.0.queue.lock().unwrap().items.front().cloned()
    }
    pub fn acknowledge(&self, cursor: &Cursor) -> bool {
        let mut queue = self.0.queue.lock().unwrap();
        if !queue
            .items
            .front()
            .is_some_and(|batch| &batch.cursor == cursor)
        {
            return false;
        }
        let batch = queue.items.pop_front().unwrap();
        queue.bytes = queue.bytes.saturating_sub(batch.weight());
        true
    }
    pub fn dropped(&self) -> u64 {
        self.0.dropped.load(Ordering::Relaxed)
    }
    pub fn clear_dropped(&self) {
        self.0.dropped.store(0, Ordering::Relaxed);
    }
}

/// Current state can be read repeatedly without draining metric deltas or depending on storage subscribers.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub time: u64,
    pub live: Vec<crate::quality::Live>,
    pub bandwidth: Vec<bandwidth::Snapshot>,
}

struct Sampling {
    sampled: Instant,
    epoch: u64,
    sequence: u64,
    versions: BTreeMap<(String, String), u64>,
}
pub struct Observer {
    instance: String,
    collector: Arc<Collector>,
    sampling: Mutex<Sampling>,
    subscribers: Mutex<Vec<Weak<Subscriber>>>,
}
impl Observer {
    /// Creates an isolated context so tests and embedded callers do not share the default registry.
    pub fn new(instance: String) -> Arc<Self> {
        Self::for_collector(
            instance,
            Arc::new(Collector::with_registry(Arc::new(
                bandwidth::Registry::default(),
            ))),
        )
    }
    /// Adapter for legacy session entry points: a given collector always shares one sampling clock and broadcast source.
    pub fn for_collector(instance: String, collector: Arc<Collector>) -> Arc<Self> {
        let mut slot = collector.observer.lock().unwrap();
        if let Some(observer) = slot.upgrade() {
            return observer;
        }
        let observer = Arc::new(Self {
            instance,
            collector: collector.clone(),
            sampling: Mutex::new(Sampling {
                sampled: Instant::now(),
                epoch: 0,
                sequence: 0,
                versions: BTreeMap::new(),
            }),
            subscribers: Mutex::new(Vec::new()),
        });
        *slot = Arc::downgrade(&observer);
        observer
    }
    pub fn collector(&self) -> &Arc<Collector> {
        &self.collector
    }
    pub fn snapshot(&self) -> Snapshot {
        let time = bandwidth::now();
        Snapshot {
            time,
            live: self.collector.live(),
            bandwidth: self
                .registry()
                .nodes()
                .iter()
                .map(|node| node.snapshot(time))
                .collect(),
        }
    }

    pub fn registry(&self) -> &Arc<bandwidth::Registry> {
        self.collector.registry()
    }
    pub fn epoch(&self) -> u64 {
        self.sampling.lock().unwrap().epoch
    }
    fn records(&self) -> Vec<bandwidth::Record> {
        self.registry()
            .nodes()
            .into_iter()
            .filter_map(|node| {
                let (version, record) = node.record();
                (version > 0 || !record.upload.is_empty() || !record.download.is_empty())
                    .then_some(record)
            })
            .collect()
    }

    pub fn subscribe(&self, capacity: usize) -> Subscription {
        // Serialized with publishing so late-joining storage subscribers receive current estimates without waiting for the next sample change.
        let state = self.sampling.lock().unwrap();
        let records: Vec<_> = self.records();
        let mut queue = Queue {
            items: VecDeque::new(),
            bytes: 0,
        };
        if !records.is_empty() {
            let seed = Arc::new(Batch {
                cursor: Cursor {
                    instance: self.instance.clone(),
                    epoch: state.epoch,
                    sequence: state.sequence,
                },
                time: bandwidth::now(),
                seconds: 0.0,
                reset: false,
                samples: Vec::new(),
                failures: Vec::new(),
                bandwidth: records,
            });
            queue.bytes = seed.weight();
            queue.items.push_back(seed);
        }
        let subscriber = Arc::new(Subscriber {
            queue: Mutex::new(queue),
            capacity: capacity.clamp(1, 256),
            dropped: AtomicU64::new(0),
            resync: AtomicBool::new(false),
        });
        let mut subscribers = self.subscribers.lock().unwrap();
        subscribers.retain(|subscriber| subscriber.strong_count() > 0);
        subscribers.push(Arc::downgrade(&subscriber));
        Subscription(subscriber)
    }
    pub fn tick(&self) -> Option<Arc<Batch>> {
        let mut state = self.sampling.lock().unwrap();
        if state.sampled.elapsed() < Duration::from_secs(1) {
            return None;
        }
        Some(self.sample_locked(&mut state))
    }
    pub fn flush(&self) -> Arc<Batch> {
        self.sample_locked(&mut self.sampling.lock().unwrap())
    }
    fn sample_locked(&self, state: &mut Sampling) -> Arc<Batch> {
        let seconds = state.sampled.elapsed().as_secs_f64();
        state.sampled = Instant::now();
        let time = bandwidth::now();
        let samples = self.collector.sample(seconds);
        self.publish_bandwidth(&samples, seconds, time);
        self.broadcast(
            state,
            time,
            seconds,
            false,
            samples,
            self.collector.failures(),
        )
    }
    /// Compatibility semantics for clearing quality metrics. Older batches remain queued for subscribers to reconcile by epoch.
    pub fn reset(&self) -> Cursor {
        let mut state = self.sampling.lock().unwrap();
        self.collector.reset();
        self.registry().reset();
        state.epoch += 1;
        state.sequence = 0;
        state.sampled = Instant::now();
        state.versions.clear();
        self.broadcast(
            &mut state,
            bandwidth::now(),
            0.0,
            true,
            Vec::new(),
            Vec::new(),
        )
        .cursor
        .clone()
    }
    fn broadcast(
        &self,
        state: &mut Sampling,
        time: u64,
        seconds: f64,
        reset: bool,
        samples: Vec<(Key, Stats)>,
        failures: Vec<Failure>,
    ) -> Arc<Batch> {
        let mut changed = Vec::new();
        let mut versions = BTreeMap::new();
        for node in self.registry().nodes() {
            let identity = node.identity();
            let key = (identity.id.clone(), identity.revision.clone());
            let version = node.version();
            if state.versions.get(&key) != Some(&version) {
                let (version, record) = node.record();
                versions.insert(key, version);
                if version > 0 || !record.upload.is_empty() || !record.download.is_empty() {
                    changed.push(record);
                }
            } else {
                versions.insert(key, version);
            }
        }
        state.versions = versions;
        state.sequence += 1;
        let batch = Arc::new(Batch {
            cursor: Cursor {
                instance: self.instance.clone(),
                epoch: state.epoch,
                sequence: state.sequence,
            },
            time,
            seconds,
            reset,
            samples,
            failures,
            bandwidth: changed,
        });
        let weight = batch.weight();
        self.subscribers.lock().unwrap().retain(|subscriber| {
            let Some(subscriber) = subscriber.upgrade() else {
                return false;
            };
            let mut queue = subscriber.queue.lock().unwrap();
            let recovery = if subscriber.resync.load(Ordering::Relaxed) {
                let mut recovery = (*batch).clone();
                recovery.bandwidth = self.records();
                Some(Arc::new(recovery))
            } else {
                None
            };
            let delivered = recovery.as_ref().unwrap_or(&batch);
            let weight = if recovery.is_some() {
                delivered.weight()
            } else {
                weight
            };
            if queue.items.len() >= subscriber.capacity
                || queue.bytes.saturating_add(weight) > 32 * 1024 * 1024
            {
                subscriber
                    .dropped
                    .fetch_add(batch.facts(), Ordering::Relaxed);
                subscriber.resync.store(true, Ordering::Relaxed);
            } else {
                queue.bytes += weight;
                queue.items.push_back(delivered.clone());
                subscriber.resync.store(false, Ordering::Relaxed);
            }
            true
        });
        batch
    }
    /// Combine per-transport bytes from the same sampling tick first; historical peaks are never summed.
    pub fn publish_bandwidth(&self, samples: &[(Key, Stats)], seconds: f64, time: u64) {
        let mut rates = BTreeMap::new();
        for (key, stats) in samples {
            let entry = rates
                .entry((key.identity.id.clone(), key.identity.revision.clone()))
                .or_insert_with(|| (key.identity.clone(), 0u64, 0u64));
            entry.1 = entry.1.saturating_add(stats.upload_bytes);
            entry.2 = entry.2.saturating_add(stats.download_bytes);
        }
        for (identity, _, _) in rates.values() {
            self.registry().node(identity);
        }
        for node in self.registry().nodes() {
            let identity = node.identity();
            let (_, up, down) = rates
                .get(&(identity.id.clone(), identity.revision.clone()))
                .cloned()
                .unwrap_or_else(|| (identity.clone(), 0, 0));
            node.sample(seconds, up, down, time);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identity() -> crate::QualityIdentity {
        crate::QualityIdentity {
            id: "a".into(),
            revision: "v1".into(),
            name: "a".into(),
            protocol: "socks5".into(),
            core_version: "test".into(),
        }
    }
    fn drain(subscription: &Subscription) -> Vec<Arc<Batch>> {
        let mut result = Vec::new();
        while let Some(batch) = subscription.peek() {
            assert!(subscription.acknowledge(&batch.cursor));
            result.push(batch);
        }
        result
    }
    #[test]
    fn consumers_acknowledge_independently_and_snapshots_do_not_consume_facts() {
        let observer = Observer::new("fanout".into());
        let first = observer.subscribe(8);
        let second = observer.subscribe(8);
        let tracker = observer.collector().register(identity(), "TCP").unwrap();
        tracker.connected(false, None);
        tracker.upload(100);
        assert_eq!(observer.snapshot().live[0].active, 1);
        assert_eq!(
            observer
                .registry()
                .node(&identity())
                .snapshot(bandwidth::now())
                .active,
            1
        );
        observer.flush();
        let batch = first.peek().unwrap();
        assert_eq!(batch.samples[0].1.upload_bytes, 100);
        assert!(Arc::ptr_eq(&batch, &second.peek().unwrap()));
        assert!(first.acknowledge(&batch.cursor));
        assert!(first.peek().is_none());
        assert_eq!(second.peek().unwrap().samples[0].1.upload_bytes, 100);
        tracker.upload(50);
        observer.flush();
        assert_eq!(drain(&first)[0].samples[0].1.upload_bytes, 50);
        let received = drain(&second);
        assert_eq!(
            received
                .iter()
                .map(|batch| batch.samples[0].1.upload_bytes)
                .sum::<u64>(),
            150
        );
        assert!(!second.acknowledge(&batch.cursor));
    }
    #[test]
    fn slow_consumer_is_bounded_and_recovers_latest_estimate() {
        let observer = Observer::new("lag".into());
        let slow = observer.subscribe(1);
        let fast = observer.subscribe(8);
        let tracker = observer.collector().register(identity(), "TCP").unwrap();
        tracker.upload(1);
        observer.flush();
        let node = observer.registry().node(&identity());
        node.observe(100, 200, bandwidth::Source::Speedtest, bandwidth::now());
        tracker.upload(2);
        observer.flush();
        assert!(slow.dropped() > 0);
        assert_eq!(fast.dropped(), 0);
        assert_eq!(drain(&fast).len(), 2);
        assert_eq!(drain(&slow).len(), 1);
        observer.flush();
        let recovered = drain(&slow);
        assert_eq!(recovered[0].bandwidth[0].download[0].bytes_per_second, 200);
    }
    #[test]
    fn reset_changes_epoch_without_erasing_other_subscribers_queued_facts() {
        let observer = Observer::new("reset".into());
        let subscription = observer.subscribe(8);
        let tracker = observer.collector().register(identity(), "TCP").unwrap();
        tracker.upload(100);
        observer.flush();
        let cursor = observer.reset();
        tracker.upload(7);
        observer.flush();
        let received = drain(&subscription);
        assert_eq!(received[0].samples[0].1.upload_bytes, 100);
        assert!(received[1].reset);
        assert_eq!(received[2].cursor.epoch, cursor.epoch);
        assert_eq!(received[2].samples[0].1.upload_bytes, 7);
        assert_eq!(observer.collector().live()[0].active, 1);
    }
    #[test]
    fn independent_contexts_and_late_subscribers_keep_their_own_state() {
        let first = Observer::new("one".into());
        let second = Observer::new("two".into());
        first.registry().node(&identity()).observe(
            100,
            200,
            bandwidth::Source::Speedtest,
            bandwidth::now(),
        );
        first.flush();
        let late = first.subscribe(8);
        assert_eq!(
            late.peek().unwrap().bandwidth[0].download[0].bytes_per_second,
            200
        );
        assert!(
            second
                .registry()
                .node(&identity())
                .snapshot(bandwidth::now())
                .download
                .is_none()
        );
        second.reset();
        assert!(
            first
                .registry()
                .node(&identity())
                .snapshot(bandwidth::now())
                .download
                .is_some()
        );
        let shared = Observer::for_collector("ignored".into(), first.collector().clone());
        assert!(Arc::ptr_eq(&shared, &first));
        assert!(shared.tick().is_none());
    }
}
