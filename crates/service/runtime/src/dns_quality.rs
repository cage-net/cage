//! Aggregated DNS quality storage: consumes only quality facts without storing domain names; single-threaded batched transactions and bounded queries.
use crate::observation_db::Dataset;
use dns::quality::{Collector, Event, Key, Stats};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
const PENDING: usize = 2048;
type Pending = BTreeMap<(u64, Key), Stats>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub use runtime_api::dns_quality::Query;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolverBucketSummary {
    pub time: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub timeouts: u64,
    pub p50: Option<f64>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolverBuckets {
    pub resolver_id: String,
    pub name: String,
    pub protocol: String,
    pub points: Vec<ResolverBucketSummary>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub key: Key,
    pub stats: Stats,
    pub p50: Option<f64>,
    pub p95: Option<f64>,
}
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub queries: Stats,
    pub attempts: Stats,
    pub memory_cache: u64,
    pub restored_cache: u64,
    pub upstream_queries: u64,
    pub local: u64,
    pub admission: u64,
}
impl Summary {
    fn add(&mut self, key: &Key, stats: &Stats) {
        if key.kind == "attempt" {
            self.attempts.merge(stats);
            return;
        }
        self.queries.merge(stats);
        match key.source.as_str() {
            "memoryCache" => self.memory_cache += stats.count,
            "restoredCache" => self.restored_cache += stats.count,
            "upstream" => self.upstream_queries += stats.count,
            "local" => self.local += stats.count,
            "admission" => self.admission += stats.count,
            _ => {}
        }
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Point {
    pub time: u64,
    pub summary: Summary,
    pub p50: Option<f64>,
    pub p95: Option<f64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub since: u64,
    pub until: u64,
    pub resolution_ms: u64,
    pub available_since: Option<u64>,
    pub persisted_at: Option<u64>,
    pub mode: String,
    pub storage_error: Option<String>,
    pub dropped: u64,
    pub interrupted: bool,
    pub truncated: bool,
    pub summary: Summary,
    pub rows: Vec<Row>,
    pub history: Vec<Point>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolver_buckets: Vec<ResolverBuckets>,
    /// Hit counts for the current routing rules within the query window, kept in memory only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_hits: Option<dns::quality::RuleHitCounts>,
}

enum Command {
    Query(Query, mpsc::SyncSender<Result<Snapshot, String>>),
    Reset(mpsc::SyncSender<Result<(), String>>),
    Flush(mpsc::SyncSender<()>),
    Stop,
}
pub struct Quality {
    pub collector: Arc<Collector>,
    sender: mpsc::SyncSender<Command>,
    worker: Mutex<Option<JoinHandle<()>>>,
}
impl Quality {
    pub fn start(directory: &Path) -> Self { Self::start_observed(directory, Default::default()) }
    pub(crate) fn start_observed(directory: &Path, sink: crate::events::Sink) -> Self {
        let (collector, events) = Collector::new();
        let (sender, commands) = mpsc::sync_channel(8);
        let path = directory.join(crate::observation_db::STATS);
        let worker_collector = collector.clone();
        let memory = std::env::var("CAGE_DNS_QUALITY_MODE").as_deref() == Ok("memory");
        let worker = std::thread::Builder::new()
            .name("cage-dns-quality".into())
            .spawn(move || run(path, worker_collector, events, commands, memory, sink))
            .expect("Failed to start DNS statistics thread");
        Self {
            collector,
            sender,
            worker: Mutex::new(Some(worker)),
        }
    }
    pub fn query(&self, query: Query) -> Result<Snapshot, String> {
        let (sender, reply) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Query(query, sender))
            .map_err(|_| "DNS statistics query is busy")?;
        reply
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "DNS statistics query timed out")?
    }
    pub fn reset(&self) -> Result<(), String> {
        let (sender, reply) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Reset(sender))
            .map_err(|_| "DNS statistics operation is busy")?;
        reply
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "DNS statistics reset timed out")?
    }
    pub fn flush(&self) {
        let (sender, reply) = mpsc::sync_channel(1);
        if self.sender.try_send(Command::Flush(sender)).is_ok() {
            let _ = reply.recv_timeout(Duration::from_secs(3));
        }
    }
}
impl Drop for Quality {
    fn drop(&mut self) {
        let _ = self.sender.send(Command::Stop);
        if let Some(worker) = self.worker.get_mut().unwrap().take() {
            let _ = worker.join();
        }
    }
}

struct Store {
    capacity: crate::observation_db::Capacity,
    db: Connection,
}
impl Store {
    fn open(path: &Path, memory: bool) -> Result<Self, String> {
        let db = Dataset::DnsQuality.open(path, memory)?;
        Ok(Self {
            db,
            capacity: crate::observation_db::Capacity::new(Dataset::DnsQuality),
        })
    }
    fn metadata(&self, name: &str) -> Option<String> {
        self.db
            .query_row(
                "SELECT value FROM dns_quality_metadata WHERE name=?1",
                [name],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }
    fn set_metadata(&self, name: &str, value: &str) -> Result<(), String> {
        self.db.execute("INSERT INTO dns_quality_metadata VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",params![name,value]).map(|_|()).map_err(|e|e.to_string())
    }
    fn commit(
        &mut self,
        instance: &str,
        sequence: u64,
        pending: &Pending,
        dropped: u64,
        time: u64,
    ) -> Result<(), String> {
        let pressure = self
            .capacity
            .reached(&self.db, 31 * 1024 * 1024)
            .map_err(|e| e.to_string())?;
        let transaction = self.db.transaction().map_err(|e| e.to_string())?;
        let applied: u64 = transaction
            .query_row(
                "SELECT sequence FROM dns_quality_commits WHERE instance=?1",
                [instance],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        if applied >= sequence {
            return Ok(());
        }
        let mut evicted = 0;
        if pressure {
            evicted += transaction.execute("DELETE FROM dns_buckets WHERE rowid IN (SELECT rowid FROM dns_buckets ORDER BY time,resolution LIMIT 2048)", []).map_err(|e|e.to_string())?;
        }
        for ((minute, key), stats) in pending {
            let series = serde_json::to_string(key).map_err(|e| e.to_string())?;
            transaction.execute("INSERT INTO dns_series(identity,resolver,revision,network) VALUES (?1,?2,?3,?4) ON CONFLICT(identity) DO NOTHING",params![series,key.identity.resolver_id,key.identity.revision,key.network.as_deref().unwrap_or("")]).map_err(|e| e.to_string())?;
            let series: i64 = transaction
                .query_row(
                    "SELECT id FROM dns_series WHERE identity=?1",
                    [series],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            for resolution in [MINUTE, HOUR, DAY] {
                let bucket = minute / resolution * resolution;
                let saved: Option<String> = transaction
                    .query_row(
                        "SELECT stats FROM dns_buckets WHERE resolution=?1 AND time=?2 AND series=?3",
                        params![resolution, bucket, series],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                let mut merged = saved
                    .map(|saved| serde_json::from_str::<Stats>(&saved))
                    .transpose()
                    .map_err(|e| e.to_string())?
                    .unwrap_or_default();
                merged.merge(stats);
                transaction.execute("INSERT INTO dns_buckets VALUES(?1,?2,?3,?4) ON CONFLICT(resolution,time,series) DO UPDATE SET stats=excluded.stats",params![resolution,bucket,series,serde_json::to_string(&merged).map_err(|e|e.to_string())?]).map_err(|e|e.to_string())?;
            }
        }
        for (resolution, retention) in [(MINUTE, 7 * DAY), (HOUR, 90 * DAY), (DAY, 365 * DAY)] {
            evicted += transaction
                .execute(
                    "DELETE FROM dns_buckets WHERE resolution=?1 AND time<?2",
                    params![resolution, time.saturating_sub(retention)],
                )
                .map_err(|e| e.to_string())?;
        }
        evicted += transaction.execute("DELETE FROM dns_buckets WHERE rowid IN (SELECT rowid FROM dns_buckets ORDER BY time DESC,resolution DESC LIMIT -1 OFFSET 32768)",[]).map_err(|e|e.to_string())?;
        if evicted > 0 {
            transaction
                .execute(
                    "DELETE FROM dns_series WHERE id NOT IN (SELECT series FROM dns_buckets)",
                    [],
                )
                .map_err(|e| e.to_string())?;
        }
        transaction.execute("INSERT INTO dns_quality_commits VALUES(?1,?2) ON CONFLICT(instance) DO UPDATE SET sequence=excluded.sequence",params![instance,sequence]).map_err(|e|e.to_string())?;
        transaction.execute("DELETE FROM dns_quality_commits WHERE rowid IN(SELECT rowid FROM dns_quality_commits ORDER BY rowid DESC LIMIT -1 OFFSET 128)",[]).map_err(|e|e.to_string())?;
        for (name, value) in [
            ("persistedAt", time.to_string()),
            ("dropped", dropped.to_string()),
        ] {
            transaction.execute("INSERT INTO dns_quality_metadata VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",params![name,value]).map_err(|e|e.to_string())?;
        }
        transaction.commit().map_err(|e| e.to_string())
    }
    fn trim(&self) {
        if let Ok(tx) = self.db.unchecked_transaction()
            && tx.execute("DELETE FROM dns_buckets WHERE rowid IN(SELECT rowid FROM dns_buckets ORDER BY time,resolution LIMIT 2048)", []).is_ok()
            && tx.execute("DELETE FROM dns_series WHERE id NOT IN (SELECT series FROM dns_buckets)", []).is_ok()
        {
            let _ = tx.commit();
        }
    }
    fn reset(&mut self) -> Result<(), String> {
        let transaction = self.db.transaction().map_err(|e| e.to_string())?;
        transaction.execute_batch("DELETE FROM dns_buckets; DELETE FROM dns_series; DELETE FROM dns_quality_commits; DELETE FROM dns_quality_metadata WHERE name IN('persistedAt','dropped');").map_err(|e|e.to_string())?;
        transaction.commit().map_err(|e| e.to_string())?;
        crate::storage::reclaim_sqlite_space(&self.db);
        Ok(())
    }
    fn query(&self, query: &Query, pending: &Pending, time: u64) -> Result<Snapshot, String> {
        let hours = if query.hours == 0 {
            24
        } else {
            query.hours.min(8760)
        } as u64;
        let resolution = if hours <= 6 {
            MINUTE
        } else if hours <= 24 * 90 {
            HOUR
        } else {
            DAY
        };
        let since = time.saturating_sub(hours * HOUR) / resolution * resolution;
        let until = (time / resolution + 1) * resolution;
        let matches = |key: &Key| {
            query
                .resolver_id
                .as_ref()
                .is_none_or(|id| *id == key.identity.resolver_id)
                && query
                    .revision
                    .as_ref()
                    .is_none_or(|revision| *revision == key.identity.revision)
                && query
                    .network
                    .as_ref()
                    .is_none_or(|network| key.network.as_deref().unwrap_or("") == network)
        };
        let started = Instant::now();
        self.db.progress_handler(
            1000,
            Some(move || started.elapsed() > Duration::from_millis(250)),
        );
        let result = (|| -> Result<_, String> {
            let mut statement=self.db.prepare("SELECT time,s.identity,stats FROM dns_buckets b JOIN dns_series s ON s.id=b.series WHERE resolution=?1 AND time>=?2 AND time<?3 AND (?4 IS NULL OR resolver=?4) AND (?5 IS NULL OR revision=?5) AND (?6 IS NULL OR network=?6) ORDER BY time DESC,s.identity LIMIT 8193").map_err(|e|e.to_string())?;
            let mut cursor = statement
                .query(params![
                    resolution,
                    since,
                    until,
                    query.resolver_id,
                    query.revision,
                    query.network
                ])
                .map_err(|e| e.to_string())?;
            let mut values: BTreeMap<(u64, Key), Stats> = BTreeMap::new();
            let mut truncated = false;
            let mut count = 0;
            while let Some(row) = cursor.next().map_err(|e| e.to_string())? {
                count += 1;
                if count > 8192 {
                    truncated = true;
                    break;
                }
                let time: u64 = row.get(0).map_err(|e| e.to_string())?;
                let key: Key =
                    serde_json::from_str(&row.get::<_, String>(1).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                let stats: Stats =
                    serde_json::from_str(&row.get::<_, String>(2).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                values.insert((time, key), stats);
            }
            for ((minute, key), stats) in pending {
                let time = minute / resolution * resolution;
                if time >= since && time < until && matches(key) {
                    values.entry((time, key.clone())).or_default().merge(stats);
                }
            }
            let available_since: Option<u64> = self
                .db
                .query_row(
                    "SELECT min(time) FROM dns_buckets WHERE resolution=?1",
                    [resolution],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            let mut grouped: BTreeMap<Key, Stats> = BTreeMap::new();
            let mut history: BTreeMap<u64, Summary> = BTreeMap::new();
            let mut by_resolver: BTreeMap<String, ((String, String), BTreeMap<u64, Stats>)> =
                BTreeMap::new();
            let mut summary = Summary::default();
            for ((time, key), stats) in values {
                summary.add(&key, &stats);
                history.entry(time).or_default().add(&key, &stats);
                if query.include_buckets
                    && key.kind == "attempt"
                    && !key.identity.resolver_id.is_empty()
                {
                    let entry = by_resolver
                        .entry(key.identity.resolver_id.clone())
                        .or_insert_with(|| {
                            (
                                (key.identity.name.clone(), key.identity.protocol.clone()),
                                BTreeMap::new(),
                            )
                        });
                    entry.0 = (key.identity.name.clone(), key.identity.protocol.clone());
                    entry.1.entry(time).or_default().merge(&stats);
                }
                grouped.entry(key).or_default().merge(&stats);
            }
            let mut rows: Vec<_> = grouped
                .into_iter()
                .map(|(key, stats)| Row {
                    key,
                    p50: stats.percentile(0.5),
                    p95: stats.percentile(0.95),
                    stats,
                })
                .collect();
            rows.sort_by(|a, b| {
                b.stats
                    .count
                    .cmp(&a.stats.count)
                    .then_with(|| a.key.cmp(&b.key))
            });
            if rows.len() > 256 {
                truncated = true;
                rows.truncate(256);
            }
            let history = history
                .into_iter()
                .map(|(time, summary)| Point {
                    time,
                    p50: summary.attempts.percentile(0.5),
                    p95: summary.attempts.percentile(0.95),
                    summary,
                })
                .collect();
            Ok(Snapshot {
                since,
                until,
                resolution_ms: resolution,
                available_since,
                persisted_at: self
                    .metadata("persistedAt")
                    .and_then(|value| value.parse().ok()),
                mode: String::new(),
                storage_error: None,
                dropped: 0,
                interrupted: false,
                truncated,
                summary,
                rows,
                history,
                resolver_buckets: {
                    let mut items: Vec<_> = by_resolver
                        .into_iter()
                        .filter_map(|(resolver_id, ((name, protocol), buckets))| {
                            let points: Vec<_> = buckets
                                .into_iter()
                                .filter_map(|(time, stats)| {
                                    let succeeded = stats.answers + stats.nx_domain + stats.no_data;
                                    let failed = stats.server_errors
                                        + stats.refused
                                        + stats.timeouts
                                        + stats.transport_errors
                                        + stats.invalid_responses;
                                    if succeeded + failed == 0 {
                                        return None;
                                    }
                                    Some(ResolverBucketSummary {
                                        time,
                                        succeeded,
                                        failed,
                                        timeouts: stats.timeouts,
                                        p50: stats.percentile(0.5),
                                    })
                                })
                                .collect();
                            if points.is_empty() {
                                None
                            } else {
                                let attempts: u64 = points
                                    .iter()
                                    .map(|point| point.succeeded + point.failed)
                                    .sum();
                                Some((
                                    attempts,
                                    ResolverBuckets {
                                        resolver_id,
                                        name,
                                        protocol,
                                        points,
                                    },
                                ))
                            }
                        })
                        .collect();
                    items.sort_by_key(|(attempts, _)| std::cmp::Reverse(*attempts));
                    items.truncate(256);
                    items.into_iter().map(|(_, entry)| entry).collect()
                },
                rule_hits: None,
            })
        })();
        self.db.progress_handler(0, None::<fn() -> bool>);
        result
    }
}

fn run(
    path: PathBuf,
    collector: Arc<Collector>,
    events: mpsc::Receiver<Event>,
    commands: mpsc::Receiver<Command>,
    memory: bool,
    sink: crate::events::Sink,
) {
    let mut observer = crate::events::Observer::new(sink, crate::events::Source::DnsQuality);
    let (mut store, mut problem, mode) = match Store::open(&path, memory) {
        Ok(store) => (store, None, if memory { "memory" } else { "persistent" }),
        Err(error) => {
            tracing::warn!(%error, "DNS statistics storage is unavailable");
            (
                Store::open(&path, true).expect("Failed to open in-memory DNS statistics"),
                Some(error),
                "memory",
            )
        }
    };
    let mut interrupted = store.metadata("clean").as_deref() == Some("false");
    let _ = store.set_metadata("clean", "false");
    let mut base_dropped = store
        .metadata("dropped")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or_default();
    let mut last_saved_dropped = base_dropped;
    let mut drop_origin = 0;
    let mut epoch = collector.epoch();
    let mut pending = Pending::new();
    let instance = session::instance_id();
    let mut sequence = 1;
    let mut last = Instant::now();
    loop {
        for event in events.try_iter().take(2048) {
            if event.epoch != epoch {
                continue;
            }
            let key = (event.time / MINUTE * MINUTE, event.key.clone());
            if pending.len() >= PENDING && !pending.contains_key(&key) {
                collector.discard(1);
                continue;
            }
            pending.entry(key).or_default().record(&event);
        }
        observer.update(problem.is_some(), collector.dropped().saturating_sub(drop_origin));
        let mut stop = false;
        let mut flush = None;
        match commands.recv_timeout(Duration::from_millis(100)) {
            Ok(Command::Query(query, reply)) => {
                let result = store.query(&query, &pending, now()).map(|mut snapshot| {
                    snapshot.mode = mode.into();
                    snapshot.storage_error = problem.clone();
                    snapshot.interrupted = interrupted;
                    snapshot.dropped =
                        base_dropped + collector.dropped().saturating_sub(drop_origin);
                    snapshot.rule_hits = Some(collector.rule_hits(snapshot.since));
                    snapshot
                });
                let _ = reply.send(result);
            }
            Ok(Command::Reset(reply)) => {
                let result = if problem.is_some() && mode == "memory" && !memory {
                    Err("Storage error: unable to confirm saved DNS statistics were cleared".into())
                } else {
                    store.reset()
                };
                if result.is_ok() {
                    pending.clear();
                    collector.clear_rule_hits();
                    interrupted = false;
                    epoch = collector.reset_epoch();
                    base_dropped = 0;
                    last_saved_dropped = 0;
                    drop_origin = collector.dropped();
                    sequence = 1;
                    problem = None;
                }
                let _ = reply.send(result);
            }
            Ok(Command::Flush(reply)) => flush = Some(reply),
            Ok(Command::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => stop = true,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if last.elapsed() >= Duration::from_secs(5) || flush.is_some() || stop {
            // Include events generated while the control request was in flight in the final commit.
            for event in events.try_iter().take(2048) {
                if event.epoch != epoch {
                    continue;
                }
                let key = (event.time / MINUTE * MINUTE, event.key.clone());
                if pending.len() >= PENDING && !pending.contains_key(&key) {
                    collector.discard(1);
                } else {
                    pending.entry(key).or_default().record(&event);
                }
            }
            let dropped = base_dropped + collector.dropped().saturating_sub(drop_origin);
            if !pending.is_empty() || dropped != last_saved_dropped || problem.is_some() || stop {
                match store.commit(&instance, sequence, &pending, dropped, now()) {
                    Ok(()) => {
                        pending.clear();
                        last_saved_dropped = dropped;
                        sequence += 1;
                        if mode == "persistent" || memory {
                            problem = None;
                        }
                    }
                    Err(error) => {
                        store.trim();
                        problem = Some(error);
                    }
                }
            }
            last = Instant::now();
            if let Some(reply) = flush {
                let _ = reply.send(());
            }
            observer.update(problem.is_some(), collector.dropped().saturating_sub(drop_origin));
            if stop {
                if pending.is_empty() && problem.is_none() {
                    let _ = store.set_metadata("clean", "true");
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests;
