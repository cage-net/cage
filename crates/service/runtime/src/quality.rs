//! The runtime independently subscribes to observation batches and handles transactional commits, retention policies, and queries. The database thread does not drive sampling.
use crate::observation_db::Dataset;
use observation::{
    Cursor, Subscription,
    quality::{Collector, Failure, Key, Live, Stats},
};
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
const HOUR: u64 = MINUTE * 60;
const DAY: u64 = HOUR * 24;
const MAX_PENDING: usize = 8192;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub use runtime_api::quality::Query;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub key: Key,
    pub stats: Stats,
    pub connect_p50: Option<f64>,
    pub connect_p95: Option<f64>,
    pub fresh_connect_p50: Option<f64>,
    pub reused_connect_p50: Option<f64>,
    pub first_downstream_p50: Option<f64>,
    pub first_downstream_p95: Option<f64>,
    pub node_rtt_p50: Option<f64>,
    pub node_rtt_p95: Option<f64>,
}
impl Row {
    fn new(key: Key, stats: Stats) -> Self {
        Self {
            key,
            connect_p50: stats.connect.percentile(0.5),
            connect_p95: stats.connect.percentile(0.95),
            fresh_connect_p50: stats.fresh_connect.percentile(0.5),
            reused_connect_p50: stats.reused_connect.percentile(0.5),
            first_downstream_p50: stats.first_downstream.percentile(0.5),
            first_downstream_p95: stats.first_downstream.percentile(0.95),
            node_rtt_p50: stats
                .node_rtt_hist
                .percentile(0.5)
                .or_else(|| stats.node_rtt.mean_ms()),
            node_rtt_p95: stats.node_rtt_hist.percentile(0.95),
            stats,
        }
    }
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Point {
    pub time: u64,
    pub stats: Stats,
    pub connect_p50: Option<f64>,
    pub connect_p95: Option<f64>,
    pub node_rtt_p50: Option<f64>,
    pub node_rtt_p95: Option<f64>,
}

/// Statistics segment for a selected proxy under a single configuration revision and core version.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Segment {
    pub since: u64,
    pub until: u64,
    pub revision: String,
    pub core_version: String,
    pub stats: Stats,
    pub connect_p50: Option<f64>,
    pub connect_p95: Option<f64>,
    pub node_rtt_p50: Option<f64>,
    pub node_rtt_p95: Option<f64>,
}

/// Lightweight quality summary for a single proxy within a single time bucket.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketSummary {
    pub time: u64,
    pub connected: u64,
    pub connect_failed: u64,
    pub connect_timeouts: u64,
    pub transfer_errors: u64,
    pub connect_p50: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_rtt_mean_ms: Option<f64>,
    pub gaps: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyBuckets {
    pub proxy_id: String,
    pub points: Vec<BucketSummary>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub current: Vec<outbound::QualityIdentity>,
    pub live: Vec<Live>,
    pub bandwidth: Vec<outbound::bandwidth::Snapshot>,
    pub since: u64,
    pub until: u64,
    pub resolution_ms: u64,
    pub persisted_at: Option<u64>,
    pub mode: String,
    pub storage_error: Option<String>,
    pub dropped: u64,
    pub interrupted: bool,
    pub available_since: u64,
    pub truncated: bool,
    pub rows: Vec<Row>,
    pub totals: Vec<Row>,
    pub history: Vec<Point>,
    pub segments: Vec<Segment>,
    pub failures: Vec<Failure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_buckets: Vec<ProxyBuckets>,
}

enum Command {
    Reset(mpsc::SyncSender<Result<(), String>>),
    Query(Query, mpsc::SyncSender<Result<Snapshot, String>>),
    Flush(mpsc::SyncSender<()>),
    Stop,
}
pub struct Quality {
    sender: mpsc::SyncSender<Command>,
    worker: Mutex<Option<JoinHandle<()>>>,
    _sampling: crate::observation_driver::Driver,
}
impl Quality {
    pub fn reset(&self) -> Result<(), String> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Reset(sender))
            .map_err(|_| "Statistics operation is busy".to_owned())?;
        receiver
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| "Statistics reset timed out".to_owned())?
    }

    pub fn start(directory: &Path, collector: Arc<Collector>) -> Self {
        Self::start_observed(directory, collector, Default::default())
    }
    pub(crate) fn start_observed(directory: &Path, collector: Arc<Collector>, sink: crate::events::Sink) -> Self {
        let (sender, receiver) = mpsc::sync_channel(8);
        let path = directory.join(crate::observation_db::STATS);
        let memory = std::env::var("CAGE_QUALITY_MODE").as_deref() == Ok("memory");
        let budget = Dataset::Quality.budget_mib();
        let source = observation::Observer::for_collector(session::instance_id(), collector);
        let subscription = source.subscribe(32);
        let sampling = crate::observation_driver::Driver::start(source.clone());
        let driver = sampling.handle.clone();
        let worker = std::thread::Builder::new()
            .name("cage-quality".into())
            .spawn(move || {
                run(
                    path,
                    source,
                    subscription,
                    driver,
                    receiver,
                    memory,
                    budget,
                    sink,
                )
            })
            .expect("Failed to start statistics thread");
        Self {
            sender,
            worker: Mutex::new(Some(worker)),
            _sampling: sampling,
        }
    }
    pub fn query(&self, query: Query) -> Result<Snapshot, String> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Query(query, sender))
            .map_err(|_| "Statistics query is busy".to_owned())?;
        receiver
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| "Statistics query timed out".to_owned())?
    }
    pub fn flush(&self) {
        let (sender, receiver) = mpsc::sync_channel(1);
        if self.sender.send(Command::Flush(sender)).is_ok() {
            let _ = receiver.recv_timeout(Duration::from_secs(10));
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

fn intern(db: &Connection, insert: &str, select: &str, value: &str) -> Result<i64, String> {
    let known = db
        .prepare_cached(select)
        .and_then(|mut stmt| stmt.query_row([value], |r| r.get(0)).optional())
        .map_err(|e| e.to_string())?;
    if let Some(id) = known {
        return Ok(id);
    }
    db.prepare_cached(insert)
        .and_then(|mut stmt| stmt.query_row([value], |r| r.get(0)))
        .map_err(|e| e.to_string())
}

fn collect_identities(db: &Connection) -> Result<(), String> {
    db.execute("DELETE FROM proxy_identities WHERE id NOT IN (SELECT identity FROM proxy_buckets UNION ALL SELECT identity FROM proxy_totals)", [])
        .map(|_| ()).map_err(|e| e.to_string())
}

fn series(key: &Key) -> String {
    serde_json::to_string(&(
        &key.identity.id,
        &key.identity.revision,
        &key.identity.core_version,
        &key.transport,
    ))
    .unwrap()
}
type Pending = BTreeMap<(u64, String), (Key, Stats)>;

/// Evicts the oldest fine-grained buckets first when approaching the budget; cumulative totals are kept independently.
fn trim(
    db: &Connection,
    budget: u32,
    capacity: &mut crate::observation_db::Capacity,
) -> Result<(), String> {
    let target = budget as u64 * 1024 * 1024 * 7 / 10;
    if !capacity
        .reached(db, target * 8 / 7)
        .map_err(|e| e.to_string())?
    {
        return Ok(());
    }
    for resolution in [MINUTE, HOUR, DAY] {
        for _ in 0..32 {
            if !capacity.reached(db, target).map_err(|e| e.to_string())? {
                return Ok(());
            }
            let cutoff: Option<u64> = db.query_row("SELECT max(time) FROM (SELECT time FROM proxy_buckets WHERE resolution=?1 AND time<?2 ORDER BY time LIMIT 256)",params![resolution,now().saturating_sub(2*MINUTE)],|r|r.get(0)).map_err(|e|e.to_string())?;
            let Some(cutoff) = cutoff else {
                break;
            };
            let tx = db.unchecked_transaction().map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM proxy_buckets WHERE resolution=?1 AND time<=?2",
                params![resolution, cutoff],
            )
            .map_err(|e| e.to_string())?;
            tx.execute("INSERT INTO proxy_metadata VALUES (?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",params![format!("pruned-{resolution}"),(cutoff+resolution).to_string()]).map_err(|e|e.to_string())?;
            collect_identities(&tx)?;
            tx.commit().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn write(
    db: &mut Connection,
    pending: &Pending,
    failures: &[Failure],
    instance: &str,
    sequence: u64,
    time: u64,
) -> Result<(), String> {
    let tx = db.transaction().map_err(|e| e.to_string())?;
    let previous: Option<u64> = tx
        .query_row(
            "SELECT sequence FROM proxy_commits WHERE instance=?1",
            [instance],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if previous.is_some_and(|previous| previous >= sequence) {
        return Ok(());
    }
    // Maintain all resolutions simultaneously. Queries read one resolution; cumulative totals are stored separately.
    for ((minute, series), (key, stats)) in pending {
        let identity = serde_json::to_string(key).unwrap();
        let series = intern(
            &tx,
            "INSERT INTO proxy_series(series) VALUES (?) RETURNING id",
            "SELECT id FROM proxy_series WHERE series=?",
            series,
        )?;
        let identity = intern(
            &tx,
            "INSERT INTO proxy_identities(identity) VALUES (?) RETURNING id",
            "SELECT id FROM proxy_identities WHERE identity=?",
            &identity,
        )?;
        for resolution in [MINUTE, HOUR, DAY] {
            let bucket = minute / resolution * resolution;
            let old: Option<String> = tx
                .query_row(
                    "SELECT stats FROM proxy_buckets WHERE resolution=?1 AND time=?2 AND series=?3",
                    params![resolution, bucket, series],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            let mut merged: Stats = old
                .map(|value| serde_json::from_str(&value))
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            merged.merge(stats);
            tx.execute("INSERT INTO proxy_buckets VALUES (?1,?2,?3,?4,?5) ON CONFLICT(resolution,time,series) DO UPDATE SET identity=excluded.identity,stats=excluded.stats", params![resolution,bucket,series,identity,serde_json::to_string(&merged).unwrap()]).map_err(|e| e.to_string())?;
        }
        let old: Option<String> = tx
            .query_row(
                "SELECT stats FROM proxy_totals WHERE series=?1",
                [series],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let mut merged: Stats = old
            .map(|value| serde_json::from_str(&value))
            .transpose()
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        merged.merge(stats);
        tx.execute("INSERT INTO proxy_totals VALUES (?1,?2,?3) ON CONFLICT(series) DO UPDATE SET identity=excluded.identity,stats=excluded.stats", params![series,identity,serde_json::to_string(&merged).unwrap()]).map_err(|e| e.to_string())?;
    }
    for failure in failures {
        tx.execute(
            "INSERT INTO proxy_failures(time,detail) VALUES (?1,?2)",
            params![failure.time, serde_json::to_string(failure).unwrap()],
        )
        .map_err(|e| e.to_string())?;
    }
    let mut expired = 0;
    for (resolution, retention) in [(MINUTE, 7 * DAY), (HOUR, 90 * DAY), (DAY, 365 * DAY)] {
        expired += tx
            .execute(
                "DELETE FROM proxy_buckets WHERE resolution=?1 AND time<?2",
                params![resolution, time.saturating_sub(retention)],
            )
            .map_err(|e| e.to_string())?;
    }
    if expired > 0 {
        collect_identities(&tx)?;
    }
    tx.execute("DELETE FROM proxy_failures WHERE time<?1 OR id NOT IN (SELECT id FROM proxy_failures ORDER BY id DESC LIMIT 10000)", [time.saturating_sub(7*DAY)]).map_err(|e| e.to_string())?;
    tx.execute(
        "DELETE FROM proxy_commits WHERE time<?1",
        [time.saturating_sub(DAY)],
    )
    .map_err(|e| e.to_string())?;
    tx.execute("INSERT INTO proxy_commits VALUES (?1,?2,?3) ON CONFLICT(instance) DO UPDATE SET sequence=excluded.sequence,time=excluded.time", params![instance,sequence,time]).map_err(|e| e.to_string())?;
    tx.execute("INSERT INTO proxy_metadata VALUES ('persistedAt',?1) ON CONFLICT(name) DO UPDATE SET value=excluded.value", [time.to_string()]).map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())
}

fn matches(query: &Query, key: &Key) -> bool {
    query
        .proxy_id
        .as_ref()
        .is_none_or(|id| id == &key.identity.id)
        && query
            .transport
            .as_ref()
            .is_none_or(|transport| transport == &key.transport)
}

/// Aggregates display rows by proxy and transport so config edits and core upgrades do not split totals.
fn group(key: &Key) -> String {
    serde_json::to_string(&(&key.identity.id, &key.transport)).unwrap()
}

fn read(
    db: &Connection,
    query: &Query,
    pending: &Pending,
    pending_failures: &[Failure],
    memory: bool,
    error: Option<String>,
    dropped: u64,
) -> Result<Snapshot, String> {
    let until = now();
    let hours = if query.hours == 0 { 24 } else { query.hours }.clamp(1, 365 * 24);
    let resolution = if hours <= 6 {
        MINUTE
    } else if hours <= 90 * 24 {
        HOUR
    } else {
        DAY
    };
    // Align the range to bucket boundaries so a partial historical bucket is not misrepresented as an exact sliding window.
    let since = until.saturating_sub(hours as u64 * HOUR) / resolution * resolution;
    let mut rows: BTreeMap<String, (Key, Stats)> = BTreeMap::new();
    let mut history: BTreeMap<u64, Stats> = BTreeMap::new();
    let mut totals: BTreeMap<String, (Key, Stats)> = BTreeMap::new();
    let mut segments: BTreeMap<(String, String), (u64, u64, Stats)> = BTreeMap::new();
    let mut by_proxy: BTreeMap<String, BTreeMap<u64, Stats>> = BTreeMap::new();
    // Insert in chronological order so aggregated rows adopt the most recent name and protocol.
    let mut add = |time: u64, key: Key, stats: Stats| {
        if !matches(query, &key) {
            return;
        }
        if query.include_buckets {
            by_proxy
                .entry(key.identity.id.clone())
                .or_default()
                .entry(time)
                .or_default()
                .merge(&stats);
        }
        history.entry(time).or_default().merge(&stats);
        if query.proxy_id.is_some() {
            let segment = segments
                .entry((
                    key.identity.revision.clone(),
                    key.identity.core_version.clone(),
                ))
                .or_insert((time, time, Stats::default()));
            segment.0 = segment.0.min(time);
            segment.1 = segment.1.max(time + resolution);
            segment.2.merge(&stats);
        }
        let entry = rows
            .entry(group(&key))
            .or_insert_with(|| (key.clone(), Stats::default()));
        entry.0 = key;
        entry.1.merge(&stats);
    };
    let mut statement = db.prepare("SELECT time,i.identity,stats FROM proxy_buckets b JOIN proxy_identities i ON i.id=b.identity WHERE resolution=?1 AND time>=?2 ORDER BY time").map_err(|e| e.to_string())?;
    let values = statement
        .query_map(params![resolution, since], |r| {
            Ok((
                r.get::<_, u64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    for value in values {
        let (time, key, stats) = value.map_err(|e| e.to_string())?;
        add(
            time,
            serde_json::from_str(&key).map_err(|e| e.to_string())?,
            serde_json::from_str(&stats).map_err(|e| e.to_string())?,
        );
    }
    let mut statement = db
        .prepare("SELECT i.identity,stats FROM proxy_totals t JOIN proxy_identities i ON i.id=t.identity")
        .map_err(|e| e.to_string())?;
    let values = statement
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| e.to_string())?;
    for value in values {
        let (key, stats) = value.map_err(|e| e.to_string())?;
        let key: Key = serde_json::from_str(&key).map_err(|e| e.to_string())?;
        if matches(query, &key) {
            let stats: Stats = serde_json::from_str(&stats).map_err(|e| e.to_string())?;
            totals
                .entry(group(&key))
                .or_insert_with(|| (key, Stats::default()))
                .1
                .merge(&stats);
        }
    }
    for ((time, _), (key, stats)) in pending {
        if *time >= since {
            add(time / resolution * resolution, key.clone(), stats.clone());
        }
        if matches(query, key) {
            totals
                .entry(group(key))
                .or_insert_with(|| (key.clone(), Stats::default()))
                .1
                .merge(stats);
        }
    }
    let mut statement = db
        .prepare("SELECT detail FROM proxy_failures WHERE time>=?1 ORDER BY id DESC LIMIT 10000")
        .map_err(|e| e.to_string())?;
    let mut failures = Vec::new();
    for value in statement
        .query_map([since], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?
    {
        let failure: Failure =
            serde_json::from_str(&value.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        if failure_matches(query, &failure) {
            failures.push(failure);
        }
    }
    failures.extend(
        pending_failures
            .iter()
            .filter(|f| f.time >= since && failure_matches(query, f))
            .cloned(),
    );
    failures.sort_by_key(|f| std::cmp::Reverse(f.time));
    failures.truncate(100);
    let persisted_at: Option<u64> = db
        .query_row(
            "SELECT value FROM proxy_metadata WHERE name='persistedAt'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .and_then(|v| v.parse().ok());
    let pruned: Option<u64> = db
        .query_row(
            "SELECT value FROM proxy_metadata WHERE name=?1",
            [format!("pruned-{resolution}")],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .and_then(|v| v.parse().ok());
    rows.retain(|_, (_, stats)| !stats.is_empty());
    let truncated = rows.len() > 512 || totals.len() > 512;
    let limit = |values: BTreeMap<String, (Key, Stats)>| {
        let mut values: Vec<_> = values.into_values().collect();
        values.sort_by_key(|(_, stats)| std::cmp::Reverse(stats.attempts));
        values.truncate(512);
        values
            .into_iter()
            .map(|(key, stats)| Row::new(key, stats))
            .collect()
    };
    Ok(Snapshot {
        truncated,
        available_since: since.max(pruned.unwrap_or(0)),
        interrupted: false,
        current: Vec::new(),
        live: Vec::new(),
        bandwidth: Vec::new(),
        since,
        until,
        resolution_ms: resolution,
        persisted_at: if memory { None } else { persisted_at },
        mode: if memory { "memory" } else { "persistent" }.into(),
        storage_error: error,
        dropped,
        rows: limit(rows),
        segments: {
            let mut segments: Vec<_> = segments
                .into_iter()
                .map(
                    |((revision, core_version), (since, until, stats))| Segment {
                        since,
                        until,
                        revision,
                        core_version,
                        connect_p50: stats.connect.percentile(0.5),
                        connect_p95: stats.connect.percentile(0.95),
                        node_rtt_p50: stats
                            .node_rtt_hist
                            .percentile(0.5)
                            .or_else(|| stats.node_rtt.mean_ms()),
                        node_rtt_p95: stats.node_rtt_hist.percentile(0.95),
                        stats,
                    },
                )
                .collect();
            segments.sort_by_key(|segment| segment.since);
            segments
        },
        totals: limit(totals),
        history: history
            .into_iter()
            .map(|(time, stats)| Point {
                time,
                connect_p50: stats.connect.percentile(0.5),
                connect_p95: stats.connect.percentile(0.95),
                node_rtt_p50: stats
                    .node_rtt_hist
                    .percentile(0.5)
                    .or_else(|| stats.node_rtt.mean_ms()),
                node_rtt_p95: stats.node_rtt_hist.percentile(0.95),
                stats,
            })
            .collect(),
        failures,
        proxy_buckets: {
            let mut items: Vec<_> = by_proxy
                .into_iter()
                .filter_map(|(proxy_id, buckets)| {
                    let points: Vec<_> = buckets
                        .into_iter()
                        .filter(|(_, stats)| !stats.is_empty())
                        .map(|(time, stats)| BucketSummary {
                            time,
                            connected: stats.connected,
                            connect_failed: stats.connect_failed,
                            connect_timeouts: stats.connect_timeouts,
                            transfer_errors: stats.transfer_errors,
                            connect_p50: stats.connect.percentile(0.5),
                            node_rtt_mean_ms: stats.node_rtt.mean_ms(),
                            gaps: stats.gaps,
                        })
                        .collect();
                    if points.is_empty() {
                        None
                    } else {
                        let attempts: u64 = points
                            .iter()
                            .map(|point| point.connected + point.connect_failed)
                            .sum();
                        Some((attempts, ProxyBuckets { proxy_id, points }))
                    }
                })
                .collect();
            items.sort_by_key(|(attempts, _)| std::cmp::Reverse(*attempts));
            items.truncate(512);
            items.into_iter().map(|(_, entry)| entry).collect()
        },
    })
}

fn failure_matches(query: &Query, failure: &Failure) -> bool {
    query
        .proxy_id
        .as_ref()
        .is_none_or(|id| id == &failure.proxy_id)
        && query
            .transport
            .as_ref()
            .is_none_or(|t| t == &failure.transport)
}

type PendingBandwidth = BTreeMap<(String, String), observation::bandwidth::Record>;

/// Independent consumer cursor; acknowledging means the batch is queued in this store's pending buffer, which retries on write failure.
fn receive_observations(
    subscription: &Subscription,
    epoch: u64,
    last: &mut Option<Cursor>,
    pending: &mut Pending,
    failures: &mut Vec<Failure>,
    bandwidth: &mut PendingBandwidth,
    dropped: &mut u64,
) {
    while let Some(batch) = subscription.peek() {
        let duplicate = last.as_ref().is_some_and(|cursor| {
            cursor.instance == batch.cursor.instance
                && (cursor.epoch, cursor.sequence) >= (batch.cursor.epoch, batch.cursor.sequence)
        });
        if batch.cursor.epoch >= epoch && !duplicate {
            let time = batch.time / MINUTE * MINUTE;
            for (key, stats) in &batch.samples {
                let id = (time, series(key));
                if pending.contains_key(&id) || pending.len() < MAX_PENDING {
                    let entry = pending
                        .entry(id)
                        .or_insert_with(|| (key.clone(), Stats::default()));
                    entry.0 = key.clone();
                    entry.1.merge(stats);
                } else {
                    *dropped += 1;
                }
            }
            failures.extend(batch.failures.iter().cloned());
            if failures.len() > 10000 {
                let excess = failures.len() - 10000;
                failures.drain(..excess);
                *dropped += excess as u64;
            }
            for record in &batch.bandwidth {
                let key = (record.identity.id.clone(), record.identity.revision.clone());
                if bandwidth.contains_key(&key) || bandwidth.len() < 2048 {
                    bandwidth.insert(key, record.clone());
                } else {
                    *dropped += 1;
                }
            }
            *last = Some(batch.cursor.clone());
        }
        subscription.acknowledge(&batch.cursor);
    }
}

/// Stores unified estimates in the same quality database; speedtest results persist on periodic commits even without user traffic.
fn persist_bandwidth(db: &mut Connection, pending: &mut PendingBandwidth) -> Result<(), String> {
    if pending.is_empty() {
        return Ok(());
    }
    let tx = db.transaction().map_err(|e| e.to_string())?;
    for record in pending.values() {
        let key = serde_json::to_string(&(&record.identity.id, &record.identity.revision)).unwrap();
        let observed = record
            .upload
            .iter()
            .chain(&record.download)
            .map(|sample| sample.observed_at)
            .max()
            .unwrap_or(0);
        if observed == 0 {
            tx.execute("DELETE FROM bandwidth_estimates WHERE identity=?1", [key])
                .map_err(|e| e.to_string())?;
        } else {
            tx.execute("INSERT INTO bandwidth_estimates VALUES (?1,?2,?3) ON CONFLICT(identity) DO UPDATE SET state=excluded.state,updated_at=excluded.updated_at",params![key,serde_json::to_string(record).unwrap(),observed]).map_err(|e|e.to_string())?;
        }
    }
    tx.execute("DELETE FROM bandwidth_estimates WHERE updated_at<?1 OR identity NOT IN (SELECT identity FROM bandwidth_estimates ORDER BY updated_at DESC LIMIT 2048)",[now().saturating_sub(observation::bandwidth::MAX_AGE_MS)]).map_err(|e|e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    pending.clear();
    Ok(())
}

fn restore_bandwidth(
    db: &Connection,
    registry: &observation::bandwidth::Registry,
) -> Result<(), String> {
    let mut statement = db
        .prepare("SELECT state FROM bandwidth_estimates LIMIT 2048")
        .map_err(|e| e.to_string())?;
    let records = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    for record in records {
        let text = record.map_err(|e| e.to_string())?;
        if let Ok(record) = serde_json::from_str::<outbound::bandwidth::Record>(&text) {
            registry
                .node(&record.identity)
                .restore(record.clone(), now());
        }
    }
    // Use recent per-revision minute buckets; take the maximum peak across transports rather than summing them.
    let mut statement = db.prepare("SELECT time,i.identity,stats FROM proxy_buckets b JOIN proxy_identities i ON i.id=b.identity WHERE resolution=?1 AND time>=?2 ORDER BY time DESC LIMIT 10000").map_err(|e|e.to_string())?;
    let rows = statement
        .query_map(
            params![
                MINUTE,
                now().saturating_sub(outbound::bandwidth::MAX_AGE_MS)
            ],
            |row| {
                Ok((
                    row.get::<_, u64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .map_err(|e| e.to_string())?;
    for row in rows {
        let (time, key, stats) = row.map_err(|e| e.to_string())?;
        if let (Ok(key), Ok(stats)) = (
            serde_json::from_str::<Key>(&key),
            serde_json::from_str::<Stats>(&stats),
        ) {
            registry.node(&key.identity).observe(
                stats.peak_upload_10s,
                stats.peak_download_10s,
                outbound::bandwidth::Source::History,
                time,
            );
        }
    }
    Ok(())
}

fn run(
    path: PathBuf,
    source: Arc<observation::Observer>,
    subscription: Subscription,
    driver: crate::observation_driver::Handle,
    receiver: mpsc::Receiver<Command>,
    requested_memory: bool,
    budget: u32,
    sink: crate::events::Sink,
) {
    let mut storage_observer = crate::events::Observer::new(sink, crate::events::Source::Quality);
    let collector = source.collector();
    let mut capacity = crate::observation_db::Capacity::new(Dataset::Quality);
    let mut memory = requested_memory;
    let mut error = None;
    let mut db = match Dataset::Quality.open(&path, memory) {
        Ok(db) => db,
        Err(e) => {
            error = Some(e);
            memory = true;
            match Dataset::Quality.open(&path, true) {
                Ok(db) => db,
                Err(_) => return,
            }
        }
    };
    if let Err(e) = restore_bandwidth(&db, source.registry()) {
        error = Some(e);
    }
    let instance = session::instance_id();
    let mut interrupted = !memory
        && db
            .query_row(
                "SELECT value FROM proxy_metadata WHERE name='cleanShutdown'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .is_some_and(|v| v == "false");
    if let Err(e) = db.execute("INSERT INTO proxy_metadata VALUES ('cleanShutdown','false') ON CONFLICT(name) DO UPDATE SET value='false'", []) { error = Some(e.to_string()); }
    let mut sequence = 1;
    let mut pending = Pending::new();
    let mut failures = Vec::new();
    let mut dropped = 0;
    let mut accepted_epoch = source.epoch();
    let mut cursor = None;
    let mut pending_bandwidth = PendingBandwidth::new();
    let mut committed = Instant::now();
    loop {
        let command = match receiver.recv_timeout(Duration::from_millis(200)) {
            Ok(command) => Some(command),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(_) => Some(Command::Stop),
        };
        let stop = matches!(command, Some(Command::Stop));
        let flush = matches!(command, Some(Command::Flush(_))) || stop;
        receive_observations(
            &subscription,
            accepted_epoch,
            &mut cursor,
            &mut pending,
            &mut failures,
            &mut pending_bandwidth,
            &mut dropped,
        );
        if flush {
            // Drain queued batches first to leave channel capacity for the final trailing sample.
            let result = if stop { driver.stop() } else { driver.flush() };
            if let Err(e) = result {
                error = Some(e);
            }
            receive_observations(
                &subscription,
                accepted_epoch,
                &mut cursor,
                &mut pending,
                &mut failures,
                &mut pending_bandwidth,
                &mut dropped,
            );
        }
        if committed.elapsed() >= Duration::from_secs(30) || flush {
            if !pending.is_empty() || !failures.is_empty() {
                let result = trim(&db, budget, &mut capacity)
                    .and_then(|()| write(&mut db, &pending, &failures, &instance, sequence, now()));
                match result {
                    Ok(()) => {
                        pending.clear();
                        failures.clear();
                        sequence += 1;
                        if !memory || requested_memory {
                            error = None;
                        }
                    }
                    Err(e) => {
                        error = Some(e);
                    }
                }
            }
            match persist_bandwidth(&mut db, &mut pending_bandwidth) {
                Err(e) => error = Some(e),
                Ok(())
                    if pending.is_empty()
                        && failures.is_empty()
                        && (!memory || requested_memory) =>
                {
                    error = None
                }
                Ok(()) => {}
            }
            committed = Instant::now();
        }
        storage_observer.update(
            error.is_some(),
            dropped + collector.dropped() + subscription.dropped(),
        );
        match command {
            Some(Command::Reset(sender)) => {
                if memory && !requested_memory {
                    let _ = sender.send(Err(
                        "Statistics storage is unavailable; unable to reset saved data".into(),
                    ));
                    continue;
                }
                // Discard in-memory state only after persistence succeeds; keep existing stats on failure.
                let result = db.execute_batch("BEGIN IMMEDIATE;
                    DELETE FROM proxy_buckets; DELETE FROM proxy_totals; DELETE FROM proxy_identities; DELETE FROM proxy_series; DELETE FROM proxy_failures; DELETE FROM proxy_commits; DELETE FROM bandwidth_estimates;
                    DELETE FROM proxy_metadata WHERE name NOT IN ('schema','cleanShutdown');
                    COMMIT;").map_err(|e| e.to_string());
                if result.is_ok() {
                    crate::storage::reclaim_sqlite_space(&db);
                    accepted_epoch = source.reset().epoch;
                    cursor = None;
                    subscription.clear_dropped();
                    pending_bandwidth.clear();
                    pending.clear();
                    failures.clear();
                    dropped = 0;
                    interrupted = false;
                    error = None;
                    committed = Instant::now();
                } else {
                    let _ = db.execute_batch("ROLLBACK;");
                }
                let _ = sender.send(result);
            }
            Some(Command::Query(query, sender)) => {
                let _ = sender.send(
                    read(
                        &db,
                        &query,
                        &pending,
                        &failures,
                        memory,
                        error.clone(),
                        dropped + collector.dropped() + subscription.dropped(),
                    )
                    .map(|mut snapshot| {
                        snapshot.interrupted = interrupted;
                        let current = source.snapshot();
                        snapshot.bandwidth = current.bandwidth;
                        snapshot.live = current
                            .live
                            .into_iter()
                            .filter(|item| matches(&query, &item.key))
                            .collect();
                        snapshot
                    }),
                );
            }
            Some(Command::Flush(sender)) => {
                let _ = sender.send(());
            }
            Some(Command::Stop) => {
                if pending.is_empty() && failures.is_empty() && pending_bandwidth.is_empty() {
                    let _ = db.execute(
                        "UPDATE proxy_metadata SET value='true' WHERE name='cleanShutdown'",
                        [],
                    );
                }
                break;
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bandwidth_records() -> PendingBandwidth {
        outbound::bandwidth::nodes()
            .into_iter()
            .map(|node| {
                let (_, record) = node.record();
                (
                    (record.identity.id.clone(), record.identity.revision.clone()),
                    record,
                )
            })
            .collect()
    }

    #[test]
    fn reset_removes_saved_pending_and_collected_data_and_survives_restart() {
        let dir =
            std::env::temp_dir().join(format!("cage-quality-reset-{}", session::instance_id()));
        let collector = Arc::new(Collector::default());
        let quality = Quality::start(&dir, collector.clone());
        let identity = key("v1", "TCP").identity;
        let tracker = collector.register(identity.clone(), "TCP").unwrap();
        tracker.connected(false, None);
        tracker.download(123);
        let failed = collector.register(identity, "UDP").unwrap();
        failed.close(&collector, "test", 9, true, false, false);
        drop(failed);
        quality.flush();
        let saved = quality.query(query()).unwrap();
        assert_eq!(
            saved
                .totals
                .iter()
                .map(|row| row.stats.download_bytes)
                .sum::<u64>(),
            123
        );
        assert_eq!(saved.failures.len(), 1);
        // Wait for one sample without flushing so data stays in the storage thread's pending batch.
        tracker.download(234);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let snapshot = quality.query(query()).unwrap();
            if snapshot
                .totals
                .iter()
                .map(|row| row.stats.download_bytes)
                .sum::<u64>()
                == 357
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for quality sample"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // Unsampled traffic still sitting in the collector must also be cleared.
        tracker.download(456);
        quality.reset().unwrap();
        let empty = quality.query(query()).unwrap();
        assert!(empty.rows.is_empty() && empty.totals.is_empty() && empty.history.is_empty());
        assert!(empty.failures.is_empty());
        assert!(empty.persisted_at.is_none());
        assert_eq!(empty.live[0].active, 1);
        tracker.download(7);
        quality.flush();
        let fresh = quality.query(query()).unwrap();
        assert_eq!(fresh.totals[0].stats.download_bytes, 7);
        assert_eq!(fresh.totals[0].stats.attempts, 0);
        // If the delete transaction fails, neither cumulative totals nor pending collector data may be cleared.
        let db = Connection::open(dir.join(crate::observation_db::STATS)).unwrap();
        db.execute_batch("CREATE TRIGGER reject_reset BEFORE DELETE ON proxy_totals BEGIN SELECT RAISE(ABORT,'blocked'); END;").unwrap();
        tracker.download(11);
        assert!(quality.reset().is_err());
        quality.flush();
        assert_eq!(
            quality.query(query()).unwrap().totals[0]
                .stats
                .download_bytes,
            18
        );
        db.execute_batch("DROP TRIGGER reject_reset;").unwrap();
        drop(db);
        quality.reset().unwrap();
        tracker.close(&collector, "test", 1, false, false, false);
        // Closing an active connection after reset records new stats; reset once more to clear it.
        quality.reset().unwrap();
        drop(tracker);
        drop(quality);
        let quality = Quality::start(&dir, Arc::new(Collector::default()));
        assert!(quality.query(query()).unwrap().totals.is_empty());
        drop(quality);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unavailable_directory_keeps_collection_and_queries_working_in_memory() {
        let path =
            std::env::temp_dir().join(format!("cage-quality-file-{}", session::instance_id()));
        std::fs::write(&path, b"not a directory").unwrap();
        let collector = Arc::new(Collector::default());
        let quality = Quality::start(&path, collector.clone());
        let tracker = collector
            .register(key("v1", "TCP").identity, "TCP")
            .unwrap();
        tracker.connected(false, None);
        tracker.download(100);
        quality.flush();
        let result = quality.query(query()).unwrap();
        assert_eq!(result.mode, "memory");
        assert!(result.storage_error.is_some());
        assert_eq!(result.totals[0].stats.download_bytes, 100);
        assert_eq!(result.live[0].active, 1);
        assert_eq!(result.live[0].connecting, 0);
        assert!(quality.reset().is_err());
        assert_eq!(
            quality.query(query()).unwrap().totals[0]
                .stats
                .download_bytes,
            100
        );
        tracker.close(&collector, "test", 1, false, false, false);
        drop(tracker);
        drop(quality);
        std::fs::remove_file(path).unwrap();
    }
    fn key(revision: &str, transport: &str) -> Key {
        Key {
            identity: outbound::QualityIdentity {
                id: "node".into(),
                revision: revision.into(),
                name: "node".into(),
                protocol: "socks5".into(),
                core_version: "test".into(),
            },
            transport: transport.into(),
        }
    }
    fn batch(time: u64, key: Key, bytes: u64) -> Pending {
        let mut stats = Stats {
            attempts: 1,
            connected: 1,
            download_bytes: bytes,
            ..Stats::default()
        };
        stats.connect.record(100.0);
        BTreeMap::from([((time / MINUTE * MINUTE, series(&key)), (key, stats))])
    }
    fn query() -> Query {
        Query {
            hours: 24,
            proxy_id: Some("node".into()),
            ..Query::default()
        }
    }
    fn snapshot(db: &Connection) -> Snapshot {
        read(db, &query(), &Pending::new(), &[], false, None, 0).unwrap()
    }

    #[test]
    fn transaction_retry_restart_and_pending_queries_never_duplicate_totals() {
        let dir = std::env::temp_dir().join(format!("cage-quality-{}", session::instance_id()));
        let path = dir.join(crate::observation_db::STATS);
        let mut db = Dataset::Quality.open(&path, false).unwrap();
        let time = now();
        let first = batch(time, key("v1", "TCP"), 100);
        write(&mut db, &first, &[], "runtime-a", 1, time).unwrap();
        write(&mut db, &first, &[], "runtime-a", 1, time).unwrap();
        assert_eq!(snapshot(&db).totals[0].stats.download_bytes, 100);
        drop(db);
        let mut db = Dataset::Quality.open(&path, false).unwrap();
        let second = batch(time, key("v1", "TCP"), 50);
        let live = read(&db, &query(), &second, &[], false, None, 0).unwrap();
        assert_eq!(live.rows[0].stats.download_bytes, 150);
        assert_eq!(live.totals[0].stats.download_bytes, 150);
        write(&mut db, &second, &[], "runtime-b", 1, time).unwrap();
        let saved = snapshot(&db);
        assert_eq!(saved.rows[0].stats.download_bytes, 150);
        assert_eq!(saved.history.len(), 1);
        assert_eq!(saved.rows[0].stats.connect.count, 2);
        assert_eq!(saved.totals[0].stats.attempts, 2);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_commit_rolls_back_buckets_totals_and_batch_marker_together() {
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        db.execute_batch("CREATE TRIGGER fail_totals BEFORE INSERT ON proxy_totals BEGIN SELECT RAISE(ABORT,'simulated storage failure'); END;").unwrap();
        let pending = batch(now(), key("v1", "TCP"), 100);
        assert!(write(&mut db, &pending, &[], "a", 1, now()).is_err());
        assert!(snapshot(&db).rows.is_empty());
        assert_eq!(
            db.query_row("SELECT count(*) FROM proxy_commits", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            0
        );
        db.execute_batch("DROP TRIGGER fail_totals;").unwrap();
        write(&mut db, &pending, &[], "a", 1, now()).unwrap();
        assert_eq!(snapshot(&db).totals[0].stats.download_bytes, 100);
    }

    #[test]
    fn retention_rollups_and_configuration_changes_merge_per_proxy() {
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let time = now();
        let old = batch(time - 400 * DAY, key("v1", "TCP"), 200);
        write(&mut db, &old, &[], "a", 1, time).unwrap();
        assert!(snapshot(&db).history.is_empty());
        assert!(snapshot(&db).rows.is_empty());
        assert_eq!(snapshot(&db).totals[0].stats.download_bytes, 200);
        for (sequence, revision, transport, bytes) in [
            (2, "v1", "TCP", 100),
            (3, "v2", "TCP", 50),
            (4, "v2", "UDP", 25),
        ] {
            write(
                &mut db,
                &batch(time, key(revision, transport), bytes),
                &[],
                "a",
                sequence,
                time,
            )
            .unwrap();
        }
        assert_eq!(snapshot(&db).rows.len(), 2);
        let selected = Query {
            transport: Some("TCP".into()),
            ..query()
        };
        let result = read(&db, &selected, &Pending::new(), &[], false, None, 0).unwrap();
        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0].stats.download_bytes, 150);
        assert_eq!(result.rows[0].key.identity.revision, "v2");
        assert_eq!(result.totals[0].stats.download_bytes, 350);
        assert_eq!(
            result
                .segments
                .iter()
                .map(|s| (s.revision.as_str(), s.stats.download_bytes))
                .collect::<Vec<_>>(),
            [("v1", 100), ("v2", 50)]
        );
        let year = read(
            &db,
            &Query {
                hours: 365 * 24,
                ..query()
            },
            &Pending::new(),
            &[],
            false,
            None,
            0,
        )
        .unwrap();
        assert_eq!(year.resolution_ms, DAY);
        assert_eq!(
            year.rows
                .iter()
                .map(|r| r.stats.download_bytes)
                .sum::<u64>(),
            175
        );
        let expired_minutes = db
            .query_row(
                "SELECT count(*) FROM proxy_buckets WHERE resolution=?1 AND time<?2",
                params![MINUTE, time - 7 * DAY],
                |r| r.get::<_, u64>(0),
            )
            .unwrap();
        assert_eq!(expired_minutes, 0);
    }

    #[test]
    fn capacity_pruning_preserves_totals_and_reports_reduced_history() {
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let time = now();
        write(
            &mut db,
            &batch(time, key("v1", "TCP"), 100),
            &[],
            "a",
            1,
            time,
        )
        .unwrap();
        let old = time - HOUR;
        let payload = "x".repeat(32000);
        db.execute(
            "INSERT INTO proxy_identities(id,identity) VALUES(100,'{}')",
            [],
        )
        .unwrap();
        for index in 0..215 {
            db.execute(
                "INSERT INTO proxy_series(id,series) VALUES(?1,?2)",
                params![index + 100, index.to_string()],
            )
            .unwrap();
            db.execute(
                "INSERT INTO proxy_buckets VALUES (?1,?2,?3,?4,?5)",
                params![MINUTE, old, index + 100, 100, payload],
            )
            .unwrap();
        }
        trim(
            &db,
            8,
            &mut crate::observation_db::Capacity::new(Dataset::Quality),
        )
        .unwrap();
        assert_eq!(snapshot(&db).totals[0].stats.download_bytes, 100);
        let available: String = db
            .query_row(
                "SELECT value FROM proxy_metadata WHERE name='pruned-60000'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(available.parse::<u64>().unwrap(), old + MINUTE);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM proxy_buckets WHERE resolution=?1 AND time=?2",
                params![MINUTE, old],
                |r| r.get::<_, u64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn bounded_failures_and_transport_filters_do_not_leak_other_series() {
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let time = now();
        let failures: Vec<_> = (0..10002)
            .map(|id| Failure {
                time,
                proxy_id: "node".into(),
                revision: "v1".into(),
                transport: if id % 2 == 0 { "TCP" } else { "UDP" }.into(),
                instance_id: "a".into(),
                core_version: "test".into(),
                connection_id: id,
                phase: "connect".into(),
                category: "error".into(),
            })
            .collect();
        write(&mut db, &Pending::new(), &failures, "a", 1, time).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM proxy_failures", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            10000
        );
        let result = read(
            &db,
            &Query {
                transport: Some("TCP".into()),
                ..query()
            },
            &Pending::new(),
            &[],
            false,
            None,
            0,
        )
        .unwrap();
        assert_eq!(result.failures.len(), 100);
        assert!(result.failures.iter().all(|f| f.transport == "TCP"));
    }

    #[test]
    fn include_buckets_aggregates_transports_and_revisions_per_proxy_hour() {
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let hour = now() / HOUR * HOUR;
        let tcp_v1 = key("v1", "TCP");
        let udp_v2 = key("v2", "UDP");
        let mut pending = batch(hour + 1000, tcp_v1, 100);
        let (_, tcp_stats) = pending.values_mut().next().unwrap();
        tcp_stats.node_rtt.record(Duration::from_millis(180));
        let mut udp_stats = Stats {
            attempts: 3,
            connected: 2,
            connect_failed: 1,
            connect_timeouts: 1,
            ..Stats::default()
        };
        udp_stats.connect.record(300.0);
        udp_stats.node_rtt.record(Duration::from_millis(240));
        udp_stats.node_rtt.record(Duration::from_millis(300));
        pending.insert((hour / MINUTE * MINUTE, series(&udp_v2)), (udp_v2, udp_stats));
        write(&mut db, &pending, &[], "a", 1, hour + 2000).unwrap();

        let without_buckets = read(
            &db,
            &Query {
                hours: 24,
                ..Query::default()
            },
            &Pending::new(),
            &[],
            false,
            None,
            0,
        )
        .unwrap();
        assert!(without_buckets.proxy_buckets.is_empty());

        let with_buckets = read(
            &db,
            &Query {
                hours: 24,
                include_buckets: true,
                ..Query::default()
            },
            &Pending::new(),
            &[],
            false,
            None,
            0,
        )
        .unwrap();
        assert_eq!(with_buckets.proxy_buckets.len(), 1);
        let node = &with_buckets.proxy_buckets[0];
        assert_eq!(node.proxy_id, "node");
        assert_eq!(node.points.len(), 1);
        assert_eq!(node.points[0].time, hour);
        assert_eq!(node.points[0].connected, 3);
        assert_eq!(node.points[0].connect_failed, 1);
        assert_eq!(node.points[0].connect_timeouts, 1);
        assert!(node.points[0].connect_p50.is_some());
        assert_eq!(node.points[0].node_rtt_mean_ms, Some(240.0));
    }
    #[test]
    fn bandwidth_history_and_measurements_survive_restart_without_mixing_revisions() {
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let time = now() / MINUTE * MINUTE;
        let mut tcp = key("bandwidth-v1", "TCP");
        tcp.identity.id = "bandwidth-history-test".into();
        let mut udp = tcp.clone();
        udp.transport = "UDP".into();
        let mut other = tcp.clone();
        other.identity.revision = "bandwidth-v2".into();
        let pending: Pending = [(tcp.clone(), 1000), (udp, 2000), (other.clone(), 5000)]
            .into_iter()
            .map(|(key, peak)| {
                (
                    (time, series(&key)),
                    (
                        key,
                        Stats {
                            attempts: 1,
                            peak_download_10s: peak,
                            observed_ms: 10000,
                            ..Default::default()
                        },
                    ),
                )
            })
            .collect();
        write(&mut db, &pending, &[], "bandwidth-test", 1, now()).unwrap();
        restore_bandwidth(&db, &outbound::bandwidth::default_registry()).unwrap();
        let node = outbound::bandwidth::node(&tcp.identity);
        assert_eq!(
            node.snapshot(now())
                .download
                .unwrap()
                .sample
                .bytes_per_second,
            2000
        );
        assert!(!node.snapshot(now()).download.unwrap().confident);
        node.observe(500, 4000, outbound::bandwidth::Source::Speedtest, now());
        persist_bandwidth(&mut db, &mut bandwidth_records()).unwrap();
        node.reset();
        restore_bandwidth(&db, &outbound::bandwidth::default_registry()).unwrap();
        let estimate = node.snapshot(now()).download.unwrap();
        assert_eq!(estimate.sample.bytes_per_second, 4000);
        assert_eq!(
            estimate.sample.source,
            outbound::bandwidth::Source::Speedtest
        );
        assert!(estimate.confident);
        assert_eq!(
            outbound::bandwidth::node(&other.identity)
                .snapshot(now())
                .download
                .unwrap()
                .sample
                .bytes_per_second,
            5000
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM bandwidth_estimates WHERE identity=?1",
                [serde_json::to_string(&(&tcp.identity.id, &tcp.identity.revision)).unwrap()],
                |row| row.get::<_, u64>(0)
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn bandwidth_sampling_sums_simultaneous_tcp_udp_bytes_once() {
        let mut tcp = key("sample-v1", "TCP");
        tcp.identity.id = "bandwidth-sample-test".into();
        let mut udp = tcp.clone();
        udp.transport = "UDP".into();
        let samples = vec![
            (
                tcp.clone(),
                Stats {
                    download_bytes: 100,
                    ..Default::default()
                },
            ),
            (
                udp,
                Stats {
                    download_bytes: 200,
                    ..Default::default()
                },
            ),
        ];
        let time = now();
        let source = observation::Observer::for_collector(
            "sampling-test".into(),
            Arc::new(Collector::default()),
        );
        for i in 1..=10 {
            source.publish_bandwidth(&samples, 1.0, time + i * 1000);
        }
        let snapshot = outbound::bandwidth::node(&tcp.identity).snapshot(time + 10_000);
        assert_eq!(snapshot.download.unwrap().sample.bytes_per_second, 300);
    }

    #[test]
    fn failed_bandwidth_commit_retains_dirty_measurement_for_retry() {
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let mut identity = key("retry-v1", "TCP").identity;
        identity.id = "bandwidth-retry-test".into();
        let node = outbound::bandwidth::node(&identity);
        node.observe(100, 200, outbound::bandwidth::Source::Speedtest, now());
        db.execute_batch("PRAGMA query_only=ON").unwrap();
        let mut pending = bandwidth_records();
        assert!(persist_bandwidth(&mut db, &mut pending).is_err());
        assert!(!pending.is_empty());
        db.execute_batch("PRAGMA query_only=OFF").unwrap();
        persist_bandwidth(&mut db, &mut pending).unwrap();
        assert!(pending.is_empty());
    }
    #[test]
    fn subscribed_batches_retry_disk_writes_without_recounting() {
        let source = observation::Observer::new("store-retry".into());
        let subscription = source.subscribe(8);
        let identity = key("v1", "TCP").identity;
        let tracker = source
            .collector()
            .register(identity.clone(), "TCP")
            .unwrap();
        tracker.upload(100);
        source.registry().node(&identity).observe(
            100,
            200,
            observation::bandwidth::Source::Speedtest,
            now(),
        );
        source.flush();
        let mut pending = Pending::new();
        let mut failures = Vec::new();
        let mut bandwidth = PendingBandwidth::new();
        let mut dropped = 0;
        let mut cursor = None;
        receive_observations(
            &subscription,
            0,
            &mut cursor,
            &mut pending,
            &mut failures,
            &mut bandwidth,
            &mut dropped,
        );
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        db.execute_batch("PRAGMA query_only=ON").unwrap();
        assert!(write(&mut db, &pending, &failures, "subscriber-store", 1, now()).is_err());
        assert!(persist_bandwidth(&mut db, &mut bandwidth).is_err());
        assert!(!bandwidth.is_empty());
        tracker.upload(50);
        source.flush();
        receive_observations(
            &subscription,
            0,
            &mut cursor,
            &mut pending,
            &mut failures,
            &mut bandwidth,
            &mut dropped,
        );
        assert_eq!(
            pending
                .values()
                .map(|(_, stats)| stats.upload_bytes)
                .sum::<u64>(),
            150
        );
        db.execute_batch("PRAGMA query_only=OFF").unwrap();
        write(&mut db, &pending, &failures, "subscriber-store", 1, now()).unwrap();
        write(&mut db, &pending, &failures, "subscriber-store", 1, now()).unwrap();
        persist_bandwidth(&mut db, &mut bandwidth).unwrap();
        assert!(bandwidth.is_empty());
        assert_eq!(snapshot(&db).totals[0].stats.upload_bytes, 150);
        assert_eq!(dropped, 0);
    }

    #[test]
    fn consumer_reset_rejects_queued_batches_from_previous_epoch() {
        let source = observation::Observer::new("store-reset".into());
        let subscription = source.subscribe(8);
        let tracker = source
            .collector()
            .register(key("v1", "TCP").identity, "TCP")
            .unwrap();
        tracker.upload(100);
        source.flush();
        let epoch = source.reset().epoch;
        tracker.upload(7);
        source.flush();
        let mut pending = Pending::new();
        let mut failures = Vec::new();
        let mut bandwidth = PendingBandwidth::new();
        let mut dropped = 0;
        let mut cursor = None;
        receive_observations(
            &subscription,
            epoch,
            &mut cursor,
            &mut pending,
            &mut failures,
            &mut bandwidth,
            &mut dropped,
        );
        assert_eq!(
            pending
                .values()
                .map(|(_, stats)| stats.upload_bytes)
                .sum::<u64>(),
            7
        );
        assert_eq!(source.collector().live()[0].active, 1);
        assert_eq!(cursor.unwrap().epoch, epoch);
    }

    #[test]
    fn legacy_json_rows_remain_readable_without_database_migration() {
        let db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let key = r#"{"identity":{"id":"node","revision":"legacy-config","name":"legacy-node","protocol":"socks5","coreVersion":"0.2.2"},"transport":"TCP"}"#;
        let stats = r#"{"attempts":2,"connected":2,"uploadBytes":123,"downloadBytes":456,"peakDownload10s":789,"connect":{"bins":[0,0,0,0,2],"count":2,"sumMs":16.0,"maxMs":8.0}}"#;
        db.execute("INSERT INTO proxy_series VALUES(1,'legacy-series')", [])
            .unwrap();
        db.execute("INSERT INTO proxy_identities VALUES(1,?)", [key])
            .unwrap();
        db.execute("INSERT INTO proxy_totals VALUES (1,1,?1)", [stats])
            .unwrap();
        let result = snapshot(&db);
        assert_eq!(result.totals[0].stats.upload_bytes, 123);
        assert_eq!(result.totals[0].stats.peak_download_10s, 789);
        assert_eq!(result.totals[0].key.identity.core_version, "0.2.2");
        let encoded = serde_json::to_value(&result.totals[0].stats).unwrap();
        assert_eq!(encoded["uploadBytes"], 123);
        assert!(encoded.get("upload_bytes").is_none());
    }

    #[test]
    fn independent_subscribers_persist_bandwidth_without_shared_checkpoint() {
        let source = observation::Observer::new("two-stores".into());
        let first = source.subscribe(8);
        let second = source.subscribe(8);
        source.registry().node(&key("v1", "TCP").identity).observe(
            100,
            200,
            observation::bandwidth::Source::Speedtest,
            now(),
        );
        source.flush();
        let receive = |subscription: &Subscription| {
            let mut pending = Pending::new();
            let mut failures = Vec::new();
            let mut bandwidth = PendingBandwidth::new();
            let mut dropped = 0;
            let mut cursor = None;
            receive_observations(
                subscription,
                0,
                &mut cursor,
                &mut pending,
                &mut failures,
                &mut bandwidth,
                &mut dropped,
            );
            bandwidth
        };
        let mut first_pending = receive(&first);
        let mut second_pending = receive(&second);
        let mut first_db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let mut second_db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        persist_bandwidth(&mut first_db, &mut first_pending).unwrap();
        assert!(first_pending.is_empty());
        assert!(!second_pending.is_empty());
        persist_bandwidth(&mut second_db, &mut second_pending).unwrap();
        let query = |db: &Connection| {
            db.query_row("SELECT state FROM bandwidth_estimates", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap()
        };
        assert_eq!(query(&first_db), query(&second_db));
    }

    #[test]
    fn all_proxies_query_aggregates_history_without_segments() {
        let mut db = Dataset::Quality.open(Path::new("unused"), true).unwrap();
        let time = now();
        let mut first = key("v1", "TCP");
        first.identity.id = "proxy-a".into();
        let mut second = key("v2", "UDP");
        second.identity.id = "proxy-b".into();
        write(&mut db, &batch(time, first, 100), &[], "a", 1, time).unwrap();
        write(&mut db, &batch(time, second, 200), &[], "a", 2, time).unwrap();

        let all = read(&db, &Query { hours: 1, ..Query::default() }, &Pending::new(), &[], false, None, 0).unwrap();
        assert_eq!(all.rows.len(), 2);
        assert_eq!(all.history.len(), 1);
        assert_eq!(all.history[0].stats.connected, 2);
        assert_eq!(all.history[0].stats.download_bytes, 300);
        assert!(all.history[0].connect_p95.is_some());
        assert!(all.segments.is_empty());
    }
}
