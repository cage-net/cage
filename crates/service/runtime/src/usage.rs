//! Statistics aggregation: dedicated background worker, bounded buffer, and batch deduplication; never backfilled from connection history.
use crate::observation_db::Dataset;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use session::usage::{Collector, Delta, Key, Stats};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant},
};

const MINUTE: u64 = 60_000;
const QUARTER_HOUR: u64 = 15 * MINUTE;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
/// Outbound and region breakdowns share the same table as applications, distinguished by identity prefix; omit them unless an identity prefix (parameter `prefix`) is supplied.
fn applications_only(prefix: usize) -> String {
    format!("(?{prefix} IS NOT NULL OR (application NOT GLOB 'outbound:*' AND application NOT GLOB 'region:*'))")
}
const PENDING: usize = 8192;
const ROWS: u64 = 100_000;
type Pending = BTreeMap<(u64, Key), Delta>;
fn now() -> u64 {
    crate::events::now()
}
fn error(e: impl std::fmt::Display) -> String {
    tracing::warn!(error = %e, "Statistics storage operation failed");
    "Statistics are temporarily unavailable; try again later.".into()
}

pub use runtime_api::usage::{Query, Request};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub application: String,
    pub name: String,
    pub identifier: String,
    pub route: String,
    #[serde(flatten)]
    pub stats: Stats,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Point {
    pub time: u64,
    #[serde(flatten)]
    pub stats: Stats,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutePoint {
    pub time: u64,
    pub route: String,
    #[serde(flatten)]
    pub stats: Stats,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub enabled: bool,
    pub since: u64,
    pub until: u64,
    pub resolution_ms: u64,
    pub started_at: Option<u64>,
    pub available_since: Option<u64>,
    pub persisted_at: Option<u64>,
    pub storage_error: Option<String>,
    pub dropped: u64,
    pub interrupted: bool,
    pub evicted: u64,
    pub truncated: bool,
    pub rows: Vec<Row>,
    pub totals: Vec<Row>,
    pub history: Vec<Point>,
    /// Time-series trend broken down by route.
    pub routes: Vec<RoutePoint>,
}
enum Command {
    Request(Request, Option<String>, mpsc::SyncSender<Result<Snapshot, String>>),
    Flush(mpsc::SyncSender<()>),
    Stop,
}
pub struct Usage {
    sender: mpsc::SyncSender<Command>,
    worker: Mutex<Option<JoinHandle<()>>>,
}
impl Usage {
    pub(crate) fn start(
        directory: &Path,
        collector: Arc<Collector>,
        sink: crate::events::Sink,
    ) -> Self {
        Self::start_dataset(directory, collector, sink, false)
    }
    pub(crate) fn start_dataset(
        directory: &Path,
        collector: Arc<Collector>,
        sink: crate::events::Sink,
        rules: bool,
    ) -> Self {
        let (sender, commands) = mpsc::sync_channel(8);
        let (ready, initialized) = mpsc::sync_channel(1);
        let path = directory.join(crate::observation_db::STATS);
        let worker = std::thread::Builder::new()
            .name(
                if rules {
                    "cage-rule-usage"
                } else {
                    "cage-app-usage"
                }
                .into(),
            )
            .spawn(move || run(path, collector, commands, ready, sink, rules))
            .expect("Failed to start statistics thread");
        let _ = initialized.recv_timeout(Duration::from_secs(2));
        Self {
            sender,
            worker: Mutex::new(Some(worker)),
        }
    }
    pub fn request(&self, request: Request) -> Result<Snapshot, String> {
        self.request_with_identity_prefix(request, None)
    }
    pub(crate) fn request_with_identity_prefix(
        &self,
        request: Request,
        identity_prefix: Option<String>,
    ) -> Result<Snapshot, String> {
        let (sender, reply) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Request(request, identity_prefix, sender))
            .map_err(|_| "Statistics operation is busy")?;
        reply
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "Statistics operation timed out")?
    }
    pub fn flush(&self) {
        let (sender, reply) = mpsc::sync_channel(1);
        if self.sender.send(Command::Flush(sender)).is_ok() {
            let _ = reply.recv_timeout(Duration::from_secs(3));
        }
    }
}
impl Drop for Usage {
    fn drop(&mut self) {
        let _ = self.sender.send(Command::Stop);
        if let Some(worker) = self.worker.get_mut().unwrap().take() {
            let _ = worker.join();
        }
    }
}

struct Store {
    db: Connection,
    _owner: std::fs::File,
}
fn open_dataset(path: &Path, rules: bool) -> Result<Store, String> {
    let dataset = if rules {
        Dataset::Rule
    } else {
        Dataset::Application
    };
    let owner = dataset.claim_writer(path)?;
    let db = dataset.open(path, false)?;
    // The scope views live only on this connection so queries, pruning, and batch replay stay restricted to this collector.
    db.execute_batch(&format!("CREATE TEMP VIEW usage_scope AS SELECT {} AS id;
        CREATE TEMP VIEW current_usage_totals AS SELECT * FROM usage_totals WHERE dataset=(SELECT id FROM usage_scope);
        CREATE TEMP VIEW current_usage_buckets AS SELECT b.*,t.application,t.route,t.name,t.identifier FROM usage_buckets b JOIN current_usage_totals t ON t.id=b.subject;", i64::from(rules))).map_err(error)?;
    Ok(Store { db, _owner: owner })
}
#[cfg(test)]
fn open(path: &Path) -> Result<Store, String> {
    open_dataset(path, false)
}
fn meta(db: &Connection, name: &str) -> Result<Option<u64>, String> {
    db.query_row(
        "SELECT value FROM usage_metadata WHERE dataset=(SELECT id FROM usage_scope) AND name=?",
        [name],
        |r| r.get(0),
    )
    .optional()
    .map_err(error)
}
fn set(db: &Connection, name: &str, value: u64) -> Result<(), String> {
    db.execute(
        "INSERT INTO usage_metadata VALUES ((SELECT id FROM usage_scope),?1,?2) ON CONFLICT(dataset,name) DO UPDATE SET value=excluded.value",
        params![name, value],
    )
    .map_err(error)?;
    Ok(())
}
fn collect(collector: &Collector, pending: &mut Pending, dropped: &mut u64, time: u64) {
    for delta in collector.drain() {
        let key = (time / MINUTE * MINUTE, delta.key.clone());
        if let Some(old) = pending.get_mut(&key) {
            old.stats.merge(&delta.stats);
        } else if pending.len() < PENDING {
            pending.insert(key, delta);
        } else {
            *dropped += 1;
        }
    }
}
fn trim(db: &Connection, time: u64) -> Result<(), String> {
    let expired = db
        .execute(
            "DELETE FROM usage_buckets WHERE subject IN (SELECT id FROM current_usage_totals) AND time<?",
            [time.saturating_sub(31 * DAY)],
        )
        .map_err(error)?;
    let count: u64 = db
        .query_row("SELECT count(*) FROM current_usage_buckets", [], |r| {
            r.get(0)
        })
        .map_err(error)?;
    let remove = count.saturating_sub(ROWS);
    // Evict entire time windows together to avoid silent per-app coverage discrepancies within the same minute.
    let cutoff: Option<u64> = if remove > 0 {
        db.query_row(
            "SELECT max(time) FROM (SELECT time FROM current_usage_buckets ORDER BY time LIMIT ?)",
            [remove],
            |r| r.get(0),
        )
        .map_err(error)?
    } else {
        None
    };
    let evicted = match cutoff {
        Some(t) => db
            .execute("DELETE FROM usage_buckets WHERE subject IN (SELECT id FROM current_usage_totals) AND time<=?", [t])
            .map_err(error)?,
        None => 0,
    };
    if expired + evicted > 0 {
        set(
            db,
            "evicted",
            meta(db, "evicted")?.unwrap_or(0) + (expired + evicted) as u64,
        )?;
        let floor = cutoff.map_or(time.saturating_sub(31 * DAY), |t| {
            (t + MINUTE).max(time.saturating_sub(31 * DAY))
        });
        set(db, "pruned", meta(db, "pruned")?.unwrap_or(0).max(floor))?;
    }
    Ok(())
}
fn write(
    db: &mut Connection,
    pending: &Pending,
    instance: &str,
    sequence: u64,
    dropped: u64,
    time: u64,
) -> Result<(), String> {
    let tx = db.transaction().map_err(error)?;
    let previous: Option<u64> = tx
        .query_row(
            "SELECT sequence FROM usage_commits WHERE dataset=(SELECT id FROM usage_scope) AND instance=?",
            [instance],
            |r| r.get(0),
        )
        .optional()
        .map_err(error)?;
    if previous.is_some_and(|v| v >= sequence) {
        return Ok(());
    }
    trim(&tx, time)?;
    for ((time, key), delta) in pending {
        let known = tx
            .query_row(
                "SELECT 1 FROM current_usage_totals WHERE application=?1 AND route=?2",
                params![key.application, key.route],
                |_| Ok(()),
            )
            .optional()
            .map_err(error)?
            .is_some();
        if !known
            && tx
                .query_row("SELECT count(*) FROM current_usage_totals", [], |r| {
                    r.get::<_, u64>(0)
                })
                .map_err(error)?
                >= 2048
        {
            return Err("Statistics entry limit reached; clear usage data and try again.".into());
        }
        tx.execute("INSERT INTO usage_totals(dataset,application,route,name,identifier,connections,upload,download,connected,connect_failed,cancelled,transfer_errors) VALUES ((SELECT id FROM usage_scope),?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) ON CONFLICT(dataset,application,route) DO UPDATE SET
            connections=connections+excluded.connections,upload=upload+excluded.upload,download=download+excluded.download,connected=connected+excluded.connected,connect_failed=connect_failed+excluded.connect_failed,cancelled=cancelled+excluded.cancelled,transfer_errors=transfer_errors+excluded.transfer_errors,name=excluded.name,identifier=excluded.identifier",
            params![key.application,key.route,delta.name,delta.identifier,delta.stats.connections,delta.stats.upload_bytes,delta.stats.download_bytes,delta.stats.connected,delta.stats.connect_failed,delta.stats.cancelled,delta.stats.transfer_errors]).map_err(error)?;
        tx.execute("INSERT INTO usage_buckets(time,subject,connections,upload,download,connected,connect_failed,cancelled,transfer_errors) VALUES (?1,(SELECT id FROM current_usage_totals WHERE application=?2 AND route=?3),?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(subject,time) DO UPDATE SET
            connections=connections+excluded.connections,upload=upload+excluded.upload,download=download+excluded.download,connected=connected+excluded.connected,connect_failed=connect_failed+excluded.connect_failed,cancelled=cancelled+excluded.cancelled,transfer_errors=transfer_errors+excluded.transfer_errors",
            params![time,key.application,key.route,delta.stats.connections,delta.stats.upload_bytes,delta.stats.download_bytes,delta.stats.connected,delta.stats.connect_failed,delta.stats.cancelled,delta.stats.transfer_errors]).map_err(error)?;
    }
    trim(&tx, time)?;
    tx.execute("INSERT INTO usage_commits VALUES ((SELECT id FROM usage_scope),?1,?2) ON CONFLICT(dataset,instance) DO UPDATE SET sequence=excluded.sequence", params![instance,sequence]).map_err(error)?;
    set(&tx, "dropped", dropped)?;
    set(&tx, "persisted", time)?;
    set(&tx, "maintained", time)?;
    tx.commit().map_err(error)
}
fn query(
    db: &Connection,
    query: Query,
    identity_prefix: Option<&str>,
    storage_error: Option<String>,
    dropped: u64,
) -> Result<Snapshot, String> {
    let time = now();
    let until = query.until.unwrap_or(time);
    let since = query.since.unwrap_or(until.saturating_sub(DAY));
    if until > i64::MAX as u64
        || since >= until
        || until - since > 31 * DAY
        || query.application.as_ref().is_some_and(|v| v.len() > 1100)
        || query.resolution_ms.is_some_and(|v| !matches!(v, QUARTER_HOUR | HOUR | DAY))
    {
        return Err("Select a valid time range within 31 days.".into());
    }
    let since = since / MINUTE * MINUTE;
    let until = until.div_ceil(MINUTE) * MINUTE;
    let resolution = query.resolution_ms.unwrap_or(if until - since <= 2 * DAY {
        HOUR
    } else {
        DAY
    });
    let started_at = meta(db, "started")?;
    let pruned = meta(db, "pruned")?.unwrap_or(0);
    let mut result = Snapshot {
        enabled: meta(db, "enabled")? == Some(1),
        since,
        until,
        resolution_ms: resolution,
        started_at,
        available_since: started_at.map(|t| t.max(pruned)),
        persisted_at: meta(db, "persisted")?,
        storage_error,
        dropped,
        interrupted: meta(db, "interrupted")? == Some(1),
        evicted: meta(db, "evicted")?.unwrap_or(0),
        truncated: false,
        rows: Vec::new(),
        totals: Vec::new(),
        history: Vec::new(),
        routes: Vec::new(),
    };
    let deadline = Instant::now() + Duration::from_millis(500);
    db.progress_handler(2000, Some(move || Instant::now() > deadline));
    let read: Result<(), String> = (|| {
        let stats = |r: &rusqlite::Row<'_>, at: usize| -> rusqlite::Result<Stats> {
            Ok(Stats {
                connections: r.get(at)?,
                upload_bytes: r.get(at + 1)?,
                download_bytes: r.get(at + 2)?,
                connected: r.get(at + 3)?,
                connect_failed: r.get(at + 4)?,
                cancelled: r.get(at + 5)?,
                transfer_errors: r.get(at + 6)?,
            })
        };
        let row = |r: &rusqlite::Row<'_>| {
            Ok(Row {
                application: r.get(0)?,
                name: r.get(1)?,
                identifier: r.get(2)?,
                route: r.get(3)?,
                stats: stats(r, 4)?,
            })
        };
        let mut statement = db.prepare(&format!("SELECT b.application,b.name,b.identifier,b.route,sum(b.connections),sum(b.upload),sum(b.download),sum(b.connected),sum(b.connect_failed),sum(b.cancelled),sum(b.transfer_errors)
            FROM current_usage_buckets b WHERE b.time>=?1 AND b.time<?2 AND (?3 IS NULL OR b.application=?3) AND (?4 IS NULL OR substr(b.application,1,length(?4))=?4) AND (?5 IS NULL OR b.route=?5) AND (?6 OR {})
            GROUP BY b.application,b.route ORDER BY sum(b.upload)+sum(b.download) DESC,b.application,b.route LIMIT 2049", applications_only(4))).map_err(error)?;
        result.rows = statement
            .query_map(
                params![
                    since,
                    until,
                    query.application,
                    identity_prefix,
                    query.route,
                    query.breakdown
                ],
                row,
            )
            .map_err(error)?
            .collect::<Result<_, _>>()
            .map_err(error)?;
        let mut statement = db.prepare(&format!("SELECT application,name,identifier,route,connections,upload,download,connected,connect_failed,cancelled,transfer_errors FROM current_usage_totals WHERE (?1 IS NULL OR application=?1) AND (?2 IS NULL OR substr(application,1,length(?2))=?2) AND (?3 IS NULL OR route=?3) AND (?4 OR {}) ORDER BY upload+download DESC,application,route LIMIT 2049", applications_only(2))).map_err(error)?;
        result.totals = statement
            .query_map(
                params![
                    query.application,
                    identity_prefix,
                    query.route,
                    query.breakdown
                ],
                row,
            )
            .map_err(error)?
            .collect::<Result<_, _>>()
            .map_err(error)?;
        let mut statement = db.prepare(&format!("SELECT time/?1*?1,route,sum(connections),sum(upload),sum(download),sum(connected),sum(connect_failed),sum(cancelled),sum(transfer_errors) FROM current_usage_buckets WHERE time>=?2 AND time<?3 AND (?4 IS NULL OR application=?4) AND (?5 IS NULL OR substr(application,1,length(?5))=?5) AND (?6 IS NULL OR route=?6) AND {} GROUP BY time/?1,route ORDER BY time/?1,route", applications_only(5))).map_err(error)?;
        result.routes = statement
            .query_map(
                params![
                    resolution,
                    since,
                    until,
                    query.application,
                    identity_prefix,
                    query.route
                ],
                |r| {
                    Ok(RoutePoint {
                        time: r.get(0)?,
                        route: r.get(1)?,
                        stats: stats(r, 2)?,
                    })
                },
            )
            .map_err(error)?
            .collect::<Result<_, _>>()
            .map_err(error)?;
        for point in &result.routes {
            match result.history.last_mut() {
                Some(last) if last.time == point.time => last.stats.merge(&point.stats),
                _ => result.history.push(Point {
                    time: point.time,
                    stats: point.stats.clone(),
                }),
            }
        }
        result.truncated = result.rows.len() > 2048 || result.totals.len() > 2048;
        result.rows.truncate(2048);
        result.totals.truncate(2048);
        Ok(())
    })();
    db.progress_handler(0, None::<fn() -> bool>);
    read?;
    Ok(result)
}

struct Worker {
    rules: bool,
    store: Option<Store>,
    collector: Arc<Collector>,
    pending: Pending,
    instance: String,
    sequence: u64,
    dropped: u64,
    base_dropped: u64,
    storage_error: Option<String>,
    last_flush: Instant,
}
impl Worker {
    /// Breaks down application usage by destination region; region data is loaded only after statistics are enabled.
    fn load_regions(&self) {
        if self.rules || self.collector.has_region_lookup() {
            return;
        }
        match geo::IpLookup::regions() {
            Ok(lookup) => self.collector.set_region_lookup(move |ip| {
                let info = lookup.lookup(ip);
                if info.lan { Some("LAN".into()) } else { info.country }
            }),
            Err(e) => tracing::warn!(error = %e, "Region data is unavailable; usage statistics will omit region breakdowns"),
        }
    }
    fn lost(&self) -> u64 {
        self.base_dropped + self.dropped + self.collector.dropped.load(Ordering::Relaxed)
    }
    fn flush(&mut self) -> Result<(), String> {
        if self.store.is_none() {
            return Err("Statistics are temporarily unavailable; try again later.".into());
        }
        let time = now();
        collect(&self.collector, &mut self.pending, &mut self.dropped, time);
        let lost = self.lost();
        let db = &mut self.store.as_mut().ok_or("Statistics are temporarily unavailable; try again later.")?.db;
        if self.pending.is_empty() && meta(db, "dropped")? == Some(lost) {
            // Keep expiring old trends while paused or idle so retention does not depend on future traffic.
            if meta(db, "persisted")?.is_some()
                && time.saturating_sub(meta(db, "maintained")?.unwrap_or(0)) >= 60 * MINUTE
            {
                let tx = db.transaction().map_err(error)?;
                trim(&tx, time)?;
                set(&tx, "maintained", time)?;
                tx.commit().map_err(error)?;
            }
            self.last_flush = Instant::now();
            return Ok(());
        }
        write(db, &self.pending, &self.instance, self.sequence, lost, time)?;
        self.pending.clear();
        self.sequence += 1;
        self.last_flush = Instant::now();
        Ok(())
    }
    fn request(&mut self, request: Request, identity_prefix: Option<&str>) -> Result<Snapshot, String> {
        let mut query_options = Query::default();
        match request {
            Request::Read { query } => {
                query_options = query;
                self.storage_error = self.flush().err();
            }
            Request::Configure { enabled } => {
                // Failures flushing pending stats must not block pausing; commit the toggle independently.
                let flush_error = self.flush().err();
                let db = &mut self.store.as_mut().ok_or("Statistics are temporarily unavailable")?.db;
                let tx = db.transaction().map_err(error)?;
                set(&tx, "enabled", u64::from(enabled))?;
                if enabled && meta(&tx, "started")?.is_none() {
                    set(&tx, "started", now())?;
                }
                tx.commit().map_err(error)?;
                if enabled {
                    self.load_regions();
                }
                self.collector.set_enabled(enabled);
                self.storage_error = flush_error;
            }
            Request::Clear => {
                let db = &mut self.store.as_mut().ok_or("Statistics are temporarily unavailable")?.db;
                let tx = db.transaction().map_err(error)?;
                tx.execute_batch("DELETE FROM usage_totals WHERE dataset=(SELECT id FROM usage_scope); DELETE FROM usage_commits WHERE dataset=(SELECT id FROM usage_scope); DELETE FROM usage_metadata WHERE dataset=(SELECT id FROM usage_scope) AND name IN ('started','persisted','pruned');").map_err(error)?;
                for name in ["dropped", "evicted", "interrupted"] {
                    set(&tx, name, 0)?;
                }
                if self.collector.enabled() {
                    set(&tx, "started", now())?;
                }
                tx.commit().map_err(error)?;
                crate::storage::reclaim_sqlite_space(db);
                // Discard stale pending data only after clear commits, preserving subsequent atomic increments from active connections.
                self.pending.clear();
                self.collector.drain();
                self.collector.dropped.store(0, Ordering::Relaxed);
                self.dropped = 0;
                self.base_dropped = 0;
                self.storage_error = None;
            }
        }
        let db = &self.store.as_ref().ok_or("Statistics are temporarily unavailable; try again later.")?.db;
        query(db, query_options, identity_prefix, self.storage_error.clone(), self.lost())
    }
}
fn run(
    path: PathBuf,
    collector: Arc<Collector>,
    commands: mpsc::Receiver<Command>,
    ready: mpsc::SyncSender<()>,
    sink: crate::events::Sink,
    rules: bool,
) {
    let mut worker = Worker {
        rules,
        store: None,
        collector,
        pending: Default::default(),
        instance: session::instance_id(),
        sequence: 1,
        dropped: 0,
        base_dropped: 0,
        storage_error: None,
        last_flush: Instant::now(),
    };
    let mut observer = crate::events::Observer::new(
        sink,
        if rules {
            crate::events::Source::RuleUsage
        } else {
            crate::events::Source::ApplicationUsage
        },
    );
    let initialize = |worker: &mut Worker| -> Result<(), String> {
        let store = open_dataset(&path, rules)?;
        let enabled = meta(&store.db, "enabled")? == Some(1);
        let tx = store.db.unchecked_transaction().map_err(error)?;
        if meta(&tx, "clean")? == Some(0) {
            set(&tx, "interrupted", 1)?;
        }
        set(&tx, "clean", 0)?;
        tx.execute(
            "DELETE FROM usage_commits WHERE dataset=(SELECT id FROM usage_scope)",
            [],
        )
        .map_err(error)?;
        tx.commit().map_err(error)?;
        worker.base_dropped = meta(&store.db, "dropped")?.unwrap_or(0);
        worker.store = Some(store);
        // When rebuilding the worker in the same process, the old collector's dropped count is already persisted and must not be double-counted.
        worker.collector.dropped.store(0, Ordering::Relaxed);
        if enabled {
            worker.load_regions();
        }
        worker.collector.set_enabled(enabled);
        Ok(())
    };
    worker.storage_error = initialize(&mut worker).err();
    let _ = ready.send(());
    loop {
        if worker.store.is_some() {
            collect(
                &worker.collector,
                &mut worker.pending,
                &mut worker.dropped,
                now(),
            );
        }
        let command = commands.recv_timeout(Duration::from_secs(1));
        let stop = matches!(
            command,
            Ok(Command::Stop) | Err(mpsc::RecvTimeoutError::Disconnected)
        );
        match command {
            Ok(Command::Request(request, identity_prefix, reply)) => {
                let result = worker.request(request, identity_prefix.as_deref());
                let _ = reply.send(result);
            }
            Ok(Command::Flush(reply)) => {
                worker.storage_error = worker.flush().err();
                let _ = reply.send(());
            }
            _ => {}
        }
        if stop {
            if worker.store.is_some() {
                worker.collector.set_enabled(false);
            }
            if worker.flush().is_ok() {
                if let Some(store) = &worker.store {
                    let _ = set(&store.db, "clean", 1);
                }
            }
            break;
        }
        if worker.last_flush.elapsed() >= Duration::from_secs(5) {
            if worker.store.is_none() {
                worker.storage_error = initialize(&mut worker).err();
            }
            worker.storage_error = worker.flush().err();
            worker.last_flush = Instant::now();
        }
        observer.update(worker.storage_error.is_some(), worker.lost());
    }
}

#[cfg(test)]
mod tests;
