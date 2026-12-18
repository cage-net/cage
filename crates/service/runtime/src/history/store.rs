use super::{Page, Query, Request};
use crate::observation_db::Dataset;
use rusqlite::{Connection, OptionalExtension, params};
use session::{ConnectionItem, SessionManager};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RETENTION: u64 = 7 * 24 * 60 * 60 * 1000;
const DETAIL_RETENTION: u64 = 24 * 60 * 60 * 1000;
const BATCH: usize = 128;

/// Fields already promoted to dedicated columns or dictionary tables and excluded from `extra`.
const COLUMNS: [&str; 16] = [
    "instanceId", "id", "transport", "startTime", "route", "status", "targetHost", "domain",
    "queryDomain", "appName", "appIdentifier", "appPath", "quality", "runtimeName", "capabilities",
    "backend",
];
const SELECT: &str = "SELECT c.extra,i.value,c.id,c.transport,c.started,c.route,c.status,c.host,
    c.domain,c.query_domain,a.name,a.identifier,a.path,q.value,p.value,c.detail,c.seq FROM connections c
    JOIN instances i ON i.id=c.instance JOIN applications a ON a.id=c.application
    JOIN profiles p ON p.id=c.profile LEFT JOIN identities q ON q.id=c.identity";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

enum Command {
    Query(Request, mpsc::SyncSender<Result<Page, String>>),
    Stop,
}

pub struct History {
    sender: mpsc::SyncSender<Command>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl History {
    pub fn start(directory: &Path, manager: Arc<SessionManager>) -> Self { Self::start_observed(directory, manager, Default::default()) }
    pub(crate) fn start_observed(directory: &Path, manager: Arc<SessionManager>, sink: crate::events::Sink) -> Self {
        let (sender, receiver) = mpsc::sync_channel(8);
        let (ready, initialized) = mpsc::sync_channel(1);
        let startup_gap = Arc::new(AtomicBool::new(false));
        let worker_gap = startup_gap.clone();
        let path = directory.join(crate::observation_db::HISTORY);
        let budget = Dataset::Connections.budget_mib();
        let worker = std::thread::Builder::new()
            .name("cage-history".into())
            .spawn(move || run(path, manager, receiver, budget, ready, worker_gap, sink))
            .expect("failed to start connection history thread");
        if initialized.recv_timeout(Duration::from_secs(3)).is_err() {
            startup_gap.store(true, Ordering::Release);
            tracing::warn!("connection history initialization delayed; early records may be missing");
        }
        Self {
            sender,
            worker: Mutex::new(Some(worker)),
        }
    }

    pub fn query(&self, request: Request) -> Result<Page, String> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Query(request, sender))
            .map_err(|_| "Connection history query is busy".to_owned())?;
        receiver
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "Connection history query timed out".to_owned())?
    }
}

impl Drop for History {
    fn drop(&mut self) {
        let _ = self.sender.send(Command::Stop);
        if let Some(worker) = self.worker.get_mut().unwrap().take() {
            let _ = worker.join();
        }
    }
}

fn open(path: &Path) -> Result<Connection, String> {
    let db = Dataset::Connections.open(path, false)?;
    // A single daemon owns connection history collection exclusively; unfinished rows indicate interrupted observation, not network failure.
    db.execute_batch("BEGIN IMMEDIATE;
        UPDATE metadata SET value=1 WHERE name='interrupted' AND ((SELECT value FROM metadata WHERE name='clean')=0 OR EXISTS(SELECT 1 FROM connections WHERE status='active'));
        UPDATE connections SET status='interrupted' WHERE status='active';
        UPDATE metadata SET value=0 WHERE name='clean'; COMMIT;").map_err(|e| e.to_string())?;
    Ok(db)
}

fn metadata(db: &Connection, name: &str) -> Result<u64, String> {
    db.query_row("SELECT value FROM metadata WHERE name=?", [name], |r| {
        r.get(0)
    })
    .map_err(|e| e.to_string())
}

fn clear(db: &mut Connection) -> Result<(), String> {
    let tx = db.transaction().map_err(|e| e.to_string())?;
    tx.execute_batch(
        "DELETE FROM connections; DELETE FROM instances; DELETE FROM profiles;
        DELETE FROM identities; DELETE FROM applications;",
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "UPDATE metadata SET value=0 WHERE name IN ('dropped','evicted','persisted','interrupted')",
        [],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    crate::storage::reclaim_sqlite_space(db);
    Ok(())
}

fn write_batch(db: &mut Connection, batch: &[Vec<u8>], dropped: u64) -> rusqlite::Result<()> {
    let time = now();
    let tx = db.transaction()?;
    for bytes in batch {
        let item: ConnectionItem = serde_json::from_slice(bytes).map_err(json)?;
        store(&tx, item, time)?;
    }
    tx.execute("UPDATE metadata SET value=? WHERE name='persisted'", [time])?;
    tx.execute(
        "UPDATE metadata SET value=? WHERE name='dropped'",
        [dropped],
    )?;
    tx.commit()
}

fn json(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(error))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Profile<'a> {
    runtime_name: &'a str,
    capabilities: &'a session::Capabilities,
    backend: session::Backend,
}

fn store(db: &Connection, mut item: ConnectionItem, updated: u64) -> rusqlite::Result<()> {
    let detail = item
        .timing
        .take()
        .map(|s| serde_json::to_string(&s))
        .transpose()
        .map_err(json)?;
    let instance = intern(db, "instances", &["value"], params![item.instance_id])?;
    let profile = serde_json::to_string(&Profile {
        runtime_name: &item.runtime_name,
        capabilities: &item.capabilities,
        backend: item.flow.backend,
    })
    .map_err(json)?;
    let profile = intern(db, "profiles", &["value"], params![profile])?;
    let identity = match &item.flow.quality {
        Some(quality) => Some(intern(
            db,
            "identities",
            &["value", "proxy", "revision"],
            params![serde_json::to_string(quality).map_err(json)?, quality.id, quality.revision],
        )?),
        None => None,
    };
    let flow = &item.flow;
    let key = [&flow.app_identifier, &flow.app_path, &flow.app_name]
        .into_iter()
        .find(|value| !value.is_empty())
        .map_or("", |value| value.as_str());
    let application = intern(
        db,
        "applications",
        &["name", "identifier", "path", "key"],
        params![flow.app_name, flow.app_identifier, flow.app_path, key],
    )?;
    let serde_json::Value::Object(mut extra) = serde_json::to_value(&item).map_err(json)? else {
        unreachable!("connection item must serialize to a JSON object");
    };
    for column in COLUMNS {
        extra.remove(column);
    }
    db.prepare_cached("INSERT INTO connections
        (instance,id,started,updated,status,failed,route,transport,host,domain,query_domain,application,identity,profile,extra,detail)
        VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
        ON CONFLICT(instance,id) DO UPDATE SET
        updated=excluded.updated, status=excluded.status, failed=excluded.failed, route=excluded.route,
        transport=excluded.transport, host=excluded.host, domain=excluded.domain, query_domain=excluded.query_domain,
        application=excluded.application, identity=excluded.identity, profile=excluded.profile,
        extra=excluded.extra, detail=excluded.detail
        WHERE connections.status='active'")?
    .execute(params![
        instance,
        item.id,
        item.start_time,
        updated,
        item.status,
        item.error.is_some(),
        item.route,
        item.transport,
        flow.target_host,
        flow.domain,
        flow.query_domain,
        application,
        identity,
        profile,
        serde_json::to_string(&extra).map_err(json)?,
        detail
    ])?;
    Ok(())
}

/// Returns the ID for a dictionary entry, inserting it if absent.
fn intern(
    db: &Connection,
    table: &str,
    columns: &[&str],
    values: impl rusqlite::Params + Copy,
) -> rusqlite::Result<i64> {
    let filter = columns
        .iter()
        .map(|c| format!("{c}=?"))
        .collect::<Vec<_>>()
        .join(" AND ");
    if let Some(id) = db
        .prepare_cached(&format!("SELECT id FROM {table} WHERE {filter}"))?
        .query_row(values, |r| r.get(0))
        .optional()?
    {
        return Ok(id);
    }
    db.prepare_cached(&format!(
        "INSERT INTO {table}({}) VALUES ({})",
        columns.join(","),
        vec!["?"; columns.len()].join(",")
    ))?
    .execute(values)?;
    Ok(db.last_insert_rowid())
}

/// Evicts older rows before writing when the capacity budget is reached; only returns an error if nothing can be evicted.
fn persist(
    db: &mut Connection,
    batch: &[Vec<u8>],
    dropped: u64,
    budget: u32,
    capacity: &mut crate::observation_db::Capacity,
) -> rusqlite::Result<()> {
    for _ in 0..64 {
        if !capacity.reached(
            db,
            (u64::from(budget) * 1024 * 1024).saturating_sub(128 * 4096),
        )? {
            match write_batch(db, batch, dropped) {
                Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) => {}
                result => return result,
            }
        }
        if !maintain(db, true).is_ok_and(|freed| freed > 0) {
            break;
        }
    }
    write_batch(db, batch, dropped)
}

fn maintain(db: &Connection, pressure: bool) -> Result<usize, String> {
    let tx = db.unchecked_transaction().map_err(|e| e.to_string())?;
    let details = if pressure {
        tx.execute("UPDATE connections SET detail=NULL WHERE seq IN (SELECT seq FROM connections WHERE detail IS NOT NULL ORDER BY updated LIMIT 128)",[]).map_err(|e|e.to_string())?
    } else {
        0
    };
    let count = if pressure && details > 0 {
        0
    } else if pressure {
        tx.execute("DELETE FROM connections WHERE seq IN (SELECT seq FROM connections ORDER BY (status='active'),seq LIMIT 512)", [])
            .map_err(|e|e.to_string())?
    } else {
        tx.execute("DELETE FROM connections WHERE seq IN (SELECT seq FROM connections WHERE started<?1 AND updated<?1 ORDER BY started LIMIT 512)", [now().saturating_sub(RETENTION)])
            .map_err(|e|e.to_string())?
    };
    // Track eviction counts separately; pruning never touches the quality statistics database.
    tx.execute(
        "UPDATE metadata SET value=value+? WHERE name='evicted'",
        [count as u64],
    )
    .map_err(|e| e.to_string())?;
    tx.execute("UPDATE connections SET detail=NULL WHERE seq IN (SELECT seq FROM connections WHERE detail IS NOT NULL AND updated<? LIMIT 512)", [now().saturating_sub(DETAIL_RETENTION)]).map_err(|e| e.to_string())?;
    // Runtime profiles only vary by version and backend, so their cardinality stays tiny and does not need pruning.
    tx.execute_batch("DELETE FROM applications WHERE NOT EXISTS (SELECT 1 FROM connections WHERE application=applications.id);
        DELETE FROM identities WHERE NOT EXISTS (SELECT 1 FROM connections WHERE identity=identities.id);
        DELETE FROM instances WHERE NOT EXISTS (SELECT 1 FROM connections WHERE instance=instances.id);")
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    crate::storage::incremental_vacuum(db, 32)
        .and_then(|()| db.execute_batch("PRAGMA wal_checkpoint(PASSIVE)"))
        .map_err(|e| e.to_string())?;
    Ok(details + count)
}

fn decode(row: &rusqlite::Row, detail: bool) -> Result<ConnectionItem, String> {
    use serde_json::Value;
    fn text(row: &rusqlite::Row, index: usize) -> Result<Option<String>, String> {
        row.get(index).map_err(|e| e.to_string())
    }
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_str(&text(row, 0)?.unwrap_or_default()).map_err(|e| e.to_string())?;
    for (index, key) in [
        (1, "instanceId"),
        (2, "id"),
        (3, "transport"),
        (5, "route"),
        (6, "status"),
        (7, "targetHost"),
        (8, "domain"),
        (9, "queryDomain"),
        (10, "appName"),
        (11, "appIdentifier"),
        (12, "appPath"),
    ] {
        if let Some(value) = text(row, index)? {
            map.insert(key.into(), Value::String(value));
        }
    }
    let started: u64 = row.get(4).map_err(|e| e.to_string())?;
    map.insert("startTime".into(), started.into());
    if let Some(quality) = text(row, 13)? {
        map.insert(
            "quality".into(),
            serde_json::from_str(&quality).map_err(|e| e.to_string())?,
        );
    }
    let profile: serde_json::Map<String, Value> =
        serde_json::from_str(&text(row, 14)?.unwrap_or_default()).map_err(|e| e.to_string())?;
    map.extend(profile);
    let mut item: ConnectionItem =
        serde_json::from_value(Value::Object(map)).map_err(|e| e.to_string())?;
    item.route_kind = Some(item.route_kind());
    if let Some(name) = &item.flow.outbound_name {
        flow::RouteTrace::resolve_pass_fallback(&mut item.flow.route_trace, name);
    }
    if item.status == "interrupted" {
        item.status_text = "Interrupted".into();
        item.status_code = Some("interrupted".into());
        item.end_time = None;
    } else if item.status_code.is_none() {
        item.status_code = session::status_code_for_reason(&item.status_text).map(str::to_owned);
    }
    if detail {
        item.timing = text(row, 15)?
            .map(|value| serde_json::from_str(&value))
            .transpose()
            .map_err(|e| e.to_string())?;
    }
    Ok(item)
}

fn list(db: &Connection, query: Query) -> Result<(Vec<ConnectionItem>, Option<i64>), String> {
    let limit = query.limit.unwrap_or(100).clamp(1, 100) as usize;
    if query.since.zip(query.until).is_some_and(|(s, u)| s > u)
        || query.before.is_some_and(|v| v <= 0)
        || [
            query.application.as_ref(),
            query.proxy_id.as_ref(),
            query.revision.as_ref(),
            query.search.as_ref(),
            query.route.as_ref(),
            query.status.as_ref(),
            query.transport.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| s.len() > 2048)
    {
        return Err("Invalid connection history query".into());
    }
    let resolved_route_kind = query.route_kind.or_else(|| {
        query.route.as_deref().and_then(|value| {
            let kind = session::RouteKind::from_legacy_label(value);
            (kind != session::RouteKind::Unknown).then_some(kind)
        })
    });
    let (route_primary, route_legacy, match_observed) = match resolved_route_kind {
        Some(kind) => (
            Some(kind.label().to_owned()),
            Some(kind.legacy_label().to_owned()),
            i64::from(kind == session::RouteKind::Pass),
        ),
        None => (query.route.clone(), query.route.clone(), 0),
    };
    let mut statement = db.prepare_cached(&format!("{SELECT} WHERE
        (?1 IS NULL OR c.seq<?1) AND (?2 IS NULL OR c.started>=?2) AND (?3 IS NULL OR c.started<=?3)
        AND (?4 IS NULL OR c.application IN (SELECT id FROM applications WHERE key=?4))
        AND (?5 IS NULL OR c.identity IN (SELECT id FROM identities WHERE proxy=?5))
        AND (?6 IS NULL OR c.identity IN (SELECT id FROM identities WHERE revision=?6))
        AND (?7 IS NULL OR c.transport=?7) AND (?8 IS NULL OR c.status=?8)
        AND (?9 IS NULL OR c.route=?9 OR c.route=?13 OR (?14=1 AND c.status='observed'))
        AND (?10 IS NULL OR instr(lower(c.host||' '||coalesce(c.domain,'')||' '||coalesce(c.query_domain,'')),lower(?10))>0
          OR instr(lower(a.name||' '||a.identifier||' '||a.path),lower(?10))>0)
        AND (?12 IS NULL OR c.failed=?12)
        ORDER BY c.seq DESC LIMIT ?11")).map_err(|e| e.to_string())?;
    let mut rows = statement
        .query(params![
            query.before,
            query.since,
            query.until,
            query.application,
            query.proxy_id,
            query.revision,
            query.transport,
            query.status,
            route_primary,
            query.search.filter(|s| !s.is_empty()),
            limit + 1,
            query.failed,
            route_legacy,
            match_observed
        ])
        .map_err(|e| e.to_string())?;
    let mut items = Vec::new();
    let mut last = None;
    let mut more = false;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        if items.len() == limit {
            more = true;
            break;
        }
        // Lists include summaries only (~1 MiB max); full timelines are fetched on demand.
        items.push(decode(row, false)?);
        last = Some(row.get::<_, i64>(16).map_err(|e| e.to_string())?);
    }
    Ok((items, if more { last } else { None }))
}

fn query(
    db: &Connection,
    request: Request,
    error: Option<String>,
    dropped: u64,
) -> Result<Page, String> {
    let mut page = Page {
        enabled: metadata(db, "enabled")? != 0,
        storage_error: error,
        dropped,
        evicted: metadata(db, "evicted")?,
        interrupted: metadata(db, "interrupted")? != 0,
        persisted_at: Some(metadata(db, "persisted")?).filter(|v| *v != 0),
        available_since: db
            .query_row("SELECT min(started) FROM connections", [], |r| r.get(0))
            .map_err(|e| e.to_string())?,
        items: Vec::new(),
        next: None,
        detail: None,
    };
    match request {
        Request::List { query } => {
            (page.items, page.next) = list(db, query)?;
        }
        Request::Detail { instance_id, id } => {
            if instance_id.len() > 128 || id.len() > 128 {
                return Err("Invalid connection ID".into());
            }
            page.detail = db
                .prepare_cached(&format!(
                    "{SELECT} WHERE c.instance=(SELECT id FROM instances WHERE value=?) AND c.id=?"
                ))
                .and_then(|mut statement| {
                    statement
                        .query_row(params![instance_id, id], |row| Ok(decode(row, true)))
                        .optional()
                })
                .map_err(|e| e.to_string())?
                .transpose()?;
        }
        _ => {}
    }
    Ok(page)
}

fn run(
    path: PathBuf,
    manager: Arc<SessionManager>,
    receiver: mpsc::Receiver<Command>,
    budget: u32,
    ready: mpsc::SyncSender<()>,
    startup_gap: Arc<AtomicBool>,
    sink: crate::events::Sink,
) {
    let mut observer = crate::events::Observer::new(sink, crate::events::Source::History);
    let collector = &manager.history;
    let (_ownership, mut db) = match Dataset::Connections
        .claim_writer(&path)
        .and_then(|guard| open(&path).map(|db| (guard, db)))
    {
        Ok(pair) => pair,
        Err(error) => {
            observer.update(true, 0);
            tracing::error!(%error, "connection history unavailable");
            let _ = ready.send(());
            // Keep returning controlled error responses on startup failure instead of buffering history unboundedly in memory.
            while let Ok(command) = receiver.recv() {
                match command {
                    Command::Query(_, reply) => {
                        let _ = reply.send(Err("Connection history is unavailable; check runtime logs".into()));
                    }
                    Command::Stop => break,
                }
            }
            return;
        }
    };
    collector.enable(metadata(&db, "enabled").unwrap_or(0) != 0);
    let _ = ready.send(());
    let mut capacity = crate::observation_db::Capacity::new(Dataset::Connections);
    let mut base_dropped = metadata(&db, "dropped").unwrap_or(0);
    let mut saved_dropped = base_dropped;
    let mut error = None;
    let mut pending = Vec::new();
    let mut sample_after = 0;
    let mut sampled = Instant::now();
    let mut maintenance = Instant::now() - Duration::from_secs(60);
    let mut commit = Instant::now();
    let mut stopping = false;
    let mut stop_deadline = None;
    let mut immediate = false;
    loop {
        if startup_gap.load(Ordering::Acquire)
            && db
                .execute("UPDATE metadata SET value=1 WHERE name='interrupted'", [])
                .is_ok()
        {
            startup_gap.store(false, Ordering::Release);
        }
        let command = receiver.recv_timeout(if immediate {
            Duration::ZERO
        } else {
            Duration::from_millis(100)
        });
        immediate = false;
        match command {
            Ok(Command::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                collector.enable(false);
                stopping = true;
                stop_deadline.get_or_insert(Instant::now() + Duration::from_secs(2));
            }
            Ok(Command::Query(request, reply)) => {
                let result = match &request {
                    Request::Settings {
                        enabled: Some(enabled),
                    } => db
                        .execute(
                            "UPDATE metadata SET value=? WHERE name='enabled'",
                            [*enabled as u8],
                        )
                        .map_err(|e| e.to_string())
                        .map(|_| collector.enable(*enabled)),
                    Request::Clear => clear(&mut db).map(|_| {
                        collector.enable(false);
                        pending.clear();
                        collector.discard();
                        startup_gap.store(false, Ordering::Release);
                        base_dropped = 0;
                        saved_dropped = 0;
                        collector.dropped.store(0, Ordering::Relaxed);
                        error = None;
                    }),
                    _ => Ok(()),
                }
                .and_then(|()| {
                    let deadline = Instant::now() + Duration::from_millis(250);
                    db.progress_handler(2000, Some(move || Instant::now() > deadline));
                    let result = query(
                        &db,
                        request,
                        error.clone(),
                        base_dropped + collector.dropped.load(Ordering::Relaxed),
                    )
                    .map(|mut page| {
                        page.interrupted |= startup_gap.load(Ordering::Acquire);
                        page
                    })
                    .map_err(|message| {
                        if message == "interrupted" {
                            "Connection history query timed out; narrow the query range".into()
                        } else {
                            message
                        }
                    });
                    db.progress_handler(0, None::<fn() -> bool>);
                    result
                });
                collector.enable(metadata(&db, "enabled").unwrap_or(0) != 0);
                let _ = reply.send(result);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if !stopping && collector.enabled() && sampled.elapsed() >= Duration::from_secs(1) {
            sample_after = manager.sample_history(sample_after, BATCH);
            sampled = Instant::now();
        }
        if error.is_none() || pending.is_empty() {
            let mut bytes: usize = pending.iter().map(Vec::len).sum();
            while pending.len() < BATCH && bytes + 64 * 1024 <= 2 * 1024 * 1024 {
                let mut next = collector.drain(1);
                let Some(item) = next.pop() else {
                    break;
                };
                bytes += item.len();
                pending.push(item);
            }
        }
        if (!pending.is_empty()
            || base_dropped + collector.dropped.load(Ordering::Relaxed) != saved_dropped)
            && (stopping
                || pending.len() == BATCH && error.is_none()
                || commit.elapsed() >= Duration::from_secs(1))
        {
            let dropped = base_dropped + collector.dropped.load(Ordering::Relaxed);
            let result = persist(&mut db, &pending, dropped, budget, &mut capacity);
            match result {
                Ok(()) => {
                    immediate = pending.len() == BATCH;
                    pending.clear();
                    saved_dropped = dropped;
                    error = None;
                }
                Err(failure) => {
                    let message = failure.to_string();
                    if error.as_ref() != Some(&message) {
                        tracing::warn!(%message, "failed to persist connection history");
                    }
                    // Retain the pending batch and retry later.
                    error = Some(message);
                }
            }
            commit = Instant::now();
        }
        observer.update(error.is_some(),collector.dropped.load(Ordering::Relaxed));
        if maintenance.elapsed() >= Duration::from_secs(60) {
            if let Err(message) = maintain(&db, false) {
                error = Some(message);
            }
            maintenance = Instant::now();
        }
        if stopping {
            if pending.is_empty() {
                pending = collector.drain(BATCH);
            }
            if pending.is_empty() || stop_deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
        }
    }
    if pending.is_empty() && error.is_none() {
        let _ = db.execute("UPDATE metadata SET value=1 WHERE name='clean'", []);
    }
    let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("cage-history-{}", session::instance_id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> PathBuf {
            self.0.join(crate::observation_db::HISTORY)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn manager() -> Arc<SessionManager> {
        let manager = Arc::new(SessionManager::default());
        manager.history.enable(true);
        manager
    }
    fn flow() -> session::ConnectionMeta {
        session::ConnectionMeta {
            target_host: "example.test".into(),
            target_port: 443,
            app_identifier: "rs.cage.test".into(),
            ..Default::default()
        }
    }
    fn drain(db: &mut Connection, manager: &SessionManager) {
        loop {
            let batch = manager.history.drain(BATCH);
            if batch.is_empty() {
                break;
            }
            write_batch(db, &batch, manager.history.dropped.load(Ordering::Relaxed)).unwrap();
        }
    }

    #[test]
    fn complete_history_exceeds_memory_ring_and_final_records_never_regress() {
        let directory = Directory::new();
        let mut db = open(&directory.path()).unwrap();
        let manager = manager();
        let first = manager.create_active(flow::Transport::Tcp, flow(), "proxy", true);
        let start = manager.history.drain(1);
        first.record_upload(&[0; 23], &manager);
        first.record_download(47, &manager);
        manager.fail_active(first.id, "Connect failed", "password=secret-token");
        for _ in 0..299 {
            let session = manager.create_active(flow::Transport::Udp, flow(), "proxy", true);
            manager.close_active(session.id, "Closed");
        }
        assert_eq!(manager.snapshot().closed.len(), 200);
        drain(&mut db, &manager);
        // Late start/snapshot events must not overwrite finalized traffic totals; replaying close events is also idempotent.
        write_batch(&mut db, &start, 0).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM connections", [], |r| r
                .get::<_, usize>(0))
                .unwrap(),
            300
        );
        let page = query(
            &db,
            Request::Detail {
                instance_id: manager.instance_id().into(),
                id: first.id.to_string(),
            },
            None,
            0,
        )
        .unwrap();
        let item = page.detail.unwrap();
        assert_eq!((item.upload_bytes, item.download_bytes), (23, 47));
        assert_eq!(item.status, "closed");
        assert_eq!(item.error.as_deref(), Some("Connect failed"));
        assert!(item.timing.is_some());
        assert!(!item.capabilities.can_close);
        let (items, _) = list(&db, Query::default()).unwrap();
        assert!(items.iter().all(|item| item.timing.is_none()));
        drop(db);
        let db = open(&directory.path()).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM connections", [], |r| r
                .get::<_, usize>(0))
                .unwrap(),
            300
        );
    }

    #[test]
    fn older_forwarded_pass_records_show_the_actual_outbound_on_read() {
        let directory = Directory::new();
        let db = open(&directory.path()).unwrap();
        let manager = manager();
        let active = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        manager.close_active(active.id, "Closed");
        let mut item = manager.snapshot().closed.remove(0);
        item.flow.matched_rule = Some("MATCH,PASS".into());
        item.flow.route_trace = Some(Arc::new(serde_json::from_value(serde_json::json!({
            "outbounds": [{"name":"PASS","protocol":"direct"}], "tagRules": [],
            "policy": null, "complete": true
        })).unwrap()));
        store(&db, item, now()).unwrap();
        let item = list(&db, Query::default()).unwrap().0.remove(0);
        assert_eq!(item.flow.matched_rule.as_deref(), Some("MATCH,PASS"));
        assert_eq!(item.flow.route_trace.unwrap().outbounds[0].name.as_ref(), "DIRECT");
    }

    #[test]
    fn restart_marks_unfinished_records_without_fabricating_failure_or_bytes() {
        let directory = Directory::new();
        let mut db = open(&directory.path()).unwrap();
        let first = manager();
        let connection = first.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        connection.record_download(123, &first);
        first.sample_history(0, 128);
        drain(&mut db, &first);
        drop(db);
        let mut db = open(&directory.path()).unwrap();
        let second = manager();
        let newer = second.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        assert_eq!(connection.id, newer.id);
        drain(&mut db, &second);
        let (items, _) = list(&db, Query::default()).unwrap();
        assert_eq!(items.len(), 2);
        let old = items
            .iter()
            .find(|i| i.instance_id == first.instance_id())
            .unwrap();
        assert_eq!(old.status, "interrupted");
        assert!(old.end_time.is_none() && old.error.is_none());
        assert_eq!(old.download_bytes, 123);
    }

    #[test]
    fn cursor_filters_and_clear_preserve_other_database() {
        let directory = Directory::new();
        let mut db = open(&directory.path()).unwrap();
        let manager = manager();
        for _ in 0..205 {
            let s = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
            manager.close_active(s.id, "Closed");
        }
        drain(&mut db, &manager);
        let filter = Query {
            limit: Some(50),
            application: Some("rs.cage.test".into()),
            search: Some("EXAMPLE.TEST".into()),
            ..Default::default()
        };
        let (first, mut cursor) = list(&db, filter.clone()).unwrap();
        let mut ids: std::collections::HashSet<_> = first.iter().map(|i| i.id.clone()).collect();
        let newer = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        drain(&mut db, &manager);
        while let Some(before) = cursor {
            let (items, next) = list(
                &db,
                Query {
                    before: Some(before),
                    ..filter.clone()
                },
            )
            .unwrap();
            for item in items {
                assert!(ids.insert(item.id));
            }
            cursor = next;
        }
        assert_eq!(ids.len(), 205);
        assert!(!ids.contains(&newer.id.to_string()));
        assert!(
            list(
                &db,
                Query {
                    application: Some("other".into()),
                    ..Default::default()
                }
            )
            .unwrap()
            .0
            .is_empty()
        );
        let checks = Dataset::Checks.open(&directory.path(), false).unwrap();
        checks.execute("INSERT INTO check_settings VALUES(1,'{}')", []).unwrap();
        clear(&mut db).unwrap();
        assert!(list(&db, Query::default()).unwrap().0.is_empty());
        assert_eq!(checks.query_row("SELECT value FROM check_settings", [], |r| r.get::<_,String>(0)).unwrap(), "{}");
    }

    #[test]
    fn queue_pressure_is_bounded_and_does_not_block_session_lifecycle() {
        let manager = manager();
        for _ in 0..2000 {
            manager.record_blocked(flow::Transport::Tcp, flow());
        }
        assert!(manager.history.dropped.load(Ordering::Relaxed) > 0);
        let items = manager.history.drain(usize::MAX);
        assert!(
            items.len() <= 1024 && items.iter().map(Vec::len).sum::<usize>() <= 2 * 1024 * 1024
        );
        manager.history.enable(false);
        manager.record_blocked(flow::Transport::Tcp, flow());
        assert!(manager.history.drain(usize::MAX).is_empty());
    }

    #[test]
    fn concurrent_lifecycle_events_do_not_drop_when_queue_has_capacity() {
        let manager = manager();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let manager = &manager;
                scope.spawn(move || {
                    for _ in 0..50 {
                        let s = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
                        manager.close_active(s.id, "Closed");
                    }
                });
            }
        });
        assert_eq!(manager.history.dropped.load(Ordering::Relaxed), 0);
        let directory = Directory::new();
        let mut db = open(&directory.path()).unwrap();
        drain(&mut db, &manager);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM connections WHERE status='closed'",
                [],
                |r| r.get::<_, usize>(0)
            )
            .unwrap(),
            400
        );
    }

    #[test]
    fn oversized_timeline_keeps_final_summary_with_explicit_truncation() {
        let manager = manager();
        manager.record_blocked(flow::Transport::Tcp, flow());
        let mut item: ConnectionItem =
            serde_json::from_slice(&manager.history.drain(1)[0]).unwrap();
        item.timing = Some(outbound::timing::Snapshot {
            stages: (0..1000)
                .map(|id| outbound::timing::Stage {
                    id,
                    parent_id: None,
                    name: "stage-".repeat(256),
                    start_ms: 0.0,
                    duration_ms: 1.0,
                    status: "completed".into(),
                })
                .collect(),
            ..Default::default()
        });
        manager.history.record(item);
        let batch = manager.history.drain(1);
        assert_eq!(batch.len(), 1);
        let item: ConnectionItem = serde_json::from_slice(&batch[0]).unwrap();
        assert_eq!(item.status, "closed");
        let timing = item.timing.unwrap();
        assert!(timing.truncated);
        assert!(timing.stages.len() <= 192);
        assert!(batch[0].len() <= 64 * 1024);
        assert_eq!(manager.history.dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn failed_batch_is_atomic_and_retry_does_not_duplicate_records() {
        let directory = Directory::new();
        let mut db = open(&directory.path()).unwrap();
        let manager = manager();
        manager.record_blocked(flow::Transport::Tcp, flow());
        manager.record_blocked(flow::Transport::Tcp, flow());
        let batch = manager.history.drain(BATCH);
        db.execute_batch("CREATE TRIGGER fail_batch BEFORE INSERT ON connections WHEN NEW.id='2' BEGIN SELECT RAISE(ABORT,'test write failure'); END;").unwrap();
        assert!(write_batch(&mut db, &batch, 7).is_err());
        assert_eq!(
            db.query_row("SELECT count(*) FROM connections", [], |r| r
                .get::<_, usize>(0))
                .unwrap(),
            0
        );
        assert_eq!(metadata(&db, "persisted").unwrap(), 0);
        assert_eq!(metadata(&db, "dropped").unwrap(), 0);
        db.execute_batch("DROP TRIGGER fail_batch").unwrap();
        write_batch(&mut db, &batch, 7).unwrap();
        write_batch(&mut db, &batch, 7).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM connections", [], |r| r
                .get::<_, usize>(0))
                .unwrap(),
            2
        );
        assert_eq!(metadata(&db, "dropped").unwrap(), 7);
    }

    #[test]
    fn capacity_pruning_releases_details_before_summaries_and_reuses_space() {
        let directory = Directory::new();
        let mut db = open(&directory.path()).unwrap();
        let manager = manager();
        for _ in 0..10 {
            manager.record_blocked(flow::Transport::Tcp, flow());
        }
        drain(&mut db, &manager);
        db.execute("UPDATE connections SET detail=?", ["x".repeat(48 * 1024)])
            .unwrap();
        maintain(&db, true).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM connections", [], |r| r
                .get::<_, usize>(0))
                .unwrap(),
            10
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM connections WHERE detail IS NOT NULL",
                [],
                |r| r.get::<_, usize>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(metadata(&db, "evicted").unwrap(), 0);
        maintain(&db, true).unwrap();
        assert_eq!(metadata(&db, "evicted").unwrap(), 10);
        for _ in 0..10 {
            manager.record_blocked(flow::Transport::Tcp, flow());
        }
        drain(&mut db, &manager);
        let pages = db
            .query_row("PRAGMA page_count", [], |r| r.get::<_, u64>(0))
            .unwrap();
        assert!(pages <= 256);
        assert_eq!(
            db.query_row("SELECT count(*) FROM connections", [], |r| r
                .get::<_, usize>(0))
                .unwrap(),
            10
        );
    }

    #[test]
    fn legacy_summaries_migrate_to_columns_without_changing_records() {
        let directory = Directory::new();
        let manager = manager();
        for index in 0..3 {
            let mut flow = flow();
            flow.domain = Some(format!("{index}.example.test"));
            flow.quality = Some(outbound::QualityIdentity {
                id: format!("proxy-{}", index % 2),
                revision: "r1".into(),
                name: "Proxy".into(),
                protocol: "tuic".into(),
                core_version: "0.1.0".into(),
            });
            let s = manager.create_active(flow::Transport::Tcp, flow, "PROXY", false);
            manager.close_active(s.id, "Closed");
        }
        manager.create_active(flow::Transport::Udp, flow(), "DIRECT", false);
        let expected: Vec<ConnectionItem> = manager
            .history
            .drain(BATCH)
            .iter()
            .map(|bytes| serde_json::from_slice(bytes).unwrap())
            .collect();
        {
            let db = Connection::open(directory.0.join("connections.sqlite3")).unwrap();
            db.execute_batch(include_str!("../../migrations/history/0001_initial.sql")).unwrap();
            db.execute_batch("CREATE TABLE migrations(version INTEGER PRIMARY KEY, applied INTEGER NOT NULL);
                INSERT INTO migrations VALUES(1,0); PRAGMA user_version=1;").unwrap();
            for item in &expected {
                db.execute("INSERT INTO connections
                    (instance,id,started,status,failed,application,app_search,proxy,revision,transport,route,target,summary,detail,updated)
                    VALUES (?1,?2,?3,?4,0,'','','','',?5,?6,'',?7,?8,1)
                    ON CONFLICT(instance,id) DO UPDATE SET status=excluded.status,summary=excluded.summary,detail=excluded.detail",
                    params![item.instance_id, item.id, item.start_time, item.status, item.transport, item.route,
                        serde_json::to_string(&ConnectionItem { timing: None, route_kind: None, ..item.clone() }).unwrap(),
                        item.timing.as_ref().map(|t| serde_json::to_string(t).unwrap())]).unwrap();
            }
        }
        let mut db = open(&directory.path()).unwrap();
        let mut migrated = list(&db, Query::default()).unwrap().0;
        migrated.reverse();
        let latest: std::collections::HashMap<_, _> = expected
            .iter()
            .map(|item| (item.id.clone(), item))
            .collect();
        assert_eq!(migrated.len(), latest.len());
        for item in &migrated {
            let mut original = (*latest[&item.id]).clone();
            original.timing = None;
            if original.status == "active" {
                original.status = "interrupted".into();
                original.status_text = "Interrupted".into();
                original.status_code = Some("interrupted".into());
                original.end_time = None;
            }
            assert_eq!(
                serde_json::to_value(item).unwrap(),
                serde_json::to_value(&original).unwrap()
            );
        }
        let count = |db: &Connection, table: &str| {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get::<_, usize>(0))
                .unwrap()
        };
        assert_eq!(
            ["identities", "profiles", "applications"].map(|table| count(&db, table)),
            [2, 1, 1]
        );
        let filtered = list(
            &db,
            Query {
                proxy_id: Some("proxy-0".into()),
                search: Some("0.EXAMPLE".into()),
                ..Default::default()
            },
        )
        .unwrap()
        .0;
        assert_eq!(filtered.len(), 1);
        let mut flow = flow();
        flow.quality = expected[0].flow.quality.clone();
        let s = manager.create_active(flow::Transport::Tcp, flow, "PROXY", false);
        manager.close_active(s.id, "Closed");
        drain(&mut db, &manager);
        assert_eq!(
            ["identities", "profiles", "applications"].map(|table| count(&db, table)),
            [2, 1, 1]
        );
    }

    #[test]
    fn reaching_capacity_evicts_old_records_without_write_failure() {
        let directory = Directory::new();
        let mut db = open(&directory.path()).unwrap();
        let manager = manager();
        let mut capacity = crate::observation_db::Capacity::new(Dataset::Connections);
        for _ in 0..40 {
            for _ in 0..100 {
                manager.record_blocked(flow::Transport::Tcp, flow());
            }
            let batch = manager.history.drain(BATCH);
            persist(&mut db, &batch, 0, 1, &mut capacity).unwrap();
        }
        assert!(metadata(&db, "evicted").unwrap() > 0);
        let pages = db
            .query_row("PRAGMA page_count", [], |r| r.get::<_, u64>(0))
            .unwrap();
        assert!(pages <= 256);
    }

    #[test]
    fn worker_flushes_on_stop_and_persists_recording_preference() {
        let directory = Directory::new();
        let manager = manager();
        let history = History::start(&directory.0, manager.clone());
        history.query(Request::Settings { enabled: None }).unwrap(); // Initialization barrier.
        let session = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        manager.close_active(session.id, "Closed");
        drop(history);
        let history = History::start(&directory.0, manager.clone());
        assert_eq!(
            history
                .query(Request::List {
                    query: Query::default()
                })
                .unwrap()
                .items
                .len(),
            1
        );
        assert!(
            !history
                .query(Request::Settings {
                    enabled: Some(false)
                })
                .unwrap()
                .enabled
        );
        drop(history);
        let history = History::start(&directory.0, manager.clone());
        assert!(
            !history
                .query(Request::Settings { enabled: None })
                .unwrap()
                .enabled
        );
        manager.record_blocked(flow::Transport::Tcp, flow());
        assert!(manager.history.drain(usize::MAX).is_empty());
    }

    #[test]
    fn duplicate_owner_cannot_mark_running_history_interrupted() {
        let directory = Directory::new();
        let first = manager();
        let history = History::start(&directory.0, first.clone());
        history.query(Request::Settings { enabled: None }).unwrap();
        first.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        let other = History::start(&directory.0, manager());
        assert!(
            other
                .query(Request::List {
                    query: Default::default()
                })
                .is_err()
        );
        assert!(first.history.enabled());
        drop(other);
        drop(history);
    }

    #[test]
    fn sigkill_preserves_committed_batch_and_rolls_back_uncommitted_batch() {
        use std::process::{Command, Stdio};
        for stage in ["before", "after"] {
            let directory = Directory::new();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "history::store::tests::crash_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("CAGE_HISTORY_TEST_DIRECTORY", &directory.0)
                .env("CAGE_HISTORY_TEST_STAGE", stage)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !directory.0.join("ready").exists() {
                if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("crash test child process did not become ready");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            child.kill().unwrap();
            child.wait().unwrap();
            let db = open(&directory.path()).unwrap();
            let count = db
                .query_row("SELECT count(*) FROM connections", [], |r| {
                    r.get::<_, usize>(0)
                })
                .unwrap();
            assert_eq!(count, if stage == "before" { 1 } else { 2 });
            assert_eq!(
                db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                    .unwrap(),
                "ok"
            );
        }
    }

    #[test]
    #[ignore = "helper subprocess spawned by crash recovery test"]
    fn crash_worker() {
        let directory = PathBuf::from(std::env::var_os("CAGE_HISTORY_TEST_DIRECTORY").unwrap());
        let mut db = open(&directory.join(crate::observation_db::HISTORY)).unwrap();
        let manager = manager();
        manager.record_blocked(flow::Transport::Tcp, flow());
        drain(&mut db, &manager);
        manager.record_blocked(flow::Transport::Tcp, flow());
        let batch = manager.history.drain(BATCH);
        if std::env::var("CAGE_HISTORY_TEST_STAGE").unwrap() == "after" {
            write_batch(&mut db, &batch, 0).unwrap();
        } else {
            db.execute_batch("BEGIN IMMEDIATE; INSERT INTO connections(instance,id,started,updated,status,failed,route,transport,host,application,profile,extra) SELECT instance,'uncommitted',started,updated,status,failed,route,transport,host,application,profile,extra FROM connections LIMIT 1;").unwrap();
        }
        std::fs::write(directory.join("ready"), b"ready").unwrap();
        loop {
            std::thread::park();
        }
    }

    #[test]
    fn route_kind_filter_matches_both_english_and_legacy_chinese_rows_and_backfills_status_code() {
        let directory = Directory::new();
        let mut db = open(&directory.path()).unwrap();
        let manager = manager();
        let direct = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        manager.close_active(direct.id, "Closed");
        let proxied = manager.create_active(flow::Transport::Tcp, flow(), "HK-1", true);
        manager.fail_active(proxied.id, "Outbound failed", "timeout");
        manager.record_blocked(flow::Transport::Tcp, flow());
        drain(&mut db, &manager);

        // Simulate legacy SQLite rows with Chinese route and statusText values.
        db.execute(
            "UPDATE connections SET route='直连' WHERE route='Direct'",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE connections SET route='代理' WHERE route='Proxy'",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE connections SET route='阻断' WHERE route='Reject'",
            [],
        )
        .unwrap();

        let direct_rows = list(
            &db,
            Query {
                route_kind: Some(session::RouteKind::Direct),
                ..Default::default()
            },
        )
        .unwrap()
        .0;
        assert_eq!(direct_rows.len(), 1);
        assert_eq!(direct_rows[0].status_code.as_deref(), Some("closed"));

        let proxy_rows = list(
            &db,
            Query {
                route_kind: Some(session::RouteKind::Proxy),
                ..Default::default()
            },
        )
        .unwrap()
        .0;
        assert_eq!(proxy_rows.len(), 1);
        assert_eq!(proxy_rows[0].status_code.as_deref(), Some("outboundFailed"));

        let blocked_rows = list(
            &db,
            Query {
                route: Some("阻断".into()),
                ..Default::default()
            },
        )
        .unwrap()
        .0;
        assert_eq!(blocked_rows.len(), 1);
        assert_eq!(blocked_rows[0].status_code.as_deref(), Some("blocked"));
    }
}
