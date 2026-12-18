//! DNS query records: stores full request/response messages, source category, and connection ownership per entry; single-threaded batched transactions and cursor pagination.
//! Shares the history database with connection history, with independent recording and clearing.
use crate::observation_db::Dataset;
use dns::{
    Outcome,
    records::{Attempt, Message, Record, Recorder, Source},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Mutex, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RETENTION: u64 = 7 * 24 * 60 * 60 * 1000;
const BATCH: usize = 256;
const ANSWERS: usize = 8;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub use runtime_api::dns_records::{Query, Request};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    #[serde(default)]
    pub id: i64,
    pub time: u64,
    pub elapsed_ms: Option<f64>,
    pub source: Source,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_protocol: Option<dns::EncryptedProtocol>,
    /// Associated connection; empty for ingress paths that do not register connections.
    pub instance_id: Option<String>,
    pub connection_id: Option<String>,
    pub app_name: String,
    pub app_identifier: String,
    pub app_path: String,
    pub client: Option<String>,
    pub server: Option<String>,
    /// Outbound name used by plaintext queries.
    pub route: Option<String>,
    pub answered_by: Option<String>,
    pub resolver: Option<String>,
    /// First question; empty if the request could not be parsed.
    pub name: String,
    pub kind: String,
    pub response_code: Option<String>,
    pub outcome: String,
    /// First few record payloads from the answer section.
    pub answers: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    #[serde(flatten)]
    pub item: Item,
    pub request: Option<Message>,
    pub response: Option<Message>,
    /// Raw wire message encoded as hexadecimal text.
    pub request_wire: String,
    pub response_wire: Option<String>,
    pub attempts: Vec<Attempt>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    pub enabled: bool,
    pub storage_error: Option<String>,
    pub dropped: u64,
    pub evicted: u64,
    pub interrupted: bool,
    pub persisted_at: Option<u64>,
    pub available_since: Option<u64>,
    pub items: Vec<Item>,
    pub next: Option<i64>,
    pub detail: Option<Detail>,
}

/// Server errors, refusals, and transport failures; NXDOMAIN, empty answers, and cancellations are not counted as failures.
fn failed(outcome: &str) -> bool {
    matches!(
        outcome,
        "serverError"
            | "refused"
            | "timeout"
            | "transportError"
            | "invalidResponse"
            | "networkUnavailable"
            | "overloaded"
            | "noResponse"
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn item(record: &Record) -> Item {
    let request = dns::records::describe(&record.request);
    let response = record.response.as_deref().and_then(dns::records::describe);
    let question = request
        .as_ref()
        .or(response.as_ref())
        .and_then(|message| message.questions.first());
    let origin = record.origin.as_deref();
    let text = |value: Option<&String>| value.filter(|v| !v.is_empty()).cloned();
    Item {
        id: 0,
        time: record.time,
        elapsed_ms: record.elapsed_ms,
        source: record.source,
        transport: format!("{:?}", record.transport).to_ascii_uppercase(),
        encrypted_protocol: record.encrypted,
        instance_id: origin.and_then(|o| o.connection.as_ref().map(|(i, _)| i.clone())),
        connection_id: origin.and_then(|o| o.connection.as_ref().map(|(_, id)| id.to_string())),
        app_name: origin.map(|o| o.app_name.clone()).unwrap_or_default(),
        app_identifier: origin.map(|o| o.app_identifier.clone()).unwrap_or_default(),
        app_path: origin.map(|o| o.app_path.clone()).unwrap_or_default(),
        client: record
            .client
            .clone()
            .or_else(|| origin.and_then(|o| o.client.clone())),
        server: record.server.clone(),
        route: (record.source == Source::Observed)
            .then(|| text(origin.map(|o| &o.route)))
            .flatten(),
        answered_by: record.answered_by.map(str::to_owned),
        resolver: record.resolver.clone(),
        name: question.map(|q| q.name.clone()).unwrap_or_default(),
        kind: question.map(|q| q.kind.clone()).unwrap_or_default(),
        response_code: response.as_ref().map(|m| m.response_code.clone()),
        outcome: record
            .outcome
            .or_else(|| record.response.as_deref().map(Outcome::wire))
            .map_or("noResponse", Outcome::code)
            .into(),
        answers: response
            .map(|m| {
                m.answers
                    .into_iter()
                    .take(ANSWERS)
                    .map(|answer| format!("{} {}", answer.kind, answer.data))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

enum Command {
    Query(Request, mpsc::SyncSender<Result<Page, String>>),
    Flush(mpsc::SyncSender<()>),
    Stop,
}

pub struct Records {
    sender: mpsc::SyncSender<Command>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Records {
    pub fn start(directory: &Path) -> Self {
        Self::start_observed(directory, Default::default())
    }
    pub(crate) fn start_observed(directory: &Path, sink: crate::events::Sink) -> Self {
        let (sender, commands) = mpsc::sync_channel(8);
        let (ready, initialized) = mpsc::sync_channel(1);
        let path = directory.join(crate::observation_db::HISTORY);
        let budget = Dataset::DnsRecords.budget_mib();
        let worker = std::thread::Builder::new()
            .name("cage-dns-records".into())
            .spawn(move || run(path, commands, budget, ready, sink))
            .expect("Failed to start DNS records thread");
        // Wait for the recorder to initialize so early queries are not missed; do not block daemon startup on timeout.
        let _ = initialized.recv_timeout(Duration::from_secs(3));
        Self {
            sender,
            worker: Mutex::new(Some(worker)),
        }
    }
    pub fn query(&self, request: Request) -> Result<Page, String> {
        let (sender, reply) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Query(request, sender))
            .map_err(|_| "DNS records query is busy")?;
        reply
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "DNS records query timed out")?
    }
    pub fn flush(&self) {
        let (sender, reply) = mpsc::sync_channel(1);
        if self.sender.try_send(Command::Flush(sender)).is_ok() {
            let _ = reply.recv_timeout(Duration::from_secs(3));
        }
    }
}

impl Drop for Records {
    fn drop(&mut self) {
        let _ = self.sender.send(Command::Stop);
        if let Some(worker) = self.worker.get_mut().unwrap().take() {
            let _ = worker.join();
        }
    }
}

fn open(path: &Path) -> Result<Connection, String> {
    let db = Dataset::DnsRecords.open(path, false)?;
    db.execute_batch("BEGIN IMMEDIATE;
        UPDATE dns_record_metadata SET value=1 WHERE name='interrupted' AND (SELECT value FROM dns_record_metadata WHERE name='clean')=0;
        UPDATE dns_record_metadata SET value=0 WHERE name='clean'; COMMIT;").map_err(|e| e.to_string())?;
    Ok(db)
}

fn metadata(db: &Connection, name: &str) -> Result<u64, String> {
    db.query_row(
        "SELECT value FROM dns_record_metadata WHERE name=?",
        [name],
        |r| r.get(0),
    )
    .map_err(|e| e.to_string())
}

fn clear(db: &mut Connection) -> Result<(), String> {
    let tx = db.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM records", [])
        .map_err(|e| e.to_string())?;
    tx.execute(
        "UPDATE dns_record_metadata SET value=0 WHERE name IN ('dropped','evicted','persisted','interrupted')",
        [],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    crate::storage::reclaim_sqlite_space(db);
    Ok(())
}

fn write_batch(db: &mut Connection, batch: &[Record], dropped: u64) -> rusqlite::Result<()> {
    let time = now();
    let tx = db.transaction()?;
    {
        let mut statement = tx.prepare_cached(
            "INSERT INTO records (time,source,application,search,failed,summary,request,response,attempts)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        )?;
        let json = |e: serde_json::Error| rusqlite::Error::ToSqlConversionFailure(Box::new(e));
        for record in batch {
            let item = item(record);
            let application = [&item.app_identifier, &item.app_path, &item.app_name]
                .into_iter()
                .find(|value| !value.is_empty())
                .cloned()
                .unwrap_or_default();
            let search = [
                &item.name,
                &item.app_name,
                &item.app_identifier,
                &item.app_path,
                item.server.as_ref().unwrap_or(&String::new()),
                item.client.as_ref().unwrap_or(&String::new()),
                &item.answers.join(" "),
            ]
            .map(String::as_str)
            .join(" ");
            let attempts = (!record.attempts.is_empty())
                .then(|| serde_json::to_string(&record.attempts))
                .transpose()
                .map_err(json)?;
            statement.execute(params![
                item.time,
                serde_json::to_value(item.source).map_err(json)?.as_str(),
                application,
                search,
                failed(&item.outcome),
                serde_json::to_string(&item).map_err(json)?,
                record.request,
                record.response,
                attempts,
            ])?;
        }
    }
    tx.execute(
        "UPDATE dns_record_metadata SET value=? WHERE name='persisted'",
        [time],
    )?;
    tx.execute(
        "UPDATE dns_record_metadata SET value=? WHERE name='dropped'",
        [dropped],
    )?;
    tx.commit()
}

/// Prunes expired records, and additionally evicts the oldest records when the page budget is reached.
/// Evicting older records before writing at capacity is normal operation; return an error only when nothing can be evicted.
fn persist(
    db: &mut Connection,
    batch: &[Record],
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
    let count = if pressure {
        db.execute(
            "DELETE FROM records WHERE seq IN (SELECT seq FROM records ORDER BY seq LIMIT 2048)",
            [],
        )
    } else {
        db.execute(
            "DELETE FROM records WHERE seq IN (SELECT seq FROM records WHERE time<? ORDER BY seq LIMIT 4096)",
            [now().saturating_sub(RETENTION)],
        )
    }
    .map_err(|e| e.to_string())?;
    db.execute(
        "UPDATE dns_record_metadata SET value=value+? WHERE name='evicted'",
        [count as u64],
    )
    .map_err(|e| e.to_string())?;
    crate::storage::incremental_vacuum(db, 64)
        .and_then(|()| db.execute_batch("PRAGMA wal_checkpoint(PASSIVE)"))
        .map_err(|e| e.to_string())?;
    Ok(count)
}

fn decode(seq: i64, summary: &str) -> Result<Item, String> {
    let mut item: Item = serde_json::from_str(summary).map_err(|e| e.to_string())?;
    item.id = seq;
    Ok(item)
}

fn list(db: &Connection, query: Query) -> Result<(Vec<Item>, Option<i64>), String> {
    let limit = query.limit.unwrap_or(100).clamp(1, 200) as usize;
    if query.since.zip(query.until).is_some_and(|(s, u)| s > u)
        || query.before.is_some_and(|v| v <= 0)
        || [query.application.as_ref(), query.search.as_ref()]
            .into_iter()
            .flatten()
            .any(|s| s.len() > 2048)
    {
        return Err("Invalid DNS records query".into());
    }
    let source = query
        .source
        .map(|source| {
            serde_json::to_value(source).map(|v| v.as_str().unwrap_or_default().to_owned())
        })
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut statement = db.prepare_cached("SELECT seq,summary FROM records WHERE
        (?1 IS NULL OR seq<?1) AND (?2 IS NULL OR time>=?2) AND (?3 IS NULL OR time<=?3)
        AND (?4 IS NULL OR source=?4) AND (?5 IS NULL OR application=?5) AND (?6 IS NULL OR failed=?6)
        AND (?7 IS NULL OR instr(lower(search),lower(?7))>0)
        ORDER BY seq DESC LIMIT ?8").map_err(|e| e.to_string())?;
    let rows = statement
        .query_map(
            params![
                query.before,
                query.since,
                query.until,
                source,
                query.application,
                query.failed,
                query.search.filter(|s| !s.is_empty()),
                limit + 1,
            ],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .map_err(|e| e.to_string())?;
    let mut items = Vec::new();
    let mut more = false;
    for row in rows {
        let (seq, summary) = row.map_err(|e| e.to_string())?;
        if items.len() == limit {
            more = true;
            break;
        }
        items.push(decode(seq, &summary)?);
    }
    let next = if more {
        items.last().map(|item| item.id)
    } else {
        None
    };
    Ok((items, next))
}

/// Summary, request, response, and upstream attempts.
type Stored = (String, Vec<u8>, Option<Vec<u8>>, Option<String>);

fn detail(db: &Connection, id: i64) -> Result<Option<Detail>, String> {
    let row: Option<Stored> = db
        .query_row(
            "SELECT summary,request,response,attempts FROM records WHERE seq=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((summary, request, response, attempts)) = row else {
        return Ok(None);
    };
    Ok(Some(Detail {
        item: decode(id, &summary)?,
        request: dns::records::describe(&request),
        response: response.as_deref().and_then(dns::records::describe),
        request_wire: hex(&request),
        response_wire: response.as_deref().map(hex),
        attempts: attempts
            .map(|value| serde_json::from_str(&value))
            .transpose()
            .map_err(|e| e.to_string())?
            .unwrap_or_default(),
    }))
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
            .query_row("SELECT min(time) FROM records", [], |r| r.get(0))
            .map_err(|e| e.to_string())?,
        items: Vec::new(),
        next: None,
        detail: None,
    };
    match request {
        Request::List { query } => (page.items, page.next) = list(db, query)?,
        Request::Detail { id } => page.detail = detail(db, id)?,
        _ => {}
    }
    Ok(page)
}

fn run(
    path: PathBuf,
    commands: mpsc::Receiver<Command>,
    budget: u32,
    ready: mpsc::SyncSender<()>,
    sink: crate::events::Sink,
) {
    let mut observer = crate::events::Observer::new(sink, crate::events::Source::DnsRecords);
    let recorder = Recorder::global();
    let mut db = match open(&path) {
        Ok(db) => db,
        Err(error) => {
            observer.update(true, 0);
            tracing::error!(%error, "DNS records storage is unavailable");
            let _ = ready.send(());
            while let Ok(command) = commands.recv() {
                match command {
                    Command::Query(_, reply) => {
                        let _ = reply.send(Err("DNS records are unavailable; check runtime logs".into()));
                    }
                    Command::Flush(reply) => {
                        let _ = reply.send(());
                    }
                    Command::Stop => break,
                }
            }
            return;
        }
    };
    let (generation, records) = recorder.install();
    let mut drop_origin = recorder.dropped();
    recorder.enable(generation, metadata(&db, "enabled").unwrap_or(0) != 0);
    let _ = ready.send(());
    let mut capacity = crate::observation_db::Capacity::new(Dataset::DnsRecords);
    let mut base_dropped = metadata(&db, "dropped").unwrap_or(0);
    let mut saved_dropped = base_dropped;
    let mut error: Option<String> = None;
    let mut pending: Vec<Record> = Vec::new();
    let mut maintenance = Instant::now() - Duration::from_secs(60);
    let mut commit = Instant::now();
    let mut stop_deadline = None;
    loop {
        let mut flush = None;
        let wait = if stop_deadline.is_some() {
            Duration::ZERO
        } else {
            Duration::from_millis(100)
        };
        match commands.recv_timeout(wait) {
            Ok(Command::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                recorder.enable(generation, false);
                stop_deadline.get_or_insert(Instant::now() + Duration::from_secs(2));
            }
            Ok(Command::Flush(reply)) => flush = Some(reply),
            Ok(Command::Query(request, reply)) => {
                let result = match &request {
                    Request::Settings {
                        enabled: Some(enabled),
                    } => db
                        .execute(
                            "UPDATE dns_record_metadata SET value=? WHERE name='enabled'",
                            [*enabled as u8],
                        )
                        .map(|_| recorder.enable(generation, *enabled))
                        .map_err(|e| e.to_string()),
                    Request::Clear => clear(&mut db).map(|()| {
                        pending.clear();
                        for record in records.try_iter() {
                            recorder.received(&record);
                        }
                        base_dropped = 0;
                        saved_dropped = 0;
                        drop_origin = recorder.dropped();
                        error = None;
                    }),
                    _ => Ok(()),
                }
                .and_then(|()| {
                    let deadline = Instant::now() + Duration::from_millis(250);
                    db.progress_handler(2000, Some(move || Instant::now() > deadline));
                    let total = base_dropped + recorder.dropped().saturating_sub(drop_origin);
                    let result = query(&db, request, error.clone(), total).map_err(|message| {
                        if message == "interrupted" {
                            "DNS records query timed out; narrow the query range".into()
                        } else {
                            message
                        }
                    });
                    db.progress_handler(0, None::<fn() -> bool>);
                    result
                });
                let _ = reply.send(result);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        let stopping = stop_deadline.is_some();
        let room = BATCH.saturating_sub(pending.len());
        let mut drained = 0;
        if error.is_none() || pending.is_empty() {
            for record in records.try_iter().take(room) {
                recorder.received(&record);
                pending.push(record);
                drained += 1;
            }
        }
        let total = base_dropped + recorder.dropped().saturating_sub(drop_origin);
        if (!pending.is_empty() || total != saved_dropped)
            && (stopping
                || flush.is_some()
                || pending.len() >= BATCH && error.is_none()
                || commit.elapsed() >= Duration::from_secs(1))
        {
            match persist(&mut db, &pending, total, budget, &mut capacity) {
                Ok(()) => {
                    pending.clear();
                    saved_dropped = total;
                    error = None;
                }
                Err(failure) => {
                    let message = failure.to_string();
                    if error.as_ref() != Some(&message) {
                        tracing::warn!(%message, "Failed to save DNS records");
                    }
                    error = Some(message);
                }
            }
            commit = Instant::now();
        }
        if let Some(reply) = flush {
            let _ = reply.send(());
        }
        observer.update(
            error.is_some(),
            recorder.dropped().saturating_sub(drop_origin),
        );
        if maintenance.elapsed() >= Duration::from_secs(60) {
            if let Err(message) = maintain(&db, false) {
                error = Some(message);
            }
            maintenance = Instant::now();
        }
        if stopping
            && (pending.is_empty() && drained < room
                || stop_deadline.is_some_and(|d| Instant::now() >= d))
        {
            break;
        }
    }
    recorder.uninstall(generation);
    if pending.is_empty() && error.is_none() {
        let _ = db.execute(
            "UPDATE dns_record_metadata SET value=1 WHERE name='clean'",
            [],
        );
    }
    let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
}

#[cfg(test)]
mod tests;
