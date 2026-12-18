//! Runtime events: bounded non-blocking collection, independent persistence, and stable cursors without blocking forwarding.
use crate::observation_db::Dataset;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const DAY: u64 = 86_400_000;
const PENDING: usize = 256;
const MAX_ROWS: u64 = 20_000;
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub use runtime_api::events::{Kind, Query, Request, Source};

fn code(value: &impl Serialize) -> String {
    serde_json::to_value(value)
        .unwrap()
        .as_str()
        .unwrap()
        .into()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub time: u64,
    pub kind: Kind,
    pub source: Source,
    pub instance_id: String,
    pub sequence: u64,
    #[serde(skip)]
    epoch: u64,
    pub since: Option<u64>,
    pub revision: Option<u64>,
    pub subject: Option<String>,
    pub previous: Option<String>,
    pub current: Option<String>,
    pub count: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: i64,
    #[serde(flatten)]
    pub event: Event,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    pub items: Vec<Item>,
    pub next: Option<i64>,
    pub since: u64,
    pub until: u64,
    pub available_since: Option<u64>,
    pub persisted_at: Option<u64>,
    pub dropped: u64,
    pub storage_error: Option<String>,
}
#[derive(Clone, Default)]
pub(crate) struct Sink {
    sender: Option<mpsc::SyncSender<Event>>,
    dropped: Arc<AtomicU64>,
    sequence: Arc<AtomicU64>,
    epoch: Arc<AtomicU64>,
    instance: Arc<String>,
}
impl Sink {
    pub fn event(&self, kind: Kind, source: Source) -> Event {
        Event {
            time: now(),
            kind,
            source,
            instance_id: (*self.instance).clone(),
            sequence: self.sequence.fetch_add(1, Ordering::Relaxed),
            epoch: self.epoch.load(Ordering::Acquire),
            since: None,
            revision: None,
            subject: None,
            previous: None,
            current: None,
            count: None,
        }
    }
    pub fn emit(&self, mut event: Event) {
        let epoch = event.epoch;
        if epoch != self.epoch.load(Ordering::Acquire) {
            return;
        }
        for text in [&mut event.subject, &mut event.previous, &mut event.current] {
            if let Some(value) = text {
                *value = value.chars().take(128).collect();
            }
        }
        if let Some(sender) = &self.sender
            && sender.try_send(event).is_err()
            && epoch == self.epoch.load(Ordering::Acquire)
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn record(&self, kind: Kind, source: Source) {
        self.emit(self.event(kind, source));
    }
}
/// Reports only state transitions and newly dropped counts without storing raw error text.
pub(crate) struct Observer {
    sink: Sink,
    source: Source,
    failed: bool,
    dropped: u64,
}
impl Observer {
    pub fn new(sink: Sink, source: Source) -> Self {
        Self {
            sink,
            source,
            failed: false,
            dropped: 0,
        }
    }
    pub fn update(&mut self, failed: bool, dropped: u64) {
        if failed != self.failed {
            self.sink.record(
                if failed {
                    Kind::StorageFailed
                } else {
                    Kind::StorageRecovered
                },
                self.source,
            );
            self.failed = failed;
        }
        if dropped > self.dropped {
            let mut event = self.sink.event(Kind::RecordsLost, self.source);
            event.count = Some(dropped - self.dropped);
            self.sink.emit(event);
        }
        self.dropped = dropped;
    }
}
enum Command {
    Request(Request, mpsc::SyncSender<Result<Page, String>>),
    Stop,
}
pub struct Journal {
    pub(crate) sink: Sink,
    sender: mpsc::SyncSender<Command>,
    worker: Mutex<Option<JoinHandle<()>>>,
    network_identity: Arc<Mutex<Option<String>>>,
}
impl Journal {
    pub fn start(directory: &Path) -> Self {
        Self::start_with_network_observer(directory, Arc::new(|_| {}))
    }
    pub fn start_with_network_observer(
        directory: &Path,
        on_network: Arc<dyn Fn(Option<String>) + Send + Sync>,
    ) -> Self {
        let (sender, commands) = mpsc::sync_channel(8);
        let (events, receiver) = mpsc::sync_channel(1024);
        let sink = Sink {
            sender: Some(events),
            instance: Arc::new(session::instance_id()),
            ..Default::default()
        };
        let network_identity = Arc::new(Mutex::new(dns::network_identity()));
        let worker_network = network_identity.clone();
        let worker_sink = sink.clone();
        let path = directory.join(crate::observation_db::HISTORY);
        let worker = std::thread::Builder::new()
            .name("cage-events".into())
            .spawn(move || run(path, worker_sink, receiver, commands, worker_network, on_network))
            .expect("Failed to start runtime events thread");
        Self {
            sink,
            sender,
            worker: Mutex::new(Some(worker)),
            network_identity,
        }
    }
    pub fn network_identity(&self) -> Option<String> {
        self.network_identity.lock().unwrap().clone()
    }
    pub fn request(&self, request: Request) -> Result<Page, String> {
        let (sender, reply) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Request(request, sender))
            .map_err(|_| "Runtime events query is busy")?;
        reply
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "Runtime events query timed out")?
    }
    pub fn stop(&self) {
        if let Some(worker) = self.worker.lock().unwrap().take() {
            let _ = self.sender.send(Command::Stop);
            let _ = worker.join();
        }
    }
}
impl Drop for Journal {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Store {
    capacity: crate::observation_db::Capacity,
    db: Connection,
    _ownership: std::fs::File,
}
impl Store {
    fn open(path: &Path) -> Result<Self, String> {
        let ownership = Dataset::Events.claim_writer(path)?;
        let db = Dataset::Events.open(path, false)?;
        db.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| e.to_string())?;
        Ok(Self {
            db,
            capacity: crate::observation_db::Capacity::new(Dataset::Events),
            _ownership: ownership,
        })
    }
    fn metadata(&self, name: &str) -> Option<String> {
        self.db
            .query_row(
                "SELECT value FROM event_metadata WHERE name=?1",
                [name],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }
    fn boot(&mut self, sink: &Sink) -> Result<(), String> {
        if self.metadata("instance").as_deref() == Some(sink.instance.as_str()) {
            return Ok(());
        }
        let mut events = VecDeque::new();
        if self.metadata("clean").as_deref() == Some("false") {
            let mut event = sink.event(Kind::BackendInterrupted, Source::Backend);
            event.since = self.metadata("heartbeat").and_then(|s| s.parse().ok());
            event.previous = self.metadata("instance");
            events.push_back(event);
        }
        events.push_back(sink.event(Kind::BackendStarted, Source::Backend));
        self.commit(
            &events,
            sink.instance.as_str(),
            self.metadata("dropped")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            false,
        )
    }
    fn commit(
        &mut self,
        events: &VecDeque<Event>,
        instance: &str,
        dropped: u64,
        clean: bool,
    ) -> Result<(), String> {
        let pressure = self
            .capacity
            .reached(&self.db, 14 * 1024 * 1024)
            .map_err(|e| e.to_string())?;
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        if pressure {
            tx.execute(
                "DELETE FROM events WHERE id IN(SELECT id FROM events ORDER BY id LIMIT 1024)",
                [],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.execute(
            "DELETE FROM events WHERE time<?1",
            [now().saturating_sub(7 * DAY)],
        )
        .map_err(|e| e.to_string())?;
        for event in events {
            tx.execute("INSERT OR IGNORE INTO events(time,kind,source,instance,sequence,value) VALUES(?1,?2,?3,?4,?5,json_remove(?6,'$.time','$.kind','$.source','$.instanceId','$.sequence'))",params![event.time,code(&event.kind),code(&event.source),event.instance_id,event.sequence,serde_json::to_string(event).unwrap()]).map_err(|e|e.to_string())?;
        }
        tx.execute("DELETE FROM events WHERE id IN(SELECT id FROM events ORDER BY id DESC LIMIT -1 OFFSET ?1)",[MAX_ROWS]).map_err(|e|e.to_string())?;
        for (name, value) in [
            ("instance", instance.to_owned()),
            ("clean", clean.to_string()),
            ("heartbeat", now().to_string()),
            ("dropped", dropped.to_string()),
        ] {
            tx.execute("INSERT INTO event_metadata VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",params![name,value]).map_err(|e|e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }
    fn clear(&mut self) -> Result<(), String> {
        self.db.execute_batch("BEGIN IMMEDIATE; DELETE FROM events; INSERT INTO event_metadata VALUES('dropped','0') ON CONFLICT(name) DO UPDATE SET value='0'; COMMIT;").map_err(|e|{let _=self.db.execute_batch("ROLLBACK;");e.to_string()})?;
        crate::storage::reclaim_sqlite_space(&self.db);
        Ok(())
    }
    fn read(&self, query: &Query, dropped: u64, error: Option<String>) -> Result<Page, String> {
        let until = query.until.unwrap_or_else(now);
        let since = query.since.unwrap_or(until.saturating_sub(DAY));
        if since > until || until - since > 31 * DAY {
            return Err("Select a valid time range of at most 31 days".into());
        }
        let limit = query.limit.unwrap_or(100).clamp(1, 200) as usize;
        let started = Instant::now();
        self.db.progress_handler(
            1000,
            Some(move || started.elapsed() > Duration::from_millis(200)),
        );
        let result = (|| {
            let mut statement=self.db.prepare("SELECT id,json_set(value,'$.time',time,'$.kind',kind,'$.source',source,'$.instanceId',instance,'$.sequence',sequence) FROM events WHERE time>=?1 AND time<=?2 AND (?3 IS NULL OR kind=?3) AND (?4 IS NULL OR source=?4) AND (?5 IS NULL OR id<?5) ORDER BY id DESC LIMIT ?6").map_err(|e|e.to_string())?;
            let rows = statement
                .query_map(
                    params![
                        since,
                        until,
                        query.kind.as_ref().map(code),
                        query.source.as_ref().map(code),
                        query.before,
                        limit + 1
                    ],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                )
                .map_err(|e| e.to_string())?;
            let mut items = Vec::new();
            for row in rows {
                let (id, value) = row.map_err(|e| e.to_string())?;
                items.push(Item {
                    id,
                    event: serde_json::from_str(&value).map_err(|e| e.to_string())?,
                });
            }
            let next = if items.len() > limit {
                items.truncate(limit);
                items.last().map(|e| e.id)
            } else {
                None
            };
            let available_since = self
                .db
                .query_row("SELECT min(time) FROM events", [], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            Ok(Page {
                items,
                next,
                since,
                until,
                available_since,
                persisted_at: self.metadata("heartbeat").and_then(|s| s.parse().ok()),
                dropped,
                storage_error: error,
            })
        })();
        self.db.progress_handler(0, None::<fn() -> bool>);
        result
    }
}

struct Observation {
    wall: u64,
    monotonic: Instant,
    network: Option<String>,
    initialized: bool,
}
impl Observation {
    fn new() -> Self {
        Self {
            wall: now(),
            monotonic: Instant::now(),
            network: None,
            initialized: false,
        }
    }
    fn observe(
        &mut self,
        sink: &Sink,
        wall: u64,
        monotonic: Instant,
        network: Option<String>,
    ) -> Vec<Event> {
        let elapsed = monotonic
            .saturating_duration_since(self.monotonic)
            .as_millis() as u64;
        let wall_elapsed = wall.saturating_sub(self.wall);
        let mut events = Vec::new();
        if elapsed > 5000 || wall_elapsed > 5000 {
            let mut event = sink.event(Kind::ObservationGap, Source::Backend);
            event.time = wall;
            event.since = Some(self.wall);
            events.push(event);
        }
        if wall < self.wall || elapsed.abs_diff(wall_elapsed) > 2000 {
            let mut event = sink.event(Kind::ClockChanged, Source::Backend);
            event.time = wall;
            event.since = Some(self.wall);
            events.push(event);
        }
        if (self.initialized && network != self.network) || (!self.initialized && network.is_none())
        {
            let kind = match (&self.network, &network) {
                (Some(_), Some(_)) => Kind::NetworkChanged,
                (_, None) => Kind::NetworkContextLost,
                _ => Kind::NetworkContextRestored,
            };
            let mut event = sink.event(kind, Source::Network);
            event.time = wall;
            event.previous = self.network.clone();
            event.current = network.clone();
            events.push(event);
        }
        self.wall = wall;
        self.monotonic = monotonic;
        self.network = network;
        self.initialized = true;
        events
    }
}
fn enqueue(pending: &mut VecDeque<Event>, event: Event, sink: &Sink) {
    if pending.len() < PENDING {
        pending.push_back(event);
    } else {
        sink.dropped.fetch_add(1, Ordering::Relaxed);
    }
}
fn run(
    path: PathBuf,
    sink: Sink,
    events: mpsc::Receiver<Event>,
    commands: mpsc::Receiver<Command>,
    network_identity: Arc<Mutex<Option<String>>>,
    on_network: Arc<dyn Fn(Option<String>) + Send + Sync>,
) {
    let mut store = None;
    let mut pending = VecDeque::new();
    let mut problem = None;
    let mut fault_since = None;
    let mut retry = Instant::now() - Duration::from_secs(5);
    let mut committed = Instant::now();
    let mut observed = Observation::new();
    let mut sampled = Instant::now();
    let mut base_dropped = 0;
    let mut origin = 0;
    let mut reported = 0;
    loop {
        let command = commands.recv_timeout(Duration::from_millis(100));
        let stop = matches!(
            command,
            Ok(Command::Stop) | Err(mpsc::RecvTimeoutError::Disconnected)
        );
        for event in events.try_iter().take(1024) {
            if event.epoch == sink.epoch.load(Ordering::Acquire) {
                enqueue(&mut pending, event, &sink);
            }
        }
        if sampled.elapsed() >= Duration::from_secs(1) && !stop {
            let current = dns::network_identity();
            let changed = {
                let mut stored = network_identity.lock().unwrap();
                let changed = *stored != current;
                *stored = current.clone();
                changed
            };
            if changed {
                on_network(current.clone());
            }
            for event in observed.observe(&sink, now(), Instant::now(), current) {
                enqueue(&mut pending, event, &sink);
            }
            sampled = Instant::now();
        }
        if store.is_none() && retry.elapsed() >= Duration::from_secs(5) {
            match Store::open(&path).and_then(|mut s| {
                s.boot(&sink)?;
                Ok(s)
            }) {
                Ok(s) => {
                    base_dropped = s
                        .metadata("dropped")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    reported = base_dropped;
                    store = Some(s);
                }
                Err(error) => {
                    if fault_since.is_none() {
                        fault_since = Some(now());
                    }
                    problem = Some(error);
                }
            }
            retry = Instant::now();
        }
        let dropped = base_dropped + sink.dropped.load(Ordering::Relaxed).saturating_sub(origin);
        if dropped > reported {
            let mut event = sink.event(Kind::RecordsLost, Source::Events);
            event.count = Some(dropped - reported);
            if pending.len() < PENDING {
                pending.push_back(event);
                reported = dropped;
            }
        }
        let request = match command {
            Ok(Command::Request(request, reply)) => Some((request, reply)),
            _ => None,
        };
        if stop {
            pending.push_back(sink.event(Kind::BackendStopped, Source::Backend));
        }
        if let Some(store) = &mut store
            && (stop
                || (request.is_some() && (!pending.is_empty() || fault_since.is_some()))
                || committed.elapsed()
                    >= Duration::from_secs(if pending.is_empty() { 30 } else { 1 }))
        {
            // On recovery from a write fault, flush state transitions buffered while writes were failing.
            let mut batch = pending.clone();
            if let Some(since) = fault_since {
                let mut failed = sink.event(Kind::StorageFailed, Source::Events);
                failed.time = since;
                batch.push_back(failed);
                batch.push_back(sink.event(Kind::StorageRecovered, Source::Events));
            }
            match store.commit(&batch, sink.instance.as_str(), dropped, stop) {
                Ok(()) => {
                    pending.clear();
                    problem = None;
                    fault_since = None;
                }
                Err(error) => {
                    if fault_since.is_none() {
                        fault_since = Some(now());
                    }
                    problem = Some(error);
                }
            }
            committed = Instant::now();
        }
        if let Some((request, reply)) = request {
            let result = if let Some(store) = &mut store {
                match request {
                    Request::Read { query } => store.read(&query, dropped, problem.clone()),
                    Request::Clear => store.clear().and_then(|()| {
                        sink.epoch.fetch_add(1, Ordering::AcqRel);
                        pending.clear();
                        base_dropped = 0;
                        origin = sink.dropped.load(Ordering::Relaxed);
                        reported = 0;
                        store.read(&Query::default(), 0, problem.clone())
                    }),
                }
            } else {
                Err("Runtime events storage is unavailable".into())
            };
            let _ = reply.send(result);
        }
        if stop {
            break;
        }
    }
}
#[cfg(test)]
mod tests;
