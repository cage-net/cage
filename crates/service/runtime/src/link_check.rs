//! Background active link checks: single-task scheduler, bounded queries, and isolated from traffic statistics.
use crate::observation_db::Dataset;
use engine::ProxyConfig;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use runtime_api::link_check::DIRECT;
const DAY: u64 = 86_400_000;
const RECENT_LIMIT: usize = 24;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub use runtime_api::link_check::{Request, Settings};

fn validate_settings(settings: &Settings) -> Result<(), String> {
    engine::link_check::validate_url(&settings.url)?;
    if !(30..=3600).contains(&settings.interval_seconds) {
        return Err("Check interval must be between 30 and 3600 seconds".into());
    }
    if !(200..=299).contains(&settings.expected_status) {
        return Err("Expected status code must be between 200 and 299".into());
    }
    let unique: std::collections::BTreeSet<_> = settings.paths.iter().collect();
    if settings.paths.is_empty()
        || settings.paths.len() > 32
        || unique.len() != settings.paths.len()
        || settings.paths.iter().any(|p| p.len() > 128)
    {
        return Err("Select 1 to 32 distinct check paths".into());
    }
    Ok(())
}

fn target(settings: &Settings) -> String {
    format!("{} {}", settings.expected_status, settings.url)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub time: u64,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
    pub event: Option<String>,
    pub failures: u32,
    pub successes: u32,
    pub unhealthy: bool,
    #[serde(default)]
    pub network_unavailable: bool,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathStatus {
    pub id: String,
    pub name: String,
    pub revision: String,
    pub core_version: String,
    pub selected: bool,
    pub state: String,
    pub latest: Option<Sample>,
    pub count: u64,
    pub succeeded: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent: Vec<Sample>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub settings: Settings,
    pub running: bool,
    pub paused: bool,
    pub storage_error: Option<String>,
    pub paths: Vec<PathStatus>,
    pub history: Vec<Sample>,
    pub truncated: bool,
    pub since: u64,
    pub until: u64,
}
#[derive(Clone, Default)]
pub(crate) struct Context {
    pub revision: u64,
    pub enabled: bool,
    pub config: Option<ProxyConfig>,
}
enum Command {
    Request(Request, mpsc::SyncSender<Result<Snapshot, String>>),
    Stop,
}
pub struct Checks {
    context: Arc<Mutex<Arc<Context>>>,
    sender: mpsc::SyncSender<Command>,
    worker: Mutex<Option<JoinHandle<()>>>,
}
impl Checks {
    #[cfg(test)]
    pub(crate) fn start(directory: &Path, context: Context) -> Self { Self::start_observed(directory, context, Default::default()) }
    pub(crate) fn start_observed(directory: &Path, context: Context, sink:crate::events::Sink) -> Self {
        let context = Arc::new(Mutex::new(Arc::new(context)));
        let (sender, commands) = mpsc::sync_channel(8);
        let path = directory.join(crate::observation_db::HISTORY);
        let shared = context.clone();
        let worker = std::thread::Builder::new()
            .name("cage-link-checks".into())
            .spawn(move || {
                let mut observer = crate::events::Observer::new(sink.clone(),crate::events::Source::LinkChecks);
                let mut worker = match Worker::open(&path, shared) {
                    Ok(worker) => worker,
                    Err(error) => {
                        observer.update(true,0);
                        // Storage unavailability does not affect proxying; return explicit errors for reads and writes.
                        while let Ok(command) = commands.recv() {
                            match command {
                                Command::Request(_, reply) => {
                                    let _ = reply.send(Err(format!("Link check storage is unavailable: {error}")));
                                }
                                Command::Stop => break,
                            }
                        }
                        return;
                    }
                };
                loop {
                    let previous = worker.observed;
                    match commands.recv_timeout(Duration::from_millis(100)) {
                        Ok(Command::Request(request, reply)) => {
                            let previous = worker.settings.clone();
                            let result = worker.handle(request);
                            if result.is_ok() && previous != worker.settings {
                                if previous.enabled != worker.settings.enabled {
                                    sink.record(if worker.settings.enabled {crate::events::Kind::ChecksEnabled}else{crate::events::Kind::ChecksDisabled},crate::events::Source::LinkChecks);
                                }
                                sink.record(crate::events::Kind::ConfigChanged,crate::events::Source::LinkChecks);
                            }
                            let _ = reply.send(result);
                        }
                        Ok(Command::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                    worker.tick();
                    if previous.1 != worker.observed.1 && worker.settings.enabled {
                        sink.record(if worker.observed.1 {crate::events::Kind::ChecksResumed}else{crate::events::Kind::ChecksPaused},crate::events::Source::LinkChecks);
                    }
                    observer.update(worker.storage_error.is_some(),0);
                }
                worker.cancel();
                worker.runtime.shutdown_timeout(Duration::from_secs(1));
            })
            .expect("Failed to create link check thread");
        Self {
            context,
            sender,
            worker: Mutex::new(Some(worker)),
        }
    }
    pub(crate) fn update(&self, context: Context) {
        *self.context.lock().unwrap() = Arc::new(context);
    }
    pub fn request(&self, request: Request) -> Result<Snapshot, String> {
        let (sender, reply) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Request(request, sender))
            .map_err(|_| "Link check is busy; try again later")?;
        reply
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "Link check request timed out")?
    }
    pub fn stop(&self) {
        let mut worker = self.worker.lock().unwrap();
        if let Some(worker) = worker.take() {
            let _ = self.sender.send(Command::Stop);
            let _ = worker.join();
        }
    }
}
impl Drop for Checks {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Store {
    capacity: crate::observation_db::Capacity,
    db: Connection,
}
impl Store {
    fn open(path: &Path) -> Result<Self, String> {
        let db = Dataset::Checks.open(path, false)?;
        db.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| e.to_string())?;
        Ok(Self {
            db,
            capacity: crate::observation_db::Capacity::new(Dataset::Checks),
        })
    }
    fn settings(&self) -> Result<Settings, String> {
        let value: Option<String> = self
            .db
            .query_row("SELECT value FROM check_settings WHERE id=1", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?;
        let settings: Settings = value
            .map(|v| serde_json::from_str(&v))
            .transpose()
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        validate_settings(&settings)?;
        Ok(settings)
    }
    fn configure(&self, settings: &Settings) -> Result<(), String> {
        self.db.execute("INSERT INTO check_settings VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET value=excluded.value", [serde_json::to_string(settings).unwrap()]).map_err(|e|e.to_string())?;
        Ok(())
    }
    fn latest(&self, path: &PathStatus, target: &str) -> Result<Option<Sample>, String> {
        let value: Option<String> = self.db.query_row("SELECT json_set(value,'$.time',time,'$.latencyMs',latency) FROM check_samples WHERE path=?1 AND revision=?2 AND core=?3 AND target=?4 ORDER BY time DESC,id DESC LIMIT 1", params![path.id,path.revision,path.core_version,target], |r|r.get(0)).optional().map_err(|e|e.to_string())?;
        value
            .map(|v| serde_json::from_str(&v).map_err(|e| e.to_string()))
            .transpose()
    }
    fn record(&mut self, path: &PathStatus, target: &str, sample: &Sample) -> Result<(), String> {
        let pressure = self
            .capacity
            .reached(&self.db, 31 * 1024 * 1024)
            .map_err(|e| e.to_string())?;
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        if pressure {
            tx.execute("DELETE FROM check_samples WHERE id IN (SELECT id FROM check_samples ORDER BY id LIMIT 1024)",[]).map_err(|e|e.to_string())?;
        }
        tx.execute(
            "DELETE FROM check_samples WHERE time<?1",
            [now().saturating_sub(7 * DAY)],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM check_samples WHERE id IN(SELECT id FROM check_samples ORDER BY id DESC LIMIT -1 OFFSET 49999)", []).map_err(|e|e.to_string())?;
        tx.execute("INSERT INTO check_samples(time,path,revision,core,target,latency,value) VALUES(?1,?2,?3,?4,?5,?6,json_remove(?7,'$.time','$.latencyMs'))", params![sample.time,path.id,path.revision,path.core_version,target,sample.latency_ms,serde_json::to_string(sample).unwrap()]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }
    fn counts(
        &self,
        path: &PathStatus,
        target: &str,
        since: u64,
        until: u64,
    ) -> Result<(u64, u64), String> {
        self.db.query_row("SELECT count(*),count(latency) FROM check_samples WHERE path=?1 AND revision=?2 AND core=?3 AND target=?4 AND time>=?5 AND time<=?6",params![path.id,path.revision,path.core_version,target,since,until],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|e|e.to_string())
    }
    fn query_samples(
        &self,
        path: &PathStatus,
        target: &str,
        since: u64,
        until: u64,
        limit: usize,
    ) -> Result<(Vec<Sample>, bool), String> {
        let mut stmt=self.db.prepare("SELECT json_set(value,'$.time',time,'$.latencyMs',latency) FROM check_samples WHERE path=?1 AND revision=?2 AND core=?3 AND target=?4 AND time>=?5 AND time<=?6 ORDER BY time DESC,id DESC LIMIT ?7").map_err(|e|e.to_string())?;
        let values = stmt
            .query_map(
                params![
                    path.id,
                    path.revision,
                    path.core_version,
                    target,
                    since,
                    until,
                    (limit + 1) as i64
                ],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| e.to_string())?;
        let mut samples = Vec::new();
        for value in values {
            samples.push(
                serde_json::from_str(&value.map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?,
            );
        }
        let truncated = samples.len() > limit;
        samples.truncate(limit);
        samples.reverse();
        Ok((samples, truncated))
    }
    fn recent(
        &self,
        path: &PathStatus,
        target: &str,
        since: u64,
        until: u64,
    ) -> Result<Vec<Sample>, String> {
        self.query_samples(path, target, since, until, RECENT_LIMIT)
            .map(|(samples, _)| samples)
    }
    fn history(
        &self,
        path: &PathStatus,
        target: &str,
        since: u64,
        until: u64,
    ) -> Result<(Vec<Sample>, bool), String> {
        self.query_samples(path, target, since, until, 1000)
    }
}
fn paths(context: &Context, settings: &Settings) -> Vec<PathStatus> {
    let mut paths = vec![PathStatus {
        id: DIRECT.into(),
        name: "Direct".into(),
        revision: String::new(),
        core_version: engine::link_check::core_version().into(),
        selected: settings.paths.iter().any(|p| p == DIRECT),
        state: String::new(),
        latest: None,
        count: 0,
        succeeded: 0,
        recent: Vec::new(),
    }];
    if let Some(config) = context.config.as_ref().and_then(|c| c.effective().ok()) {
        let identities = config.quality_identities();
        // Direct egress is also isolated by egress settings and core version without storing raw config text.
        paths[0].revision = engine::link_check::direct_revision(&config);
        paths.extend(identities.into_iter().map(|i| PathStatus {
            selected: settings.paths.contains(&i.id),
            id: i.id,
            name: i.name,
            revision: engine::link_check::path_revision(&config, &i.revision),
            core_version: i.core_version,
            state: String::new(),
            latest: None,
            count: 0,
            succeeded: 0,
            recent: Vec::new(),
        }));
    }
    paths
}
fn sample(
    previous: Option<&Sample>,
    result: Result<u64, engine::link_check::ProbeError>,
    time: u64,
    interval: u64,
) -> Sample {
    // Restart evidence accumulation after a long observation gap so failures before and after sleep are not treated as consecutive.
    let previous = previous.filter(|p| time >= p.time && time - p.time <= interval * 10_000);
    let mut sample = Sample {
        time,
        latency_ms: result.as_ref().ok().copied(),
        network_unavailable: matches!(
            result,
            Err(engine::link_check::ProbeError::NetworkUnavailable)
        ),
        error: result.err().map(|error| error.message().to_owned()),
        event: None,
        failures: 0,
        successes: 0,
        unhealthy: previous.is_some_and(|p| p.unhealthy),
    };
    if sample.network_unavailable {
        // Network unavailability is not evidence of proxy failure; reset consecutive failure and success streaks.
        sample.unhealthy = previous.is_some_and(|p| p.unhealthy);
    } else if sample.error.is_some() {
        sample.failures = previous.map_or(1, |p| p.failures.saturating_add(1));
        if sample.failures >= 3 && !sample.unhealthy {
            sample.unhealthy = true;
            sample.event = Some("unavailable".into());
        }
    } else {
        sample.successes = previous.map_or(1, |p| p.successes.saturating_add(1));
        if sample.unhealthy && sample.successes >= 2 {
            sample.unhealthy = false;
            sample.event = Some("recovered".into());
        }
    }
    sample
}
fn delay(settings: &Settings, latest: Option<&Sample>) -> Duration {
    let multiplier = latest.map_or(1, |p| 1u64 << p.failures.min(3));
    Duration::from_secs(settings.interval_seconds * multiplier)
}
struct Job {
    path: PathStatus,
    task: tokio::task::JoinHandle<Result<u64, engine::link_check::ProbeError>>,
    target: String,
}
struct Worker {
    store: Store,
    settings: Settings,
    context: Arc<Mutex<Arc<Context>>>,
    observed: (u64, bool),
    runtime: tokio::runtime::Runtime,
    job: Option<Job>,
    due: BTreeMap<String, Instant>,
    manual: Vec<String>,
    next: Instant,
    storage_error: Option<String>,
}
impl Worker {
    fn open(path: &Path, context: Arc<Mutex<Arc<Context>>>) -> Result<Self, String> {
        let store = Store::open(path)?;
        let settings = store.settings()?;
        let observed = {
            let c = context.lock().unwrap();
            (c.revision, c.enabled)
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("cage-link-probe")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            store,
            settings,
            context,
            observed,
            runtime,
            job: None,
            due: BTreeMap::new(),
            manual: Vec::new(),
            next: Instant::now() + Duration::from_secs(2),
            storage_error: None,
        })
    }
    fn cancel(&mut self) {
        if let Some(job) = self.job.take() {
            job.task.abort();
        }
        self.manual.clear();
        self.due.clear();
    }
    fn handle(&mut self, request: Request) -> Result<Snapshot, String> {
        let context = self.context.lock().unwrap().clone();
        self.reconcile(&context);
        match request {
            Request::Configure { settings } => {
                validate_settings(&settings)?;
                let available = paths(&context, &settings);
                if settings
                    .paths
                    .iter()
                    .any(|id| !available.iter().any(|p| &p.id == id))
                {
                    return Err("Check path no longer exists; select another path".into());
                }
                self.store.configure(&settings)?;
                self.cancel();
                self.settings = settings;
                self.next = Instant::now() + Duration::from_secs(2);
            }
            Request::Run => {
                if self.job.is_some() || !self.manual.is_empty() {
                    return Err("A link check is already running; wait for it to finish".into());
                }
                if context.config.is_none() {
                    return Err("No proxy configuration is saved yet.".into());
                }
                self.manual = paths(&context, &self.settings)
                    .into_iter()
                    .filter(|p| p.selected)
                    .map(|p| p.id)
                    .collect();
                self.next = Instant::now();
            }
            Request::Clear => {
                self.store
                    .db
                    .execute("DELETE FROM check_samples", [])
                    .map_err(|e| e.to_string())?;
                crate::storage::reclaim_sqlite_space(&self.store.db);
                self.cancel();
                self.storage_error = None;
                self.next = Instant::now() + Duration::from_secs(2);
            }
            Request::Read { path_id, hours } => return self.snapshot(path_id, hours.unwrap_or(24)),
        }
        self.snapshot(None, 24)
    }
    fn snapshot(&self, path_id: Option<String>, hours: u32) -> Result<Snapshot, String> {
        let context = self.context.lock().unwrap().clone();
        let until = now();
        let since = until.saturating_sub(u64::from(hours.clamp(1, 168)) * 3_600_000);
        let mut paths = paths(&context, &self.settings);
        let target = target(&self.settings);
        let mut history = Vec::new();
        let mut truncated = false;
        for path in &mut paths {
            path.latest = self.store.latest(path, &target)?;
            (path.count, path.succeeded) = self.store.counts(path, &target, since, until)?;
            path.state = if !path.selected {
                "unselected"
            } else if self.job.as_ref().is_some_and(|j| j.path.id == path.id) {
                "checking"
            } else if !self.settings.enabled || !context.enabled {
                "paused"
            } else if let Some(latest) = &path.latest {
                if latest.time > until
                    || until - latest.time > self.settings.interval_seconds * 10_000
                {
                    "stale"
                } else if latest.network_unavailable {
                    "networkUnavailable"
                } else if latest.unhealthy {
                    "unavailable"
                } else if latest.error.is_some() {
                    "suspect"
                } else {
                    "available"
                }
            } else {
                "unknown"
            }
            .into();
            if path.count > 0 {
                path.recent = self.store.recent(path, &target, since, until)?;
            }
            if path_id.as_ref() == Some(&path.id) {
                (history, truncated) = self.store.history(path, &target, since, until)?;
            }
        }
        Ok(Snapshot {
            settings: self.settings.clone(),
            running: self.job.is_some() || !self.manual.is_empty(),
            paused: !context.enabled,
            storage_error: self.storage_error.clone(),
            paths,
            history,
            truncated,
            since,
            until,
        })
    }
    fn reconcile(&mut self, context: &Context) {
        let observed = (context.revision, context.enabled);
        if observed != self.observed {
            self.cancel();
            self.observed = observed;
            self.next = Instant::now() + Duration::from_secs(2);
        }
    }
    fn tick(&mut self) {
        let context = self.context.lock().unwrap().clone();
        self.reconcile(&context);
        if self.job.as_ref().is_some_and(|j| j.task.is_finished()) {
            let job = self.job.take().unwrap();
            let result = self
                .runtime
                .block_on(job.task)
                .unwrap_or_else(|_| Err("Link check interrupted".into()));
            match self
                .store
                .latest(&job.path, &job.target)
                .and_then(|previous| {
                    let sample = sample(
                        previous.as_ref(),
                        result,
                        now(),
                        self.settings.interval_seconds,
                    );
                    self.store.record(&job.path, &job.target, &sample)?;
                    Ok(sample)
                }) {
                Ok(sample) => {
                    self.storage_error = None;
                    self.due.insert(
                        job.path.id,
                        Instant::now() + delay(&self.settings, Some(&sample)),
                    );
                }
                Err(error) => {
                    self.storage_error = Some(error);
                    self.due
                        .insert(job.path.id, Instant::now() + Duration::from_secs(60));
                }
            }
            self.next = Instant::now() + Duration::from_secs(1);
        }
        if self.job.is_some() || Instant::now() < self.next {
            return;
        }
        let manual = !self.manual.is_empty();
        if !manual && (!self.settings.enabled || !context.enabled) {
            return;
        }
        let Some(config) = context.config.as_ref() else {
            return;
        };
        let available = paths(&context, &self.settings);
        let path = if manual {
            let id = self.manual.remove(0);
            available.into_iter().find(|p| p.id == id)
        } else {
            available
                .into_iter()
                .filter(|p| p.selected)
                .find(|p| self.due.get(&p.id).is_none_or(|due| *due <= Instant::now()))
        };
        let Some(path) = path else {
            self.next = self
                .due
                .values()
                .copied()
                .filter(|due| *due > Instant::now())
                .min()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(30));
            return;
        };
        let name = (path.id != DIRECT).then(|| path.name.clone());
        let task = self.runtime.spawn(engine::link_check::probe(
            config.clone(),
            name,
            self.settings.url.clone(),
            self.settings.expected_status,
        ));
        self.job = Some(Job {
            path,
            task,
            target: target(&self.settings),
        });
    }
}

#[cfg(test)]
mod tests;
