//! Node-local per-user traffic ledger. Application payload is counted per direction; the multiplier affects billed bytes only.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
const SCALE: u128 = 1_000_000;
const FILE_NAME: &str = "user-traffic.json";
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    user_id: String,
    rx_bytes: u64,
    tx_bytes: u64,
    weighted_micros: u128,
    settled_bytes: u64,
    multiplier_micros: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserTraffic {
    pub user_id: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub billed_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_connections: Option<u64>,
}
struct Bucket {
    record: Record,
    rx: AtomicU64,
    tx: AtomicU64,
    active: AtomicU64,
}
impl Bucket {
    fn new(mut record: Record, factor: u64) -> Self {
        if record.multiplier_micros != factor {
            record.settled_bytes =
                record.settled_bytes.saturating_add(
                    record.weighted_micros.div_ceil(SCALE).min(u64::MAX as u128) as u64,
                );
            record.weighted_micros = 0;
            record.multiplier_micros = factor;
        }
        Self {
            record,
            rx: AtomicU64::new(0),
            tx: AtomicU64::new(0),
            active: AtomicU64::new(0),
        }
    }
    fn snapshot(&self) -> Record {
        let rx = self.rx.load(Ordering::Relaxed);
        let tx = self.tx.load(Ordering::Relaxed);
        Record {
            rx_bytes: self.record.rx_bytes.saturating_add(rx),
            tx_bytes: self.record.tx_bytes.saturating_add(tx),
            weighted_micros: self
                .record
                .weighted_micros
                .saturating_add((rx as u128 + tx as u128) * self.record.multiplier_micros as u128),
            ..self.record.clone()
        }
    }
}
pub struct UserTrafficHub {
    buckets: RwLock<BTreeMap<String, Arc<Bucket>>>,
    multiplier: AtomicU64,
}
impl Default for UserTrafficHub {
    fn default() -> Self {
        Self {
            buckets: RwLock::new(BTreeMap::new()),
            multiplier: AtomicU64::new(SCALE as u64),
        }
    }
}
pub fn global() -> &'static Arc<UserTrafficHub> {
    static HUB: OnceLock<Arc<UserTrafficHub>> = OnceLock::new();
    HUB.get_or_init(|| {
        Arc::new(UserTrafficHub {
            multiplier: AtomicU64::new(SCALE as u64),
            ..Default::default()
        })
    })
}
/// Fixed-point multiplier with up to six decimal places to avoid floating-point rounding drift.
pub fn multiplier(value: f64) -> io::Result<u64> {
    let scaled = value * SCALE as f64;
    if !value.is_finite()
        || value <= 0.0
        || value > 1_000_000.0
        || (scaled - scaled.round()).abs() > 0.00001
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "traffic multiplier must be > 0, <= 1000000, and have at most 6 decimal places",
        ));
    }
    Ok(scaled.round() as u64)
}
impl UserTrafficHub {
    pub fn register(self: &Arc<Self>, user_id: &str) -> Tracker {
        let bucket = {
            let mut buckets = self.buckets.write().unwrap();
            buckets
                .entry(user_id.to_owned())
                .or_insert_with(|| {
                    Arc::new(Bucket::new(
                        Record {
                            user_id: user_id.to_owned(),
                            ..Default::default()
                        },
                        self.multiplier.load(Ordering::Relaxed),
                    ))
                })
                .clone()
        };
        bucket.active.fetch_add(1, Ordering::Relaxed);
        Tracker { bucket }
    }
    pub fn snapshot(&self) -> Vec<UserTraffic> {
        self.buckets
            .read()
            .unwrap()
            .values()
            .map(|bucket| {
                let record = bucket.snapshot();
                UserTraffic {
                    user_id: record.user_id.clone(),
                    rx_bytes: record.rx_bytes,
                    tx_bytes: record.tx_bytes,
                    billed_bytes: record.settled_bytes.saturating_add(
                        record.weighted_micros.div_ceil(SCALE).min(u64::MAX as u128) as u64,
                    ),
                    active_connections: Some(bucket.active.load(Ordering::Relaxed)),
                }
            })
            .collect()
    }
    fn records(&self) -> Vec<Record> {
        self.buckets
            .read()
            .unwrap()
            .values()
            .map(|b| b.snapshot())
            .collect()
    }
}
pub struct Tracker {
    bucket: Arc<Bucket>,
}
impl Tracker {
    pub fn upload(&self, bytes: u64) {
        self.add(bytes, true);
    }
    pub fn download(&self, bytes: u64) {
        self.add(bytes, false);
    }
    fn add(&self, bytes: u64, upload: bool) {
        let counter = if upload {
            &self.bucket.rx
        } else {
            &self.bucket.tx
        };
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_add(bytes))
        });
    }
}
impl Drop for Tracker {
    fn drop(&mut self) {
        self.bucket.active.fetch_sub(1, Ordering::Relaxed);
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    version: u32,
    users: Vec<Record>,
}
fn load(path: &Path) -> io::Result<Vec<Record>> {
    let content = match fs::read(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(error) => return Err(error),
    };
    let ledger: Ledger = serde_json::from_slice(&content).map_err(io::Error::other)?;
    if ledger.version != 1 {
        return Err(io::Error::other("unsupported user traffic ledger version"));
    }
    let mut ids = std::collections::HashSet::new();
    if ledger
        .users
        .iter()
        .any(|row| row.user_id.is_empty() || !ids.insert(row.user_id.clone()))
    {
        return Err(io::Error::other("user traffic ledger contains duplicate or empty user IDs"));
    }
    Ok(ledger.users)
}
fn save(hub: &UserTrafficHub, path: &Path) -> io::Result<()> {
    let temporary = path.with_extension("json.tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    serde_json::to_writer(
        &mut file,
        &Ledger {
            version: 1,
            users: hub.records(),
        },
    )
    .map_err(io::Error::other)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    #[cfg(unix)]
    File::open(path.parent().unwrap())?.sync_all()?;
    Ok(())
}
/// Single-writer ledger flushed periodically and settled synchronously on exit; abrupt termination may lose unflushed deltas.
pub struct LocalLedger {
    stop: Option<std::sync::mpsc::Sender<()>>,
    worker: Option<std::thread::JoinHandle<io::Result<()>>>,
    _lock: File,
}
impl LocalLedger {
    pub fn start(directory: &Path, factor: f64) -> io::Result<Self> {
        Self::start_with_hub(directory, factor, global().clone())
    }
    fn start_with_hub(directory: &Path, factor: f64, hub: Arc<UserTrafficHub>) -> io::Result<Self> {
        let factor = multiplier(factor)?;
        fs::create_dir_all(directory)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("user-traffic.lock"))?;
        lock.try_lock().map_err(io::Error::other)?;
        let path = directory.join(FILE_NAME);
        let rows = load(&path)?;
        {
            let mut buckets = hub.buckets.write().unwrap();
            if !buckets.is_empty() {
                return Err(io::Error::other("traffic ledger must be loaded before starting user sessions"));
            }
            for row in rows {
                buckets.insert(row.user_id.clone(), Arc::new(Bucket::new(row, factor)));
            }
        }
        hub.multiplier.store(factor, Ordering::Relaxed);
        save(&hub, &path)?;
        let (stop, rx) = std::sync::mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("cage-user-traffic".into())
            .spawn(move || {
                loop {
                    match rx.recv_timeout(Duration::from_secs(1)) {
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            if let Err(error) = save(&hub, &path) {
                                tracing::error!(%error, "failed to write user traffic ledger");
                            }
                        }
                        _ => return save(&hub, &path),
                    }
                }
            })?;
        Ok(Self {
            stop: Some(stop),
            worker: Some(worker),
            _lock: lock,
        })
    }
    pub fn finish(mut self) -> io::Result<()> {
        self.stop.take();
        self.worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| io::Error::other("traffic ledger worker thread panicked"))?
    }
}
impl Drop for LocalLedger {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            if let Err(error) = worker
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("traffic ledger worker thread panicked")))
            {
                tracing::error!(%error, "failed to save user traffic ledger on exit");
            }
        }
    }
}
/// Reads cumulative totals from the atomically published local ledger without modifying a running service.
pub fn read(directory: &Path, user_id: Option<&str>) -> io::Result<Vec<UserTraffic>> {
    fs::metadata(directory.join(FILE_NAME))?;
    Ok(load(&directory.join(FILE_NAME))?
        .into_iter()
        .filter(|row| user_id.is_none_or(|id| id == row.user_id))
        .map(|row| UserTraffic {
            user_id: row.user_id,
            rx_bytes: row.rx_bytes,
            tx_bytes: row.tx_bytes,
            billed_bytes: row
                .settled_bytes
                .saturating_add(row.weighted_micros.div_ceil(SCALE).min(u64::MAX as u128) as u64),
            active_connections: None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parallel_sessions_share_atomic_user_counters() {
        let hub = Arc::new(UserTrafficHub::default());
        hub.multiplier
            .store(multiplier(1.25).unwrap(), Ordering::Relaxed);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let hub = hub.clone();
                std::thread::spawn(move || {
                    let user = hub.register("same-user");
                    for _ in 0..1000 {
                        user.upload(3);
                        user.download(7);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        for _ in 0..2 {
            let row = hub.snapshot().remove(0);
            assert_eq!(
                (
                    row.rx_bytes,
                    row.tx_bytes,
                    row.billed_bytes,
                    row.active_connections
                ),
                (24000, 56000, 100000, Some(0))
            );
        }
    }
    #[test]
    fn cumulative_rounding_directions_and_restart() {
        let dir = std::env::temp_dir().join(format!("cage-user-traffic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let hub = Arc::new(UserTrafficHub::default());
        let ledger = LocalLedger::start_with_hub(&dir, 1.25, hub.clone()).unwrap();
        assert!(
            LocalLedger::start_with_hub(&dir, 2.0, Arc::new(UserTrafficHub::default())).is_err()
        );
        {
            let a = hub.register("a");
            let b = hub.register("b");
            a.upload(1);
            a.download(3);
            b.download(7);
        }
        let snapshot = hub.snapshot();
        assert_eq!(
            (
                snapshot[0].rx_bytes,
                snapshot[0].tx_bytes,
                snapshot[0].billed_bytes,
                snapshot[0].active_connections
            ),
            (1, 3, 5, Some(0))
        );
        ledger.finish().unwrap();
        let restored = Arc::new(UserTrafficHub::default());
        let ledger = LocalLedger::start_with_hub(&dir, 2.0, restored.clone()).unwrap();
        restored.register("a").upload(1);
        ledger.finish().unwrap();
        let a = read(&dir, Some("a")).unwrap().remove(0);
        assert_eq!((a.rx_bytes, a.tx_bytes, a.billed_bytes), (2, 3, 7));
        assert!(multiplier(f64::NAN).is_err());
        assert!(multiplier(0.0).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
