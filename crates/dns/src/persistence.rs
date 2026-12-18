//! Rebuildable DNS cache snapshots. A dedicated thread handles SQLite I/O off the query hot path.
mod network;
use crate::{Service, cache::Cache};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ROWS: usize = 4096;
const BYTES: usize = 4 * 1024 * 1024;
const INTERVAL: Duration = Duration::from_secs(5);

/// Returns a digest of the current network context without exposing addresses, interface details, or network names.
pub fn network_identity() -> Option<String> {
    network::read().map(|value| format!("{:x}", Sha256::digest(value)))
}

#[derive(Clone)]
pub(super) struct Row {
    pub query: Vec<u8>,
    pub response: Vec<u8>,
    pub route: Vec<usize>,
    pub backend: Option<u32>,
    pub interface: Option<u32>,
    pub dscp: Option<u8>,
    pub mark: Option<u32>,
    pub source_ipv4: Option<String>,
    pub source_ipv6: Option<String>,
    pub target_family: Option<String>,
    pub stored: i64,
    pub expires: i64,
}

pub(super) fn millis(time: SystemTime) -> Option<i64> {
    time.duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

pub(crate) struct Worker(mpsc::Sender<()>);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

impl Service {
    /// Opt-in for background daemons; foreground services without a state directory remain memory-only.
    /// Raw configuration bytes are only hashed for the context digest and are never written to SQLite.
    pub fn persist_cache(&self, directory: &Path, configuration: &[u8]) {
        self.persist_cache_observed(directory, configuration, Arc::new(|_| {}));
    }
    pub fn persist_cache_observed(
        &self,
        directory: &Path,
        configuration: &[u8],
        observer: Arc<dyn Fn(bool) + Send + Sync>,
    ) {
        if self.cache.capacity() == 0
            || std::env::var("CAGE_DNS_CACHE_MODE").as_deref() == Ok("memory")
        {
            return;
        }
        let mut slot = self.persistence.lock().unwrap();
        if slot.is_some() {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        let cache = self.cache.clone();
        let configuration = Sha256::digest(configuration).to_vec();
        let path = directory.join("dns-cache.sqlite3");
        match std::thread::Builder::new()
            .name("cage-dns-cache".into())
            .spawn(move || {
                run_observed(
                    path,
                    cache,
                    configuration,
                    receiver,
                    network::read,
                    observer,
                )
            }) {
            Ok(_) => *slot = Some(Worker(sender)),
            Err(error) => tracing::warn!(%error, "failed to spawn DNS cache persistence thread"),
        }
    }
}

#[cfg(test)]
fn run(
    path: PathBuf,
    cache: Arc<Cache>,
    configuration: Vec<u8>,
    receiver: mpsc::Receiver<()>,
    network: impl Fn() -> Option<Vec<u8>>,
) {
    run_observed(
        path,
        cache,
        configuration,
        receiver,
        network,
        Arc::new(|_| {}),
    );
}
fn run_observed(
    path: PathBuf,
    cache: Arc<Cache>,
    configuration: Vec<u8>,
    receiver: mpsc::Receiver<()>,
    network: impl Fn() -> Option<Vec<u8>>,
    observer: Arc<dyn Fn(bool) + Send + Sync>,
) {
    let mut database = None;
    let mut last_commit = Instant::now() - INTERVAL;
    let mut previous = None;
    let mut last_revision = None;
    let mut next_expiry = None;
    let mut initial = true;
    let mut failed = false;
    loop {
        let network = network();
        #[cfg(feature = "quality-statistics")]
        let identity = network
            .as_ref()
            .map(|network| format!("{:x}", Sha256::digest(network)));
        let context = network.map(|network| {
            let mut hash = Sha256::new();
            hash.update(&configuration);
            hash.update(network);
            hash.finalize().to_vec()
        });
        #[cfg(feature = "quality-statistics")]
        let generation = cache.set_network_context(context.clone(), identity);
        #[cfg(not(feature = "quality-statistics"))]
        let generation = cache.set_network(context.clone());
        let changed = context != previous;
        if changed {
            previous = context.clone();
        }
        let now = millis(SystemTime::now());
        if let (Some(context), Some(now)) = (context, now) {
            let result = (|| -> rusqlite::Result<()> {
                if database.is_none() {
                    database = Some(Store::open(&path)?);
                }
                let store = database.as_mut().unwrap();
                if initial {
                    let rows = store.load(&context, now)?;
                    cache.restore(&context, generation, rows);
                    initial = false;
                }
                let revision = cache.revision();
                let expiring = next_expiry.is_some_and(|expiry| expiry <= now);
                if (last_commit.elapsed() >= INTERVAL || changed || expiring)
                    && (last_revision != Some(revision) || expiring)
                {
                    if let Some(rows) = cache.snapshot(&context) {
                        store.save(&context, &rows, now)?;
                        next_expiry = rows.iter().map(|row| row.expires).min();
                    }
                    last_commit = Instant::now();
                    last_revision = Some(revision);
                }
                Ok(())
            })();
            if let Err(error) = result {
                if !failed {
                    tracing::warn!(%error, "failed to save or restore DNS cache; continuing with in-memory cache");
                }
                observer(true);
                failed = true;
                // Do not auto-delete a corrupt or incompatible database; retry periodically.
            } else if failed {
                tracing::info!("DNS cache persistence recovered");
                observer(false);
                failed = false;
            }
        } else {
            // Skip restore when network context is unavailable; do not re-import stale snapshots on later network changes.
            initial = false;
        }
        if receiver.recv_timeout(Duration::from_secs(1)) != Err(mpsc::RecvTimeoutError::Timeout) {
            // Final flush runs on the background thread so host teardown never blocks on disk I/O.
            if let (Some(store), Some(context), Some(now)) = (
                database.as_mut(),
                previous.as_ref(),
                millis(SystemTime::now()),
            ) && let Some(rows) = cache.snapshot(context)
                && let Err(error) = store.save(context, &rows, now)
            {
                observer(true);
                tracing::warn!(%error, "final DNS cache save failed");
            }
            break;
        }
    }
}

struct Store(Connection);
impl Store {
    fn open(path: &Path) -> rusqlite::Result<Self> {
        // Tighten file permissions before SQLite creates sidecar files; do not truncate existing files.
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_millis(100))?;
        connection.execute_batch(
            "PRAGMA cache_size=-512; PRAGMA temp_store=MEMORY; PRAGMA max_page_count=2048;
            PRAGMA journal_mode=DELETE; PRAGMA synchronous=NORMAL;",
        )?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if !matches!(version, 0..=3) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        if version == 1 {
            connection.execute_batch("BEGIN; ALTER TABLE cache ADD COLUMN backend INTEGER; PRAGMA user_version=2; COMMIT;")?;
        }
        if matches!(version, 1 | 2) {
            connection.execute_batch("BEGIN; ALTER TABLE cache ADD COLUMN source_ipv4 TEXT; ALTER TABLE cache ADD COLUMN source_ipv6 TEXT; ALTER TABLE cache ADD COLUMN target_family TEXT; PRAGMA user_version=3; COMMIT;")?;
        }
        connection.execute_batch("BEGIN;
            CREATE TABLE IF NOT EXISTS cache (
                context BLOB NOT NULL, key BLOB NOT NULL, query BLOB NOT NULL, response BLOB NOT NULL,
                interface INTEGER, dscp INTEGER, mark INTEGER, stored INTEGER NOT NULL, expires INTEGER NOT NULL, route BLOB NOT NULL, backend INTEGER, source_ipv4 TEXT, source_ipv6 TEXT, target_family TEXT,
                PRIMARY KEY(context,key));
            CREATE INDEX IF NOT EXISTS cache_expiry ON cache(expires);
            CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), saved INTEGER NOT NULL);
            PRAGMA user_version=3; COMMIT;")?;
        Ok(Self(connection))
    }

    fn load(&self, context: &[u8], now: i64) -> rusqlite::Result<Vec<Row>> {
        let start = Instant::now();
        self.0.progress_handler(
            1000,
            Some(move || start.elapsed() > Duration::from_millis(100)),
        );
        let result = (|| {
            let saved = self
                .0
                .query_row("SELECT saved FROM state WHERE id=1", [], |row| {
                    row.get::<_, i64>(0)
                });
            if !matches!(saved, Ok(saved) if saved <= now) {
                return Ok(Vec::new());
            }
            let mut statement = self.0.prepare(
                "SELECT query,response,interface,dscp,mark,stored,expires,route,backend,source_ipv4,source_ipv6,target_family
                FROM cache WHERE context=?1 AND expires>?2 AND stored<=?2
                    AND length(query) BETWEEN 12 AND 65535 AND length(response) BETWEEN 12 AND 65535 AND length(route)<=65535
                ORDER BY expires DESC LIMIT ?3",
            )?;
            let mut cursor = statement.query(params![context, now, ROWS])?;
            let mut rows = Vec::new();
            let mut bytes = 0;
            while let Some(row) = cursor.next()? {
                let query: Vec<u8> = row.get(0)?;
                let response: Vec<u8> = row.get(1)?;
                let route: Vec<u8> = row.get(7)?;
                bytes += query.len() + response.len() + route.len();
                if bytes > BYTES {
                    break;
                }
                let Ok(route) = serde_json::from_slice(&route) else {
                    continue;
                };
                rows.push(Row {
                    route,
                    backend: row.get(8)?,
                    query,
                    response,
                    interface: row.get(2)?,
                    dscp: row.get(3)?,
                    mark: row.get(4)?,
                    stored: row.get(5)?,
                    expires: row.get(6)?,
                    source_ipv4: row.get(9)?,
                    source_ipv6: row.get(10)?,
                    target_family: row.get(11)?,
                });
            }
            Ok(rows)
        })();
        self.0.progress_handler(0, None::<fn() -> bool>);
        result
    }

    fn save(&mut self, context: &[u8], rows: &[Row], now: i64) -> rusqlite::Result<()> {
        let transaction = self.0.transaction()?;
        let saved = transaction
            .query_row("SELECT saved FROM state WHERE id=1", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(now);
        if saved > now {
            transaction.execute("DELETE FROM cache", [])?;
        }
        transaction.execute("DELETE FROM cache WHERE expires<=?1 OR stored>?1", [now])?;
        // Retain only the current snapshot per context so stale entries are never resurrected after clock skew or cache clear.
        transaction.execute("DELETE FROM cache WHERE context=?1", [context])?;
        for row in rows {
            let mut key = Sha256::new();
            key.update(&row.query);
            let route = serde_json::to_vec(&row.route).expect("DNS route indices serialize");
            key.update(&route);
            key.update(format!(
                "{:?}/{:?}/{:?}/{:?}/{:?}/{:?}",
                row.interface,
                row.dscp,
                row.mark,
                row.source_ipv4,
                row.source_ipv6,
                row.target_family
            ));
            let key = key.finalize().to_vec();
            transaction.execute("INSERT INTO cache VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
                ON CONFLICT(context,key) DO UPDATE SET response=excluded.response, stored=excluded.stored,
                expires=excluded.expires WHERE excluded.stored>cache.stored",
                params![context, key, row.query, row.response, row.interface, row.dscp, row.mark, row.stored, row.expires, route, row.backend, row.source_ipv4, row.source_ipv6, row.target_family])?;
        }
        transaction.execute("DELETE FROM cache WHERE rowid IN
            (SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (ORDER BY stored DESC, rowid DESC) AS position,
                SUM(length(query)+length(response)+length(route)) OVER (ORDER BY stored DESC, rowid DESC) AS bytes FROM cache)
                WHERE position>?1 OR bytes>?2)", params![ROWS, BYTES])?;
        transaction.execute(
            "INSERT INTO state VALUES (1,?1) ON CONFLICT(id) DO UPDATE SET saved=excluded.saved",
            [now],
        )?;
        transaction.commit()
    }
}

#[cfg(test)]
mod tests;
