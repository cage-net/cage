//! Statistics and history databases. Each dataset upgrades independently, committing migration markers and data in the same transaction.
mod budget;
mod import;
mod legacy;
#[cfg(test)]
mod tests;
pub(crate) use budget::Capacity;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{fs, path::Path, time::Duration};

pub(crate) const STATS: &str = "stats.sqlite3";
pub(crate) const HISTORY: &str = "history.sqlite3";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dataset {
    Application,
    Rule,
    Quality,
    DnsQuality,
    Connections,
    DnsRecords,
    Events,
    Checks,
}

impl Dataset {
    pub(crate) fn legacy(self) -> &'static str {
        match self {
            Self::Application => "application-usage.sqlite3",
            Self::Rule => "rule-usage.sqlite3",
            Self::Quality => "quality.sqlite3",
            Self::DnsQuality => "dns-quality.sqlite3",
            Self::Connections => "connections.sqlite3",
            Self::DnsRecords => "dns-records.sqlite3",
            Self::Events => "runtime-events.sqlite3",
            Self::Checks => "link-checks.sqlite3",
        }
    }
    pub(crate) fn budget_mib(self) -> u32 {
        let (key, default) = match self {
            Self::Connections => ("CAGE_HISTORY_MAX_MIB", 256),
            Self::DnsRecords => ("CAGE_DNS_RECORDS_MAX_MIB", 64),
            Self::Quality => ("CAGE_QUALITY_MAX_MIB", 128),
            Self::Events => return 16,
            _ => return 32,
        };
        std::env::var(key)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(default)
            .clamp(8, 1024)
    }
    pub(crate) fn database(self) -> &'static str {
        match self {
            Self::Application | Self::Rule | Self::Quality | Self::DnsQuality => STATS,
            _ => HISTORY,
        }
    }

    /// Retains the legacy collector lock name so daemons before and after upgrade enforce the same exclusive ownership.
    pub(crate) fn claim_writer(self, path: &Path) -> Result<fs::File, String> {
        let dir = path.parent().ok_or("Invalid database directory")?;
        fs::create_dir_all(dir).map_err(err)?;
        let owner = private_file(&dir.join(self.legacy()).with_extension("lock"))?;
        owner
            .try_lock()
            .map_err(|error| format!("Failed to acquire exclusive collector lock: {error}"))?;
        Ok(owner)
    }

    pub(crate) fn open(self, path: &Path, memory: bool) -> Result<Connection, String> {
        if memory {
            let mut db = Connection::open_in_memory().map_err(err)?;
            db.pragma_update(None, "foreign_keys", true).map_err(err)?;
            set_capacity(&db, self.budget_mib())?;
            self.initialize(&mut db, None, false)?;
            return Ok(db);
        }
        let dir = path.parent().ok_or("Invalid database directory")?;
        fs::create_dir_all(dir).map_err(err)?;
        let dir = dir.canonicalize().map_err(err)?;
        let path = dir.join(path.file_name().ok_or("Invalid database file name")?);
        // Multiple collector threads and processes sharing the database must wait for initialization, migration, and legacy file retirement to finish.
        let guard = private_file(&path.with_extension("migration.lock"))?;
        guard.lock().map_err(err)?;
        let expected = if self.database() == STATS {
            u32::from_be_bytes(*b"CGST")
        } else {
            u32::from_be_bytes(*b"CGHI")
        };
        let db = open_database(&path, expected)?;
        let mut db = self.migrate(db, &dir)?;
        let datasets = if self.database() == STATS {
            [
                Self::Application,
                Self::Rule,
                Self::Quality,
                Self::DnsQuality,
            ]
        } else {
            [
                Self::Connections,
                Self::DnsRecords,
                Self::Events,
                Self::Checks,
            ]
        };
        set_capacity(&db, datasets.into_iter().map(Self::budget_mib).sum())?;
        db.set_transaction_behavior(TransactionBehavior::Immediate);
        Ok(db)
    }

    fn migrate(self, mut db: Connection, dir: &Path) -> Result<Connection, String> {
        let state: Option<(u32, bool)> = db
            .query_row(
                "SELECT version, retire_legacy FROM datasets WHERE name=?1",
                [self.legacy()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(err)?;
        let old = dir.join(self.legacy());
        let staged = old.with_extension("sqlite3.importing");
        let retire = match state {
            None => {
                let present = legacy::stage(&old, &staged)?;
                if let Err(error) =
                    self.initialize(&mut db, present.then_some(staged.as_path()), true)
                {
                    drop(db);
                    if present {
                        legacy::restore(&old, &staged)?;
                    }
                    return Err(format!("Failed to migrate {}: {error}", self.legacy()));
                }
                present
            }
            Some((1, pending)) => pending,
            Some(_) => return Err("Incompatible data version".into()),
        };
        if retire {
            // Data is already committed. Retirement only touches files claimed during migration; the new database remains usable if retirement fails.
            let retired = legacy::retire(&staged).and_then(|()| {
                db.execute(
                    "UPDATE datasets SET retire_legacy=0 WHERE name=?1",
                    [self.legacy()],
                )
                .map_err(err)?;
                Ok(())
            });
            if let Err(error) = retired {
                tracing::warn!(%error, dataset=self.legacy(), "Legacy database awaiting cleanup");
            }
        }
        Ok(db)
    }

    fn initialize(
        self,
        db: &mut Connection,
        source: Option<&Path>,
        persistent: bool,
    ) -> Result<(), String> {
        if let Some(path) = source {
            db.execute(
                "ATTACH DATABASE ?1 AS old",
                [path.to_str().ok_or("Invalid database path")?],
            )
            .map_err(err)?;
        }
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        import::install(&tx, self, source.is_some()).map_err(err)?;
        if persistent {
            tx.execute(
                "INSERT INTO datasets VALUES(?1,1,?2)",
                rusqlite::params![self.legacy(), source.is_some()],
            )
            .map_err(err)?;
        }
        tx.commit().map_err(err)?;
        if source.is_some() {
            db.execute_batch("DETACH DATABASE old").map_err(err)?;
        }
        Ok(())
    }
}

fn set_capacity(db: &Connection, mib: u32) -> Result<(), String> {
    let page_size: u64 = db
        .pragma_query_value(None, "page_size", |r| r.get(0))
        .map_err(err)?;
    db.pragma_update(
        None,
        "max_page_count",
        u64::from(mib) * 1024 * 1024 / page_size,
    )
    .map_err(err)
}

fn open_database(path: &Path, expected: u32) -> Result<Connection, String> {
    // Existing SQLite files are managed by the VFS; directly opening and closing a descriptor would release this process's POSIX locks.
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(err(error)),
    }
    let mut db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(err)?;
    db.busy_timeout(Duration::from_secs(5)).map_err(err)?;
    let version: u32 = db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(err)?;
    let app_id: u32 = db
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(err)?;
    if version > 1 || (app_id != expected && (version != 0 || app_id != 0)) {
        return Err("Incompatible database version".into());
    }
    if version == 0 {
        let tables: usize = db
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='table'",
                [],
                |r| r.get(0),
            )
            .map_err(err)?;
        if tables != 0 {
            return Err("Unrecognized existing database".into());
        }
        db.execute_batch("PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_mode=WAL;")
            .map_err(err)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        tx.execute_batch("CREATE TABLE datasets(name TEXT PRIMARY KEY, version INTEGER NOT NULL, retire_legacy INTEGER NOT NULL);").map_err(err)?;
        tx.pragma_update(None, "application_id", expected)
            .map_err(err)?;
        tx.pragma_update(None, "user_version", 1).map_err(err)?;
        tx.commit().map_err(err)?;
    }
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA cache_size=-2048; PRAGMA wal_autocheckpoint=128; PRAGMA journal_size_limit=1048576; PRAGMA foreign_keys=ON;").map_err(err)?;
    Ok(db)
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn private_file(path: &Path) -> Result<fs::File, String> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    Ok(file)
}
