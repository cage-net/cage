//! Persistence for configuration, runtime state, and provider snapshots.
use engine::ProxyConfig;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Persisted configuration and runtime state record.
#[derive(Clone)]
pub struct SavedState {
    pub revision: u64,
    pub enabled: bool,
    pub config: Option<ProxyConfig>,
}

/// User configuration file; read on daemon startup and updated when configs are applied over the control protocol.
pub const CONFIG_FILE: &str = "config.json";
/// Runtime's own state record (revision and proxy enabled flag), separate from user configuration.
pub const STATE_FILE: &str = "state.json";

/// Paths for the configuration file and state record. Linux services split them across `/etc` and `/var/lib`; other platforms keep them in the same directory.
#[derive(Clone, Debug)]
pub struct Storage {
    pub config: PathBuf,
    pub state: PathBuf,
}

impl Storage {
    /// Load cached provider resources before resolving references in the effective config.
    pub fn load_with_providers(&self) -> Result<SavedState, String> {
        let mut saved = load_state(self)?;
        if let Some(config) = &mut saved.config {
            crate::providers::hydrate(config, self.state.parent().unwrap_or(Path::new(".")))?;
        }
        Ok(saved)
    }

    pub fn in_directory(directory: &Path) -> Self {
        Self {
            config: directory.join(CONFIG_FILE),
            state: directory.join(STATE_FILE),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    revision: u64,
    enabled: bool,
}

pub(crate) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("Invalid {name}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Failed to read {name}: {e}")),
    }
}

pub fn load_state(storage: &Storage) -> Result<SavedState, String> {
    let record: Option<Record> = read_json(&storage.state)?;
    let (revision, enabled) = record.map_or((0, false), |record| (record.revision, record.enabled));
    Ok(SavedState {
        revision,
        enabled,
        config: read_json(&storage.config)?,
    })
}

/// Writes the configuration first and then the state record, rolling back all touched files if any write fails.
pub fn save_state(storage: &Storage, state: &SavedState) -> Result<(), String> {
    save_state_with_files(storage, state, Vec::new())
}

pub(crate) fn save_state_with_files(
    storage: &Storage,
    state: &SavedState,
    mut files: Vec<(PathBuf, Vec<u8>)>,
) -> Result<(), String> {
    if let Some(config) = &state.config {
        let bytes = serde_json::to_vec_pretty(config).map_err(|e| e.to_string())?;
        files.push((storage.config.clone(), bytes));
    }
    let record = Record {
        revision: state.revision,
        enabled: state.enabled,
    };
    let bytes = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
    files.push((storage.state.clone(), bytes));
    write_batch(&files, write_atomic)
}

fn write_batch(
    files: &[(PathBuf, Vec<u8>)],
    write: impl Fn(&Path, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let previous = files
        .iter()
        .map(|(path, _)| match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        })
        .collect::<Result<Vec<_>, _>>()?;

    for (index, (path, bytes)) in files.iter().enumerate() {
        if let Err(error) = write(path, bytes) {
            // Syncing the directory after rename can also fail, so include the failing file in the rollback.
            let mut rollback_errors = Vec::new();
            for ((path, _), bytes) in files[..=index].iter().zip(&previous[..=index]).rev() {
                let result = match bytes {
                    Some(bytes) => write_atomic(path, bytes),
                    None => std::fs::remove_file(path)
                        .or_else(|error| {
                            if error.kind() == std::io::ErrorKind::NotFound {
                                Ok(())
                            } else {
                                Err(error)
                            }
                        })
                        .map_err(|error| error.to_string()),
                };
                if let Err(error) = result {
                    tracing::warn!(path = %path.display(), %error, "Failed to roll back configuration commit file");
                    rollback_errors.push(error);
                }
            }
            return if rollback_errors.is_empty() {
                Err(error)
            } else {
                Err(format!(
                    "{error}; failed to roll back configuration commit: {}",
                    rollback_errors.join(", ")
                ))
            };
        }
    }
    Ok(())
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid file path")?;
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let staged: PathBuf = parent.join(format!(".write-{}.tmp", session::instance_id()));
    let result = (|| {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&staged).map_err(|e| e.to_string())?;
        file.write_all(bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        #[cfg(unix)]
        {
            std::fs::rename(&staged, path).map_err(|e| e.to_string())?;
            std::fs::File::open(parent)
                .and_then(|f| f.sync_all())
                .map_err(|e| e.to_string())?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let from: Vec<u16> = staged.as_os_str().encode_wide().chain(Some(0)).collect();
            let to: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            if unsafe {
                windows_sys::Win32::Storage::FileSystem::MoveFileExW(
                    from.as_ptr(),
                    to.as_ptr(),
                    0x1 | 0x8,
                )
            } == 0
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(staged);
    result
}

/// Current on-disk byte usage for statistics and history databases (including WAL and SHM files).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataUsage {
    pub total_bytes: u64,
    /// Active database files (main, WAL, SHM) plus any unmigrated legacy files in the same group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_bytes: Option<u64>,
    pub rule_usage: u64,
    pub usage: u64,
    pub quality: u64,
    pub dns_quality: u64,
    pub link_checks: u64,
    pub events: u64,
    pub history: u64,
    pub dns_records: u64,
}

fn sqlite_bytes(directory: &Path, filename: &str) -> u64 {
    ["", "-wal", "-shm"]
        .into_iter()
        .map(|suffix| {
            std::fs::metadata(directory.join(format!("{filename}{suffix}")))
                .map(|meta| meta.len())
                .unwrap_or(0)
        })
        .sum()
}

pub fn data_usage(directory: &Path) -> DataUsage {
    use crate::observation_db::Dataset;
    let legacy_bytes = |dataset: Dataset| {
        let name = dataset.legacy();
        sqlite_bytes(directory, name) + sqlite_bytes(directory, &format!("{name}.importing"))
    };
    let rule_usage = legacy_bytes(Dataset::Rule);
    let usage = legacy_bytes(Dataset::Application);
    let quality = legacy_bytes(Dataset::Quality);
    let dns_quality = legacy_bytes(Dataset::DnsQuality);
    let link_checks = legacy_bytes(Dataset::Checks);
    let events = legacy_bytes(Dataset::Events);
    let history = legacy_bytes(Dataset::Connections);
    let dns_records = legacy_bytes(Dataset::DnsRecords);
    let stats = sqlite_bytes(directory, crate::observation_db::STATS)
        + rule_usage
        + usage
        + quality
        + dns_quality;
    let records = sqlite_bytes(directory, crate::observation_db::HISTORY)
        + link_checks
        + events
        + history
        + dns_records;
    DataUsage {
        total_bytes: stats + records,
        stats_bytes: Some(stats),
        history_bytes: Some(records),
        rule_usage,
        usage,
        quality,
        dns_quality,
        link_checks,
        events,
        history,
        dns_records,
    }
}

/// Reclaims free pages in batches so other writers on the same database can interleave between batches.
pub(crate) fn reclaim_sqlite_space(db: &rusqlite::Connection) {
    let Ok(free) = db.pragma_query_value(None, "freelist_count", |r| r.get::<_, u64>(0)) else {
        return;
    };
    for _ in 0..free.div_ceil(256) {
        // incremental_vacuum yields one row per freed page and must be stepped to completion for each batch.
        if incremental_vacuum(db, 256).is_err() {
            break;
        }
    }
    // Reclaim WAL disk space immediately when no readers hold it; otherwise defer to a later checkpoint.
    if let Ok(timeout_ms) = db.pragma_query_value(None, "busy_timeout", |r| r.get::<_, u64>(0)) {
        if db.busy_timeout(std::time::Duration::ZERO).is_ok() {
            let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            let _ = db.busy_timeout(std::time::Duration::from_millis(timeout_ms));
        }
    }
}

pub(crate) fn incremental_vacuum(db: &rusqlite::Connection, pages: u32) -> rusqlite::Result<()> {
    let mut statement = db.prepare(&format!("PRAGMA incremental_vacuum({pages})"))?;
    let mut rows = statement.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_usage_sums_sqlite_and_wal_files() {
        let directory =
            std::env::temp_dir().join(format!("cage-data-usage-{}", session::instance_id()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("connections.sqlite3"), vec![0u8; 4096]).unwrap();
        std::fs::write(directory.join("connections.sqlite3-wal"), vec![0u8; 1024]).unwrap();
        std::fs::write(directory.join("connections.sqlite3-shm"), vec![0u8; 512]).unwrap();
        std::fs::write(directory.join("dns-records.sqlite3"), vec![0u8; 2048]).unwrap();

        std::fs::write(directory.join("stats.sqlite3"), vec![0u8; 4096]).unwrap();
        std::fs::write(directory.join("history.sqlite3-wal"), vec![0u8; 1024]).unwrap();
        let usage = data_usage(&directory);
        assert_eq!(usage.history, 4096 + 1024 + 512);
        assert_eq!(usage.dns_records, 2048);
        assert_eq!(usage.rule_usage, 0);
        assert_eq!(usage.stats_bytes, Some(4096));
        assert_eq!(usage.history_bytes, Some(4096 + 1024 + 512 + 2048 + 1024));
        assert_eq!(usage.total_bytes, 12800);

        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn failed_config_commit_restores_replaced_files_and_removes_new_snapshots() {
        let directory =
            std::env::temp_dir().join(format!("cage-config-{}", session::instance_id()));
        std::fs::create_dir(&directory).unwrap();
        let storage = Storage::in_directory(&directory);
        let snapshot = directory.join("provider.json");
        std::fs::write(&storage.config, b"old config").unwrap();
        std::fs::write(&storage.state, b"old state").unwrap();
        let files = [
            (snapshot.clone(), b"new snapshot".to_vec()),
            (storage.config.clone(), b"new config".to_vec()),
            (storage.state.clone(), b"new state".to_vec()),
        ];

        let result = write_batch(&files, |path, bytes| {
            write_atomic(path, bytes)?;
            if path == storage.state {
                return Err("state sync failed".into());
            }
            Ok(())
        });

        assert_eq!(result, Err("state sync failed".into()));
        assert_eq!(std::fs::read(&storage.config).unwrap(), b"old config");
        assert_eq!(std::fs::read(&storage.state).unwrap(), b"old state");
        assert!(!snapshot.exists());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
