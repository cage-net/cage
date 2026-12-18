//! Claims legacy database files after closing their WAL. The migration marker commits atomically with target data; interrupted runs resume by staged filename.
use super::err;
use rusqlite::{Connection, OpenFlags};
use std::{fs, io::ErrorKind, path::Path, time::Duration};

fn exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(format!("Database path is not a regular file: {}", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(err(error)),
    }
}

fn sync_parent(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    fs::File::open(path.parent().ok_or("Invalid database directory")?)
        .and_then(|dir| dir.sync_all())
        .map_err(err)?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(super) fn stage(old: &Path, staged: &Path) -> Result<bool, String> {
    let original = exists(old)?;
    if exists(staged)? {
        if original {
            return Err(format!("Migration file and legacy database both exist: {}", old.display()));
        }
        return Ok(true);
    }
    if !original {
        return Ok(false);
    }
    let db = Connection::open_with_flags(
        old,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(err)?;
    db.busy_timeout(Duration::from_secs(2)).map_err(err)?;
    let mode: String = db
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
        .map_err(err)?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err("Legacy database is still in use".into());
    }
    db.execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;")
        .map_err(err)?;
    #[cfg(windows)]
    drop(db);
    fs::rename(old, staged).map_err(err)?;
    sync_parent(staged)?;
    Ok(true)
}

pub(super) fn restore(old: &Path, staged: &Path) -> Result<(), String> {
    if exists(old)? {
        return Err(format!(
            "Legacy database was recreated; migration copy preserved at {}",
            staged.display()
        ));
    }
    fs::rename(staged, old).map_err(err)?;
    sync_parent(old)
}

pub(super) fn retire(staged: &Path) -> Result<(), String> {
    match fs::remove_file(staged) {
        Ok(()) => sync_parent(staged),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(err(error)),
    }
}
