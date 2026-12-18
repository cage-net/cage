//! SQLite's `page_count` spans the entire database. Aggregate pages per table and its indexes to prune each dataset independently.
use super::Dataset;
use rusqlite::{Connection, Result, ffi};
use std::time::{Duration, Instant};

pub(crate) struct Capacity {
    dataset: Dataset,
    measured: Option<(u64, u32, Instant)>,
}

impl Capacity {
    pub(crate) fn new(dataset: Dataset) -> Self {
        Self {
            dataset,
            measured: None,
        }
    }

    pub(crate) fn reached(&mut self, db: &Connection, limit: u64) -> Result<bool> {
        let (total,page_size): (u64,u64) = db.query_row(
            "SELECT (page_count-freelist_count)*page_size,page_size FROM pragma_page_count(),pragma_freelist_count(),pragma_page_size()",
            [], |r| Ok((r.get(0)?,r.get(1)?)))?;
        if total < limit {
            return Ok(false);
        }

        // This collector checks capacity only between committed transactions. Every newly grown page goes through at least one cache write;
        // cache the previous measurement and skip the dbstat B-tree scan while plenty of headroom remains.
        let writes = cache_writes(db);
        if let (Some((bytes, previous, time)), Some(writes)) = (self.measured, writes) {
            let delta = u64::from(writes.wrapping_sub(previous)) * page_size;
            if bytes.saturating_add(delta) < limit && time.elapsed() < Duration::from_secs(60) {
                return Ok(false);
            }
            if writes == previous && time.elapsed() < Duration::from_secs(1) {
                return Ok(bytes >= limit);
            }
        }
        let tables = match self.dataset {
            Dataset::Connections => {
                "'connections','instances','profiles','identities','applications','metadata'"
            }
            Dataset::DnsRecords => "'records','dns_record_metadata'",
            Dataset::Events => "'events','event_metadata'",
            Dataset::Checks => "'check_samples','check_settings'",
            Dataset::Quality => {
                "'proxy_buckets','proxy_totals','proxy_series','proxy_identities','proxy_metadata','proxy_commits','proxy_failures','bandwidth_estimates'"
            }
            Dataset::DnsQuality => {
                "'dns_buckets','dns_series','dns_quality_metadata','dns_quality_commits'"
            }
            Dataset::Application | Dataset::Rule => unreachable!("Usage datasets bound entry and time-bucket counts per dataset"),
        };
        let bytes = db.prepare_cached(&format!("SELECT coalesce(sum(pgsize),0) FROM dbstat WHERE aggregate=1 AND name IN (SELECT name FROM sqlite_schema WHERE tbl_name IN ({tables}))"))?.query_row([], |r| r.get(0))?;
        self.measured = writes.map(|count| (bytes, count, Instant::now()));
        Ok(bytes >= limit)
    }
}

fn cache_writes(db: &Connection) -> Option<u32> {
    if db.path().is_none_or(str::is_empty) {
        return None;
    }
    let (mut writes, mut high) = (0, 0);
    // SAFETY: `db` stays open for the duration of this call; counters are only read on the connection's owning thread.
    let rc = unsafe {
        ffi::sqlite3_db_status(
            db.handle(),
            ffi::SQLITE_DBSTATUS_CACHE_WRITE,
            &mut writes,
            &mut high,
            0,
        )
    };
    (rc == ffi::SQLITE_OK).then_some(writes as u32)
}
