//! Imports a single dataset into the target database within one transaction, including settings, cursors, and replay state.
use super::Dataset;
use rusqlite::{Connection, Result, ffi, params};

fn invalid_schema(message: &str) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        ffi::Error::new(ffi::SQLITE_SCHEMA),
        Some(message.to_owned()),
    )
}

fn old_table(db: &Connection, name: &str) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM old.sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )
}

pub(super) fn install(db: &Connection, dataset: Dataset, source: bool) -> Result<()> {
    let populated = source
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM old.sqlite_schema WHERE type='table')",
            [],
            |r| r.get::<_, bool>(0),
        )?;
    let version = if source {
        db.query_row("PRAGMA old.user_version", [], |r| r.get::<_, u32>(0))?
    } else {
        0
    };
    let maximum = match dataset {
        Dataset::Application | Dataset::Rule | Dataset::Connections => 2,
        _ => 1,
    };
    if version > maximum {
        return Err(invalid_schema("Legacy database version is newer than supported"));
    }
    match dataset {
        Dataset::Application | Dataset::Rule => {
            usage(db, i64::from(dataset == Dataset::Rule), populated, version)
        }
        Dataset::Quality => quality(db, populated),
        Dataset::DnsQuality => {
            db.execute_batch(include_str!(
                "../../migrations/observations/dns_quality.sql"
            ))?;
            if populated {
                db.execute_batch("INSERT INTO dns_series(identity,resolver,revision,network) SELECT DISTINCT identity,resolver,revision,network FROM old.buckets;
                    INSERT INTO dns_buckets SELECT b.resolution,b.time,s.id,b.stats FROM old.buckets b JOIN dns_series s ON s.identity=b.identity;
                    INSERT INTO dns_quality_metadata SELECT * FROM old.metadata;
                    INSERT INTO dns_quality_commits SELECT * FROM old.commits;")?;
            }
            Ok(())
        }
        Dataset::Connections => connections(db, populated, version),
        Dataset::DnsRecords => {
            db.execute_batch(include_str!(
                "../../migrations/observations/dns_records.sql"
            ))?;
            if populated {
                db.execute_batch(
                    "INSERT INTO records SELECT * FROM old.records;
                    INSERT OR REPLACE INTO dns_record_metadata SELECT * FROM old.metadata;",
                )?;
                restore_cursor(db, "records")?;
            }
            Ok(())
        }
        Dataset::Events => {
            db.execute_batch(include_str!("../../migrations/observations/events.sql"))?;
            if populated {
                db.execute_batch("INSERT INTO events SELECT id,time,kind,source,instance,sequence,json_remove(value,'$.time','$.kind','$.source','$.instanceId','$.sequence') FROM old.events;
                    INSERT INTO event_metadata SELECT * FROM old.metadata;")?;
                restore_cursor(db, "events")?;
            }
            Ok(())
        }
        Dataset::Checks => {
            db.execute_batch(include_str!("../../migrations/observations/checks.sql"))?;
            if populated {
                db.execute_batch("INSERT INTO check_samples SELECT id,time,path,revision,core,target,latency,json_remove(value,'$.time','$.latencyMs') FROM old.samples;
                    INSERT INTO check_settings SELECT * FROM old.settings;")?;
            }
            Ok(())
        }
    }
}

fn restore_cursor(db: &Connection, table: &str) -> Result<()> {
    db.execute("DELETE FROM main.sqlite_sequence WHERE name=? AND EXISTS(SELECT 1 FROM old.sqlite_sequence WHERE name=?1)",[table])?;
    db.execute("INSERT INTO main.sqlite_sequence(name,seq) SELECT name,seq FROM old.sqlite_sequence WHERE name=?",[table])?;
    Ok(())
}

fn connections(db: &Connection, populated: bool, mut version: u32) -> Result<()> {
    db.execute_batch(include_str!("../../migrations/history/0001_initial.sql"))?;
    if populated && old_table(db, "migrations")? {
        version = version.max(db.query_row(
            "SELECT coalesce(max(version),0) FROM old.migrations",
            [],
            |r| r.get(0),
        )?);
    }
    if version > 2 {
        return Err(invalid_schema("Legacy database version is newer than supported"));
    }
    if populated && version < 2 {
        db.execute_batch("INSERT INTO main.connections SELECT * FROM old.connections;")?;
    }
    db.execute_batch(include_str!("../../migrations/history/0002_normalize.sql"))?;
    if populated {
        if version == 2 {
            db.execute_batch(
                "INSERT INTO instances SELECT * FROM old.instances;
                INSERT INTO profiles SELECT * FROM old.profiles;
                INSERT INTO identities SELECT * FROM old.identities;
                INSERT INTO applications SELECT * FROM old.applications;
                INSERT INTO main.connections SELECT * FROM old.connections;",
            )?;
        }
        db.execute_batch("INSERT OR REPLACE INTO metadata SELECT * FROM old.metadata;")?;
        let complete: bool = db.query_row("SELECT (SELECT count(*) FROM main.connections) = (SELECT count(*) FROM old.connections)", [], |r| r.get(0))?;
        if !complete {
            return Err(invalid_schema("Converted connection history row count does not match legacy database"));
        }
        restore_cursor(db, "connections")?;
    }
    Ok(())
}

fn usage(db: &Connection, scope: i64, populated: bool, version: u32) -> Result<()> {
    db.execute_batch(include_str!("../../migrations/observations/usage.sql"))?;
    for (name, value) in [
        ("enabled", 0),
        ("clean", 1),
        ("dropped", 0),
        ("evicted", 0),
        ("interrupted", 0),
    ] {
        db.execute(
            "INSERT INTO usage_metadata VALUES (?1,?2,?3)",
            params![scope, name, value],
        )?;
    }
    if populated {
        let outcomes = if version < 2 {
            "0,0,0,0"
        } else {
            "connected,connect_failed,cancelled,transfer_errors"
        };
        db.execute(&format!("INSERT INTO usage_totals(dataset,application,route,name,identifier,connections,upload,download,connected,connect_failed,cancelled,transfer_errors)
                    SELECT ?1,application,route,name,identifier,connections,upload,download,{outcomes} FROM old.applications"),[scope])?;
        db.execute(&format!("INSERT INTO usage_buckets SELECT (SELECT id FROM usage_totals t WHERE t.dataset=?1 AND t.application=b.application AND t.route=b.route),
                    time,connections,upload,download,{outcomes} FROM old.buckets b"),[scope])?;
        db.execute(
            "INSERT OR REPLACE INTO usage_metadata SELECT ?1,name,value FROM old.metadata",
            [scope],
        )?;
        if old_table(db, "commits")? {
            db.execute(
                "INSERT INTO usage_commits SELECT ?1,instance,sequence FROM old.commits",
                [scope],
            )?;
        }
    }
    Ok(())
}

fn quality(db: &Connection, populated: bool) -> Result<()> {
    db.execute_batch(include_str!("../../migrations/observations/quality.sql"))?;
    if populated {
        let schema: String = db.query_row(
            "SELECT value FROM old.metadata WHERE name='schema'",
            [],
            |r| r.get(0),
        )?;
        if schema != "1" {
            return Err(invalid_schema("Legacy database version is newer than supported"));
        }
        db.execute_batch("INSERT INTO proxy_series(series) SELECT series FROM old.buckets UNION SELECT series FROM old.totals;
            INSERT INTO proxy_identities(identity) SELECT identity FROM old.buckets UNION SELECT identity FROM old.totals;
            INSERT INTO proxy_buckets SELECT b.resolution,b.time,s.id,i.id,b.stats FROM old.buckets b JOIN proxy_series s USING(series) JOIN proxy_identities i USING(identity);
            INSERT INTO proxy_totals SELECT s.id,i.id,t.stats FROM old.totals t JOIN proxy_series s USING(series) JOIN proxy_identities i USING(identity);
            INSERT INTO proxy_metadata SELECT * FROM old.metadata;
            INSERT INTO proxy_commits SELECT * FROM old.commits;
            INSERT INTO proxy_failures SELECT * FROM old.failures;")?;
        if old_table(db, "bandwidth_estimates")? {
            db.execute_batch(
                "INSERT INTO bandwidth_estimates SELECT * FROM old.bandwidth_estimates;",
            )?;
        }
    }
    Ok(())
}
