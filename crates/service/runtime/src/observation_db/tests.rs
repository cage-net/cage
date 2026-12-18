use super::*;
use rusqlite::params;
use std::{path::PathBuf, sync::Barrier, thread};

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("cage-storage-{}", session::instance_id()));
        fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn open(&self, dataset: Dataset) -> Connection {
        dataset
            .open(&self.0.join(dataset.database()), false)
            .unwrap()
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const EVENTS_V1: &str = "PRAGMA user_version=1;
    CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,time INTEGER NOT NULL,kind TEXT,source TEXT,instance TEXT,sequence INTEGER,value TEXT,UNIQUE(instance,sequence));
    CREATE TABLE metadata(name TEXT PRIMARY KEY,value TEXT);
    INSERT INTO metadata VALUES('instance','first');
    INSERT INTO events VALUES(5,100,'backendStarted','backend','first',1,'{\"time\":100,\"kind\":\"backendStarted\",\"source\":\"backend\",\"instanceId\":\"first\",\"sequence\":1,\"subject\":\"one\"}');
    INSERT INTO events VALUES(10,101,'backendStarted','backend','first',2,'{}'); DELETE FROM events WHERE id=10;";

#[test]
fn interrupted_import_preserves_cursor_and_retires_only_the_claimed_file() {
    let dir = Directory::new();
    let old = dir.0.join(Dataset::Events.legacy());
    let staged = old.with_extension("sqlite3.importing");
    Connection::open(&old)
        .unwrap()
        .execute_batch(EVENTS_V1)
        .unwrap();
    // First startup was interrupted after staging the legacy file.
    assert!(legacy::stage(&old, &staged).unwrap());
    let db = dir.open(Dataset::Events);
    assert!(!staged.exists());
    assert_eq!(
        db.query_row("SELECT id,instance,value FROM events", [], |r| Ok((
            r.get::<_, u64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?
        )))
        .unwrap(),
        (5, "first".into(), r#"{"subject":"one"}"#.into())
    );
    db.execute_batch("DELETE FROM events; INSERT INTO events(time,kind,source,instance,sequence,value) VALUES(102,'backendStarted','backend','second',1,'{}')").unwrap();
    assert_eq!(db.last_insert_rowid(), 11);
    // Simulate a committed migration before retiring the legacy copy, where an older version created a new file at the original path.
    db.execute(
        "UPDATE datasets SET retire_legacy=1 WHERE name=?",
        [Dataset::Events.legacy()],
    )
    .unwrap();
    drop(db);
    fs::write(&staged, b"committed copy").unwrap();
    fs::write(&old, b"recreated file").unwrap();
    let db = dir.open(Dataset::Events);
    assert_eq!(fs::read(&old).unwrap(), b"recreated file");
    assert!(!staged.exists());
    assert_eq!(
        db.query_row("SELECT instance FROM events", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "second"
    );
}

#[test]
fn failed_import_preserves_source_and_leaves_sibling_writable() {
    let dir = Directory::new();
    let old = dir.0.join(Dataset::Events.legacy());
    let path = dir.0.join(HISTORY);
    let db = Connection::open(&old).unwrap();
    db.execute_batch(EVENTS_V1).unwrap();
    db.execute("UPDATE events SET value='invalid JSON'", [])
        .unwrap();
    drop(db);
    assert!(Dataset::Events.open(&path, false).is_err());
    let checks = dir.open(Dataset::Checks);
    checks
        .execute("INSERT INTO check_settings VALUES(1,'{}')", [])
        .unwrap();
    assert_eq!(
        checks
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name='events'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let db = Connection::open(&old).unwrap();
    assert_eq!(db.execute("UPDATE events SET value='{}'", []).unwrap(), 1);
    drop(db);
    let events = dir.open(Dataset::Events);
    assert_eq!(
        events
            .query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        events
            .query_row("SELECT value FROM check_settings", [], |r| r
                .get::<_, String>(0))
            .unwrap(),
        "{}"
    );
    assert!(!old.exists());
}

#[test]
fn simultaneous_start_keeps_each_dataset_and_its_budget_independent() {
    use Dataset::*;
    let dir = Directory::new();
    let barrier = Barrier::new(8);
    thread::scope(|scope| {
        for dataset in [
            Application,
            Rule,
            Quality,
            DnsQuality,
            Connections,
            DnsRecords,
            Events,
            Checks,
        ] {
            let dir = &dir;
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                let db = dir.open(dataset);
                let count = match dataset {
                    Application | Rule => db.execute(
                        "INSERT INTO usage_commits VALUES(?1,'same',7)",
                        [i64::from(dataset == Rule)],
                    ),
                    Quality => db.execute("INSERT INTO proxy_commits VALUES('same',7,100)", []),
                    DnsQuality => {
                        db.execute("INSERT INTO dns_quality_commits VALUES('same',7)", [])
                    }
                    Connections => {
                        db.execute("UPDATE metadata SET value=0 WHERE name='enabled'", [])
                    }
                    DnsRecords => db.execute(
                        "UPDATE dns_record_metadata SET value=1 WHERE name='enabled'",
                        [],
                    ),
                    Events => {
                        db.execute("INSERT INTO event_metadata VALUES('instance','same')", [])
                    }
                    Checks => db.execute("INSERT INTO check_settings VALUES(1,'{}')", []),
                }
                .unwrap();
                assert_eq!(count, 1);
            });
        }
    });
    let db = dir.open(Application);
    assert_eq!(
        db.query_row("SELECT count(*) FROM usage_commits", [], |r| r
            .get::<_, usize>(0))
            .unwrap(),
        2
    );
    let db = dir.open(DnsRecords);
    db.execute("INSERT INTO records(time,source,application,search,failed,summary,request) VALUES(0,'','','',0,'{}',zeroblob(300000))", []).unwrap();
    assert!(Capacity::new(DnsRecords).reached(&db, 128 * 1024).unwrap());
    assert!(!Capacity::new(Events).reached(&db, 128 * 1024).unwrap());
    db.execute_batch("DELETE FROM records").unwrap();
    let before: u64 = db
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .unwrap();
    crate::storage::reclaim_sqlite_space(&db);
    let after: u64 = db
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .unwrap();
    assert!(after + 32 < before);
    assert_eq!(
        fs::metadata(dir.0.join("history.sqlite3-wal"))
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        db.query_row("SELECT value FROM metadata WHERE name='enabled'", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row(
            "SELECT value FROM dns_record_metadata WHERE name='enabled'",
            [],
            |r| r.get::<_, u32>(0)
        )
        .unwrap(),
        1
    );
}

#[test]
fn dns_quality_migration_interns_repeated_keys_and_preserves_all_buckets() {
    use dns::quality::{Identity, Key, Stats};
    let dir = Directory::new();
    let old = dir.0.join(Dataset::DnsQuality.legacy());
    let mut db = Connection::open(&old).unwrap();
    db.execute_batch("PRAGMA user_version=1;
        CREATE TABLE buckets(resolution INTEGER NOT NULL,time INTEGER NOT NULL,series TEXT NOT NULL,resolver TEXT NOT NULL,revision TEXT NOT NULL,network TEXT NOT NULL,identity TEXT NOT NULL,stats TEXT NOT NULL,PRIMARY KEY(resolution,time,series));
        CREATE INDEX dns_lookup ON buckets(resolution,time,resolver,revision,network);
        CREATE TABLE metadata(name TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE commits(instance TEXT PRIMARY KEY,sequence INTEGER NOT NULL);
        INSERT INTO commits VALUES('previous',12); INSERT INTO metadata VALUES('dropped','3');").unwrap();
    let stats = serde_json::to_string(&Stats {
        count: 3,
        ..Stats::default()
    })
    .unwrap();
    let tx = db.transaction().unwrap();
    let mut insert = tx
        .prepare("INSERT INTO buckets VALUES(60000,?1,?2,?3,?4,?5,?2,?6)")
        .unwrap();
    for index in 0..8 {
        let key = Key {
            identity: Identity {
                resolver_id: format!("resolver-{index}"),
                name: format!("Resolver {index}"),
                revision: format!("{index:064x}"),
                protocol: "https".into(),
            },
            network: Some("wifi".into()),
            kind: "query".into(),
            source: "upstream".into(),
        };
        let identity = serde_json::to_string(&key).unwrap();
        for minute in 0..1024 {
            insert
                .execute(params![
                    minute * 60000,
                    &identity,
                    &key.identity.resolver_id,
                    &key.identity.revision,
                    "wifi",
                    &stats
                ])
                .unwrap();
        }
    }
    drop(insert);
    tx.commit().unwrap();
    drop(db);
    let before = fs::metadata(&old).unwrap().len();
    let db = dir.open(Dataset::DnsQuality);
    let stored: (u64,u64,u64,i64) = db.query_row("SELECT count(*),count(DISTINCT series),sum(json_extract(stats,'$.count')),sum(time/60000) FROM dns_buckets", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(stored, (8192, 8, 24576, 8 * 1023 * 1024 / 2));
    assert_eq!(db.query_row("SELECT count(*) FROM dns_series WHERE json_extract(identity,'$.identity.resolverId')=resolver AND json_extract(identity,'$.identity.revision')=revision AND network='wifi'",[], |r| r.get::<_,u32>(0)).unwrap(),8);
    assert_eq!(
        db.query_row(
            "SELECT sequence FROM dns_quality_commits WHERE instance='previous'",
            [],
            |r| r.get::<_, u64>(0)
        )
        .unwrap(),
        12
    );
    assert_eq!(
        db.query_row(
            "SELECT value FROM dns_quality_metadata WHERE name='dropped'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "3"
    );
    drop(db);
    let after = fs::metadata(dir.0.join(STATS)).unwrap().len();
    eprintln!("DNS quality: 8192 buckets, 8 keys, {before} -> {after} bytes");
    assert!(after < before);
}

#[test]
fn proxy_quality_migrates_latest_total_and_historical_name_separately() {
    let dir = Directory::new();
    let old = dir.0.join(Dataset::Quality.legacy());
    let db = Connection::open(&old).unwrap();
    db.execute_batch(r#"CREATE TABLE metadata(name TEXT PRIMARY KEY,value TEXT);
        INSERT INTO metadata VALUES('schema','1'),('persistedAt','60000');
        CREATE TABLE buckets(resolution INTEGER,time INTEGER,series TEXT,identity TEXT,stats TEXT,PRIMARY KEY(resolution,time,series));
        INSERT INTO buckets VALUES(60000,60000,'s','old name','{"count":1}'),(60000,120000,'s','new name','{"count":2}');
        CREATE TABLE totals(series TEXT PRIMARY KEY,identity TEXT,stats TEXT);
        INSERT INTO totals VALUES('s','new name','{"count":3}');
        CREATE TABLE commits(instance TEXT PRIMARY KEY,sequence INTEGER,time INTEGER);
        INSERT INTO commits VALUES('same',4,120000);
        CREATE TABLE failures(id INTEGER PRIMARY KEY,time INTEGER,detail TEXT);
        INSERT INTO failures VALUES(20,60000,'{}');
        CREATE TABLE bandwidth_estimates(identity TEXT PRIMARY KEY,state TEXT,updated_at INTEGER);
        INSERT INTO bandwidth_estimates VALUES('node','{}',120000);"#).unwrap();
    drop(db);
    let db = dir.open(Dataset::Quality);
    let rows: Vec<(String,usize)> = db.prepare("SELECT i.identity,json_extract(b.stats,'$.count') FROM proxy_buckets b JOIN proxy_identities i ON b.identity=i.id ORDER BY time").unwrap().query_map([],|r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(rows, [("old name".into(), 1), ("new name".into(), 2)]);
    let total = db.query_row("SELECT i.identity,json_extract(t.stats,'$.count') FROM proxy_totals t JOIN proxy_identities i ON t.identity=i.id",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,usize>(1)?))).unwrap();
    assert_eq!(total, ("new name".into(), 3));
    assert_eq!(db.query_row("SELECT (SELECT sequence FROM proxy_commits),(SELECT id FROM proxy_failures),(SELECT updated_at FROM bandwidth_estimates)",[],|r|Ok((r.get::<_,u32>(0)?,r.get::<_,u32>(1)?,r.get::<_,u32>(2)?))).unwrap(),(4,20,120000));
}

#[test]
fn history_migration_keeps_dns_packets_check_settings_and_connection_cursor() {
    let dir = Directory::new();
    let db = Connection::open(dir.0.join(Dataset::Connections.legacy())).unwrap();
    db.execute_batch(include_str!("../../migrations/history/0001_initial.sql"))
        .unwrap();
    db.execute_batch(include_str!("../../migrations/history/0002_normalize.sql"))
        .unwrap();
    db.execute_batch(r#"PRAGMA user_version=2; UPDATE metadata SET value=0 WHERE name='enabled';
        INSERT INTO instances VALUES(4,'process');
        INSERT INTO profiles VALUES(3,'{}');
        INSERT INTO applications VALUES(7,'app','id','/app','id');
        INSERT INTO connections VALUES(121,4,'socket',1,2,'closed',0,'direct','tcp','example.test',NULL,NULL,7,NULL,3,'{}',NULL);
        UPDATE sqlite_sequence SET seq=150 WHERE name='connections';"#).unwrap();
    drop(db);
    let db = Connection::open(dir.0.join(Dataset::DnsRecords.legacy())).unwrap();
    db.execute_batch(r#"PRAGMA user_version=1;
        CREATE TABLE records(seq INTEGER PRIMARY KEY AUTOINCREMENT,time INTEGER,source TEXT,application TEXT,search TEXT,failed INTEGER,summary TEXT,request BLOB,response BLOB,attempts TEXT);
        CREATE TABLE metadata(name TEXT PRIMARY KEY,value INTEGER);
        INSERT INTO metadata VALUES('enabled',1),('dropped',2);
        INSERT INTO records VALUES(20,100,'upstream','id','example',0,'{}',X'ABCD',X'12','[]');
        UPDATE sqlite_sequence SET seq=50 WHERE name='records';"#).unwrap();
    drop(db);
    let db = Connection::open(dir.0.join(Dataset::Checks.legacy())).unwrap();
    db.execute_batch(r#"PRAGMA user_version=1;
        CREATE TABLE settings(id INTEGER PRIMARY KEY,value TEXT);
        CREATE TABLE samples(id INTEGER PRIMARY KEY,time INTEGER,path TEXT,revision TEXT,core TEXT,target TEXT,latency INTEGER,value TEXT);
        INSERT INTO settings VALUES(1,'{"enabled":false}');
        INSERT INTO samples VALUES(3,200,'DIRECT','r','v','target',35,'{"time":200,"latencyMs":35,"successes":1}');"#).unwrap();
    drop(db);
    drop(dir.open(Dataset::Connections));
    drop(dir.open(Dataset::DnsRecords));
    let db = dir.open(Dataset::Checks);
    let cursors = db.query_row("SELECT (SELECT seq FROM sqlite_sequence WHERE name='connections'),(SELECT seq FROM sqlite_sequence WHERE name='records')",[],|r|Ok((r.get::<_,u32>(0)?,r.get::<_,u32>(1)?))).unwrap();
    assert_eq!(cursors, (150, 50));
    assert_eq!(db.query_row("SELECT i.value FROM connections c JOIN instances i ON c.instance=i.id JOIN applications a ON a.id=c.application WHERE c.seq=121 AND a.identifier='id'",[],|r|r.get::<_,String>(0)).unwrap(),"process");
    assert_eq!(
        db.query_row(
            "SELECT hex(request)||hex(response) FROM records WHERE seq=20",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "ABCD12"
    );
    assert_eq!(
        db.query_row(
            "SELECT json_extract(value,'$.enabled') FROM check_settings",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap(),
        false
    );
    assert_eq!(
        db.query_row(
            "SELECT time,latency,json_extract(value,'$.successes') FROM check_samples WHERE id=3",
            [],
            |r| Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, u32>(2)?
            ))
        )
        .unwrap(),
        (200, 35, 1)
    );
}
