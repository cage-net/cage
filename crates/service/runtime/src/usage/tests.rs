use super::*;
use session::{ConnectionMeta, SessionManager};

fn directory() -> PathBuf {
    std::env::temp_dir().join(format!("cage-usage-{}", session::instance_id()))
}

#[test]
fn version_one_application_database_migrates_without_changing_counts_or_settings() {
    let directory = directory();
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("application-usage.sqlite3");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE metadata(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
        INSERT INTO metadata VALUES ('enabled',1),('started',1),('clean',1),('dropped',3);
        CREATE TABLE applications(application TEXT,route TEXT,name TEXT,identifier TEXT,connections INTEGER,upload INTEGER,download INTEGER,PRIMARY KEY(application,route));
        INSERT INTO applications VALUES ('id:old','direct','Old','old',7,23,41);
        CREATE TABLE buckets(time INTEGER,application TEXT,route TEXT,connections INTEGER,upload INTEGER,download INTEGER,PRIMARY KEY(time,application,route));
        PRAGMA user_version=1;").unwrap();
    db.execute(
        "INSERT INTO buckets VALUES (?,'id:old','direct',7,23,41)",
        [now() / MINUTE * MINUTE],
    )
    .unwrap();
    drop(db);
    let usage = Usage::start(
        &directory,
        Arc::new(Collector::default()),
        Default::default(),
    );
    let snapshot = read(&usage);
    assert!(snapshot.enabled);
    assert_eq!(snapshot.dropped, 3);
    assert_eq!(snapshot.rows[0].stats.upload_bytes, 23);
    assert_eq!(snapshot.totals[0].stats.connections, 7);
    assert_eq!(snapshot.totals[0].stats.download_bytes, 41);
    assert_eq!(snapshot.totals[0].stats.connected, 0);
    drop(usage);
    assert!(!path.exists());
    let db = Connection::open(directory.join("stats.sqlite3")).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, u64>(0))
            .unwrap(),
        1
    );
    drop(db);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn paused_idle_storage_expires_old_windows_without_resetting_totals() {
    let directory = directory();
    let mut store = open(&directory.join("stats.sqlite3")).unwrap();
    let old = now() - 35 * DAY;
    set(&store.db, "started", old).unwrap();
    write(&mut store.db, &pending(old, 19), "old", 1, 0, old).unwrap();
    drop(store);
    let usage = Usage::start(
        &directory,
        Arc::new(Collector::default()),
        Default::default(),
    );
    let snapshot = read(&usage);
    assert!(!snapshot.enabled);
    assert!(snapshot.rows.is_empty());
    assert!(snapshot.evicted > 0);
    assert_eq!(snapshot.totals[0].stats.upload_bytes, 19);
    drop(usage);
    std::fs::remove_dir_all(directory).unwrap();
}
fn flow(name: &str) -> ConnectionMeta {
    ConnectionMeta {
        app_identifier: format!("test.{name}"),
        app_name: name.into(),
        ..Default::default()
    }
}
fn read(usage: &Usage) -> Snapshot {
    usage
        .request(Request::Read {
            query: Default::default(),
        })
        .unwrap()
}

#[test]
fn backend_counts_short_and_long_connections_and_survives_restart_without_history() {
    let directory = directory();
    let manager = Arc::new(SessionManager::default());
    let usage = Usage::start(&directory, manager.usage.clone(), Default::default());
    assert!(!read(&usage).enabled);
    usage.request(Request::Configure { enabled: true }).unwrap();
    manager.usage.register(
        &ConnectionMeta {
            app_identifier: "a".repeat(1025),
            ..Default::default()
        },
        "proxy",
    );
    let long = manager.create_active(flow::Transport::Tcp, flow("browser"), "proxy", true);
    long.record_upload_bytes(15, &manager);
    assert_eq!(read(&usage).rows[0].stats.upload_bytes, 15);
    long.record_download(71, &manager);
    for _ in 0..240 {
        let short = manager.create_active(flow::Transport::Tcp, flow("browser"), "proxy", true);
        short.record_upload_bytes(2, &manager);
        short.record_download(3, &manager);
        manager.close_active(short.id, "Closed");
    }
    manager.record_bypassed(flow::Transport::Tcp, flow("browser"));
    manager.record_blocked(flow::Transport::Udp, flow("browser"));
    let snapshot = read(&usage);
    assert_eq!(snapshot.rows.len(), 3);
    let proxy = snapshot.rows.iter().find(|r| r.route == "proxy").unwrap();
    assert_eq!(
        (
            proxy.stats.connections,
            proxy.stats.upload_bytes,
            proxy.stats.download_bytes
        ),
        (241, 495, 791)
    );
    assert!(!directory.join(crate::observation_db::HISTORY).exists());
    drop(usage);
    let restarted = Usage::start(&directory, manager.usage.clone(), Default::default());
    let snapshot = read(&restarted);
    assert!(snapshot.enabled);
    assert!(!snapshot.interrupted);
    assert_eq!(snapshot.dropped, 1);
    assert_eq!(
        snapshot
            .totals
            .iter()
            .find(|r| r.route == "proxy")
            .unwrap()
            .stats
            .upload_bytes,
        495
    );
    drop(restarted);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pause_resume_and_clear_preserve_active_connections_and_independent_counters() {
    let directory = directory();
    let manager = Arc::new(SessionManager::default());
    let usage = Usage::start(&directory, manager.usage.clone(), Default::default());
    let existing = manager.create_active(flow::Transport::Tcp, flow("editor"), "direct", false);
    existing.record_download(77, &manager);
    usage.request(Request::Configure { enabled: true }).unwrap();
    existing.record_download(10, &manager);
    assert_eq!(read(&usage).totals[0].stats.download_bytes, 10);
    usage
        .request(Request::Configure { enabled: false })
        .unwrap();
    existing.record_download(999, &manager);
    assert_eq!(read(&usage).totals[0].stats.download_bytes, 10);
    usage.request(Request::Configure { enabled: true }).unwrap();
    existing.record_download(12, &manager);
    assert_eq!(read(&usage).totals[0].stats.download_bytes, 22);
    let cleared = usage.request(Request::Clear).unwrap();
    assert!(cleared.enabled && cleared.rows.is_empty() && cleared.totals.is_empty());
    assert_eq!(manager.snapshot().active.len(), 1);
    existing.record_download(8, &manager);
    let snapshot = read(&usage);
    assert_eq!(snapshot.totals[0].stats.download_bytes, 8);
    assert_eq!(snapshot.totals[0].stats.connections, 0);
    assert!(manager.total_download_bytes.load(Ordering::Relaxed) > 1000);
    drop(usage);
    std::fs::remove_dir_all(directory).unwrap();
}

fn pending(time: u64, bytes: u64) -> Pending {
    let key = Key {
        application: "id:test.app".into(),
        route: "proxy".into(),
    };
    BTreeMap::from([(
        (time / MINUTE * MINUTE, key.clone()),
        Delta {
            key,
            name: "App".into(),
            identifier: "test.app".into(),
            stats: Stats {
                connections: 1,
                upload_bytes: bytes,
                download_bytes: bytes * 2,
                ..Default::default()
            },
        },
    )])
}

#[test]
fn quarter_hour_query_groups_existing_minute_buckets() {
    let directory = directory();
    let mut store = open(&directory.join("stats.sqlite3")).unwrap();
    let time = now();
    let start = time / HOUR * HOUR - HOUR;
    let mut batch = pending(start + 2 * MINUTE, 5);
    batch.extend(pending(start + 14 * MINUTE, 7));
    batch.extend(pending(start + QUARTER_HOUR, 11));
    write(&mut store.db, &batch, "test", 1, 0, time).unwrap();
    let snapshot = query(
        &store.db,
        Query {
            since: Some(start),
            until: Some(start + 2 * QUARTER_HOUR),
            resolution_ms: Some(QUARTER_HOUR),
            ..Default::default()
        },
        None,
        None,
        0,
    )
    .unwrap();
    assert_eq!(snapshot.resolution_ms, QUARTER_HOUR);
    assert_eq!(
        snapshot
            .routes
            .iter()
            .map(|point| (point.time, point.stats.upload_bytes, point.stats.download_bytes))
            .collect::<Vec<_>>(),
        [(start, 12, 24), (start + QUARTER_HOUR, 11, 22)]
    );
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn transaction_failure_rolls_back_and_acknowledgement_replay_is_idempotent() {
    let directory = directory();
    let path = directory.join("stats.sqlite3");
    let mut store = open(&path).unwrap();
    let time = now();
    let batch = pending(time, 17);
    store.db.execute_batch("CREATE TRIGGER fail_write BEFORE INSERT ON usage_buckets BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(write(&mut store.db, &batch, "instance", 1, 0, time).is_err());
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM usage_totals", [], |r| r
                .get::<_, u64>(0))
            .unwrap(),
        0
    );
    store.db.execute_batch("DROP TRIGGER fail_write").unwrap();
    write(&mut store.db, &batch, "instance", 1, 0, time).unwrap();
    write(&mut store.db, &batch, "instance", 1, 0, time).unwrap();
    let snapshot = query(&store.db, Query::default(), None, None, 0).unwrap();
    assert_eq!(snapshot.totals[0].stats.upload_bytes, 17);
    assert_eq!(snapshot.rows[0].stats.connections, 1);
    assert_eq!(
        snapshot
            .history
            .iter()
            .map(|p| p.stats.download_bytes)
            .sum::<u64>(),
        34
    );
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn retention_discards_trends_but_keeps_totals_and_pending_memory_is_bounded() {
    let directory = directory();
    let mut store = open(&directory.join("stats.sqlite3")).unwrap();
    let time = now();
    set(&store.db, "started", time - 40 * DAY).unwrap();
    write(
        &mut store.db,
        &pending(time - 35 * DAY, 20),
        "i",
        1,
        0,
        time - 35 * DAY,
    )
    .unwrap();
    write(&mut store.db, &pending(time, 5), "i", 2, 0, time).unwrap();
    let snapshot = query(&store.db, Query::default(), None, None, 0).unwrap();
    assert_eq!(snapshot.totals[0].stats.upload_bytes, 25);
    assert_eq!(snapshot.rows[0].stats.upload_bytes, 5);
    assert!(snapshot.evicted > 0);
    assert!(snapshot.available_since.unwrap() >= time - 31 * DAY);
    let collector = Collector::default();
    collector.set_enabled(true);
    let mut pending = Pending::new();
    let mut dropped = 0;
    for i in 0..PENDING + 2 {
        collector.register(&flow("a"), "proxy");
        collect(
            &collector,
            &mut pending,
            &mut dropped,
            time + i as u64 * MINUTE,
        );
    }
    assert_eq!(pending.len(), PENDING);
    assert_eq!(dropped, 2);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn ownership_unknown_versions_filters_and_invalid_ranges_are_protected() {
    let directory = directory();
    let path = directory.join("stats.sqlite3");
    let mut store = open(&path).unwrap();
    assert!(open(&path).is_err());
    write(&mut store.db, &pending(now(), 3), "i", 1, 0, now()).unwrap();
    assert!(
        query(
            &store.db,
            Query {
                application: Some("id:other".into()),
                ..Default::default()
            },
            None,
            None,
            0
        )
        .unwrap()
        .rows
        .is_empty()
    );
    assert!(
        query(
            &store.db,
            Query {
                since: Some(1),
                until: Some(33 * DAY),
                ..Default::default()
            },
            None,
            None,
            0
        )
        .is_err()
    );
    store.db.execute_batch("PRAGMA user_version=99").unwrap();
    drop(store);
    assert!(open(&path).is_err());
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT upload FROM usage_totals", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        3
    );
    drop(db);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn startup_storage_failure_is_retried_and_reported_without_enabling_capture() {
    let directory = directory();
    std::fs::write(&directory, "blocked directory").unwrap();
    let collector = Arc::new(Collector::default());
    let usage = Usage::start(&directory, collector.clone(), Default::default());
    assert!(usage.request(Request::Configure { enabled: true }).is_err());
    assert!(!collector.enabled());
    std::fs::remove_file(&directory).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while usage
        .request(Request::Read {
            query: Default::default(),
        })
        .is_err()
    {
        assert!(Instant::now() < deadline, "storage recovery timed out");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!read(&usage).enabled);
    drop(usage);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn unclean_run_is_reported_without_fabricating_missing_usage() {
    let directory = directory();
    let path = directory.join("stats.sqlite3");
    let mut store = open(&path).unwrap();
    set(&store.db, "enabled", 1).unwrap();
    set(&store.db, "clean", 0).unwrap();
    write(&mut store.db, &pending(now(), 31), "old", 1, 0, now()).unwrap();
    drop(store);
    let usage = Usage::start(
        &directory,
        Arc::new(Collector::default()),
        Default::default(),
    );
    let snapshot = read(&usage);
    assert!(snapshot.interrupted);
    assert_eq!(snapshot.totals[0].stats.upload_bytes, 31);
    drop(usage);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "helper subprocess spawned by crash recovery test"]
fn crash_worker() {
    let directory = PathBuf::from(std::env::var_os("CAGE_USAGE_CRASH_TEST").unwrap());
    let manager = Arc::new(SessionManager::default());
    let usage = Usage::start(&directory, manager.usage.clone(), Default::default());
    usage.request(Request::Configure { enabled: true }).unwrap();
    let connection = manager.create_active(flow::Transport::Tcp, flow("crash"), "proxy", true);
    connection.record_download(123, &manager);
    assert_eq!(read(&usage).totals[0].stats.download_bytes, 123);
    std::fs::write(directory.join("ready"), "ready").unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
fn killed_process_recovers_committed_bytes_and_reports_interruption() {
    let directory = directory();
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "usage::tests::crash_worker",
                "--nocapture",
            ])
            .env("CAGE_USAGE_CRASH_TEST", &directory)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !directory.join("ready").exists() {
        assert!(Instant::now() < deadline, "usage subprocess did not become ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let usage = Usage::start(
        &directory,
        Arc::new(Collector::default()),
        Default::default(),
    );
    let snapshot = read(&usage);
    assert!(snapshot.enabled && snapshot.interrupted);
    assert_eq!(snapshot.totals[0].stats.download_bytes, 123);
    drop(usage);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn duplicate_owner_cannot_drain_or_disable_the_running_collector() {
    let directory = directory();
    let manager = Arc::new(SessionManager::default());
    let usage = Usage::start(&directory, manager.usage.clone(), Default::default());
    usage.request(Request::Configure { enabled: true }).unwrap();
    let connection = manager.create_active(flow::Transport::Tcp, flow("owner"), "proxy", true);
    let duplicate = Usage::start(&directory, manager.usage.clone(), Default::default());
    connection.record_download(27, &manager);
    assert!(
        duplicate
            .request(Request::Read {
                query: Default::default()
            })
            .is_err()
    );
    drop(duplicate);
    assert!(manager.usage.enabled());
    assert_eq!(read(&usage).totals[0].stats.download_bytes, 27);
    drop(usage);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn failed_clear_preserves_pending_usage_and_write_failure_still_allows_pausing() {
    let directory = directory();
    let manager = Arc::new(SessionManager::default());
    let usage = Usage::start(&directory, manager.usage.clone(), Default::default());
    usage.request(Request::Configure { enabled: true }).unwrap();
    let connection = manager.create_active(flow::Transport::Tcp, flow("fault"), "proxy", true);
    connection.record_download(10, &manager);
    read(&usage);
    let db = Connection::open(directory.join("stats.sqlite3")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_clear BEFORE DELETE ON usage_totals BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    connection.record_download(7, &manager);
    assert!(usage.request(Request::Clear).is_err());
    assert_eq!(read(&usage).totals[0].stats.download_bytes, 17);
    db.execute_batch("DROP TRIGGER fail_clear; CREATE TRIGGER fail_write BEFORE INSERT ON usage_buckets BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    connection.record_download(5, &manager);
    let paused = usage
        .request(Request::Configure { enabled: false })
        .unwrap();
    assert!(!paused.enabled && paused.storage_error.is_some());
    connection.record_download(999, &manager);
    db.execute_batch("DROP TRIGGER fail_write").unwrap();
    assert_eq!(read(&usage).totals[0].stats.download_bytes, 22);
    drop(db);
    drop(usage);
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(feature = "connection-history")]
#[test]
fn connection_history_pause_and_clear_do_not_change_application_aggregates() {
    use crate::history::{History, Request as HistoryRequest};
    let directory = directory();
    let manager = Arc::new(SessionManager::default());
    let history = History::start(&directory, manager.clone());
    let usage = Usage::start(&directory, manager.usage.clone(), Default::default());
    usage.request(Request::Configure { enabled: true }).unwrap();
    let connection = manager.create_active(flow::Transport::Tcp, flow("independent"), "proxy", true);
    connection.record_download(21, &manager);
    history
        .query(HistoryRequest::Settings {
            enabled: Some(false),
        })
        .unwrap();
    history.query(HistoryRequest::Clear).unwrap();
    connection.record_download(13, &manager);
    assert_eq!(read(&usage).totals[0].stats.download_bytes, 34);
    usage.request(Request::Clear).unwrap();
    assert!(
        !history
            .query(HistoryRequest::Settings { enabled: None })
            .unwrap()
            .enabled
    );
    drop(usage);
    drop(history);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn row_limit_prunes_whole_windows_while_retaining_lifetime_counters() {
    let directory = directory();
    let mut store = open(&directory.join("stats.sqlite3")).unwrap();
    let time = now() / MINUTE * MINUTE;
    write(&mut store.db, &pending(time, 11), "i", 1, 0, time).unwrap();
    for index in 0..4 {
        store.db.execute("INSERT INTO usage_totals(dataset,application,route,name,identifier,connections,upload,download) VALUES(0,?,'proxy','','',0,0,0)",[format!("app{index}")]).unwrap();
    }
    store
        .db
        .execute(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<100100)
        INSERT INTO usage_buckets(time,subject,connections,upload,download) SELECT ?1-(x/4)*60000,(SELECT id FROM usage_totals WHERE application='app'||(x%4)),1,1,1 FROM n",
            [time],
        )
        .unwrap();
    trim(&store.db, time).unwrap();
    assert!(
        store
            .db
            .query_row("SELECT count(*) FROM usage_buckets", [], |r| r
                .get::<_, u64>(0))
            .unwrap()
            <= ROWS
    );
    let snapshot = query(&store.db, Query::default(), None, None, 0).unwrap();
    assert_eq!(
        snapshot
            .totals
            .iter()
            .map(|row| row.stats.upload_bytes)
            .sum::<u64>(),
        11
    );
    assert!(snapshot.evicted > 0);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn outbound_and_region_breakdown_does_not_inflate_application_totals_or_trends() {
    let directory = directory();
    let manager = Arc::new(SessionManager::default());
    manager.usage.set_region_lookup(|ip| (ip.to_string() == "1.1.1.1").then(|| "AU".into()));
    let usage = Usage::start(&directory, manager.usage.clone(), Default::default());
    usage.request(Request::Configure { enabled: true }).unwrap();
    let target = |host: &str| ConnectionMeta {
        target_host: host.into(),
        ..flow("browser")
    };
    let proxied = manager.create_active(flow::Transport::Tcp, target("1.1.1.1"), "Node A", true);
    proxied.record_upload_bytes(10, &manager);
    let direct = manager.create_active(flow::Transport::Tcp, target("example.com"), "DIRECT", false);
    direct.record_download(30, &manager);
    manager.record_blocked(flow::Transport::Udp, target("1.1.1.1"));
    let snapshot = usage
        .request(Request::Read {
            query: Query {
                breakdown: true,
                resolution_ms: Some(HOUR),
                ..Default::default()
            },
        })
        .unwrap();
    let stats = |application: &str, route: &str| {
        let row = snapshot
            .rows
            .iter()
            .find(|r| r.application == application && r.route == route)
            .unwrap_or_else(|| panic!("missing {application} {route}"));
        (row.stats.connections, row.stats.upload_bytes + row.stats.download_bytes)
    };
    assert_eq!(stats("outbound:Node A", "proxy"), (1, 10));
    assert_eq!(stats("outbound:Direct", "direct"), (1, 30));
    assert_eq!(stats("region:AU", "proxy"), (1, 10));
    assert_eq!(stats("region:AU", "blocked"), (1, 0));
    assert_eq!(stats("region:", "direct"), (1, 30));
    assert!(!snapshot.rows.iter().any(|r| r.application.starts_with("outbound:") && r.route == "blocked"));
    let history = snapshot.history.iter().fold(Stats::default(), |mut total, point| {
        total.merge(&point.stats);
        total
    });
    assert_eq!((history.connections, history.upload_bytes, history.download_bytes), (3, 10, 30));
    let route = |name: &str| {
        snapshot
            .routes
            .iter()
            .filter(|p| p.route == name)
            .map(|p| p.stats.upload_bytes + p.stats.download_bytes)
            .sum::<u64>()
    };
    assert_eq!((route("proxy"), route("direct")), (10, 30));
    let applications = read(&usage);
    assert!(applications.rows.iter().all(|r| r.application == "id:test.browser"));
    assert_eq!(applications.totals.len(), 3);
    drop(usage);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn version_two_usage_import_keeps_identical_keys_and_replay_sequences_in_their_dataset() {
    let directory = directory();
    std::fs::create_dir_all(&directory).unwrap();
    for (dataset, connected) in [(Dataset::Application, 3u32), (Dataset::Rule, 8u32)] {
        let db = Connection::open(directory.join(dataset.legacy())).unwrap();
        db.execute_batch("PRAGMA user_version=2;
            CREATE TABLE applications(application TEXT,route TEXT,name TEXT,identifier TEXT,connections INTEGER,upload INTEGER,download INTEGER,connected INTEGER,connect_failed INTEGER,cancelled INTEGER,transfer_errors INTEGER);
            CREATE TABLE buckets(time INTEGER,application TEXT,route TEXT,connections INTEGER,upload INTEGER,download INTEGER,connected INTEGER,connect_failed INTEGER,cancelled INTEGER,transfer_errors INTEGER);
            CREATE TABLE metadata(name TEXT PRIMARY KEY,value INTEGER);
            CREATE TABLE commits(instance TEXT PRIMARY KEY,sequence INTEGER);
            INSERT INTO commits VALUES('same instance',5);").unwrap();
        db.execute(
            "INSERT INTO applications VALUES('same','direct','Same','id',10,0,0,?1,1,0,0)",
            [connected],
        )
        .unwrap();
        db.execute("INSERT INTO buckets SELECT ?1,application,route,connections,upload,download,connected,connect_failed,cancelled,transfer_errors FROM applications", [now()/MINUTE*MINUTE]).unwrap();
    }
    let path = directory.join(crate::observation_db::STATS);
    let app = open_dataset(&path, false).unwrap();
    let rule = open_dataset(&path, true).unwrap();
    for (store, expected) in [(&app, 3), (&rule, 8)] {
        let sequence: u64 = store.db.query_row("SELECT sequence FROM usage_commits WHERE dataset=(SELECT id FROM usage_scope) AND instance='same instance'", [], |r| r.get(0)).unwrap();
        assert_eq!(sequence, 5);
        let snapshot = query(&store.db, Query::default(), None, None, 0).unwrap();
        assert_eq!(
            (
                snapshot.rows[0].stats.connected,
                snapshot.totals[0].stats.connected
            ),
            (expected, expected)
        );
    }
    drop((app, rule));
    std::fs::remove_dir_all(directory).unwrap();
}
