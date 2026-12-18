use super::*;
use dns::quality::{Identity, Outcome};
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("dns-quality-{}", session::instance_id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn file(&self) -> PathBuf {
        self.0.join("stats.sqlite3")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn event(time: u64, kind: &str, source: &str, network: &str, outcome: Outcome) -> Event {
    Event {
        epoch: 0,
        time,
        key: Key {
            identity: Identity {
                resolver_id: "resolver".into(),
                name: "Resolver".into(),
                protocol: "udp".into(),
                revision: "revision".into(),
            },
            network: Some(network.into()),
            kind: kind.into(),
            source: source.into(),
        },
        outcome,
        elapsed_ms: 20.,
    }
}
fn pending(events: &[Event]) -> Pending {
    let mut pending = Pending::new();
    for event in events {
        pending
            .entry((event.time / MINUTE * MINUTE, event.key.clone()))
            .or_default()
            .record(event);
    }
    pending
}
#[test]
fn legacy_and_fine_distributions_survive_sqlite_rollups_and_restart() {
    let directory = Directory::new();
    let time = now();
    let mut store = Store::open(&directory.file(), false).unwrap();
    let mut bins = vec![0; 20];
    bins[11] = 1;
    let legacy: Stats = serde_json::from_value(serde_json::json!({
        "count": 1, "answers": 1, "latencyCount": 1,
        "latencyBins": bins, "maxMs": 290.
    }))
    .unwrap();
    let mut sample = event(time, "attempt", "upstream", "one", Outcome::Answer);
    let legacy_pending = BTreeMap::from([((time / MINUTE * MINUTE, sample.key.clone()), legacy)]);
    store
        .commit("instance", 1, &legacy_pending, 0, time)
        .unwrap();
    sample.elapsed_ms = 237.;
    let recent = pending(&vec![sample; 9]);
    let before = store.query(&Query::default(), &recent, time).unwrap();
    store.commit("instance", 2, &recent, 0, time).unwrap();
    drop(store);
    let store = Store::open(&directory.file(), false).unwrap();
    for hours in [1, 24, 8760] {
        let snapshot = store
            .query(
                &Query {
                    hours,
                    ..Default::default()
                },
                &Pending::new(),
                time,
            )
            .unwrap();
        let row = &snapshot.rows[0];
        assert_eq!(row.stats.count, 10);
        assert_eq!(row.stats.latency_count, 10);
        assert_eq!(row.p50, before.rows[0].p50);
        assert!((237. ..=237. * 1.05).contains(&row.p50.unwrap()));
        assert_eq!(row.p95, Some(290.));
        assert_eq!(snapshot.history[0].p50, row.p50);
        assert_eq!(snapshot.history[0].p95, row.p95);
    }
}
#[test]
fn commits_restart_filters_and_pending_queries_do_not_duplicate_rollups() {
    let directory = Directory::new();
    let time = now();
    let mut store = Store::open(&directory.file(), false).unwrap();
    let data = pending(&[
        event(time, "query", "upstream", "one", Outcome::Answer),
        event(time, "attempt", "upstream", "one", Outcome::Answer),
        event(time, "attempt", "upstream", "two", Outcome::Timeout),
    ]);
    store.commit("instance", 1, &data, 3, time).unwrap();
    store.commit("instance", 1, &data, 3, time).unwrap();
    drop(store);
    let store = Store::open(&directory.file(), false).unwrap();
    let snapshot = store
        .query(&Query::default(), &Pending::new(), time)
        .unwrap();
    assert_eq!(snapshot.summary.queries.count, 1);
    assert_eq!(snapshot.summary.attempts.count, 2);
    assert_eq!(snapshot.summary.attempts.timeouts, 1);
    assert_eq!(snapshot.persisted_at, Some(time));
    let query = Query {
        network: Some("one".into()),
        ..Default::default()
    };
    let snapshot = store.query(&query, &Pending::new(), time).unwrap();
    assert_eq!(snapshot.summary.attempts.count, 1);
    let recent = pending(&[event(
        time,
        "query",
        "restoredCache",
        "one",
        Outcome::Answer,
    )]);
    let snapshot = store.query(&query, &recent, time).unwrap();
    assert_eq!(snapshot.summary.restored_cache, 1);
    assert_eq!(snapshot.summary.queries.count, 2);
    assert_eq!(
        store
            .query(
                &Query {
                    resolver_id: Some("other".into()),
                    ..Default::default()
                },
                &recent,
                time
            )
            .unwrap()
            .summary
            .queries
            .count,
        0
    );
    assert_eq!(
        store
            .query(
                &Query {
                    revision: Some("old".into()),
                    ..Default::default()
                },
                &recent,
                time
            )
            .unwrap()
            .summary
            .queries
            .count,
        0
    );
}
#[test]
fn failed_batch_rolls_back_and_retry_does_not_duplicate_counts() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.file(), false).unwrap();
    let time = now();
    let data = pending(&[event(time, "attempt", "upstream", "one", Outcome::Answer)]);
    store.db.execute_batch("CREATE TRIGGER fail_commit BEFORE INSERT ON dns_quality_commits BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    assert!(store.commit("instance", 1, &data, 0, time).is_err());
    assert_eq!(
        store
            .query(&Query::default(), &Pending::new(), time)
            .unwrap()
            .summary
            .attempts
            .count,
        0
    );
    store.db.execute_batch("DROP TRIGGER fail_commit").unwrap();
    store.commit("instance", 1, &data, 0, time).unwrap();
    store.commit("instance", 1, &data, 0, time).unwrap();
    assert_eq!(
        store
            .query(&Query::default(), &Pending::new(), time)
            .unwrap()
            .summary
            .attempts
            .count,
        1
    );
}
#[test]
fn retention_keeps_coarser_history_and_reset_is_atomic() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.file(), false).unwrap();
    let time = now();
    let old = time - 10 * DAY;
    store
        .commit(
            "instance",
            1,
            &pending(&[event(old, "attempt", "upstream", "one", Outcome::Answer)]),
            0,
            time,
        )
        .unwrap();
    let minutes: u64 = store
        .db
        .query_row(
            "SELECT count(*) FROM dns_buckets WHERE resolution=?1",
            [MINUTE],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(minutes, 0);
    let snapshot = store
        .query(
            &Query {
                hours: 720,
                ..Default::default()
            },
            &Pending::new(),
            time,
        )
        .unwrap();
    assert_eq!(snapshot.summary.attempts.count, 1);
    store.db.execute_batch("CREATE TRIGGER fail_reset BEFORE DELETE ON dns_buckets BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    assert!(store.reset().is_err());
    assert_eq!(
        store
            .query(
                &Query {
                    hours: 720,
                    ..Default::default()
                },
                &Pending::new(),
                time
            )
            .unwrap()
            .summary
            .attempts
            .count,
        1
    );
    store.db.execute_batch("DROP TRIGGER fail_reset").unwrap();
    store.reset().unwrap();
    drop(store);
    let store = Store::open(&directory.file(), false).unwrap();
    assert_eq!(
        store
            .query(
                &Query {
                    hours: 720,
                    ..Default::default()
                },
                &Pending::new(),
                time
            )
            .unwrap()
            .summary
            .attempts
            .count,
        0
    );
}
#[test]
fn worker_persists_on_stop_and_reset_does_not_change_other_storage() {
    let directory = Directory::new();
    std::fs::write(directory.0.join("dns-cache.sqlite3"), b"cache sentinel").unwrap();
    let quality = Quality::start(&directory.0);
    quality
        .collector
        .push(event(now(), "query", "memoryCache", "one", Outcome::NoData));
    quality.flush();
    assert_eq!(
        quality
            .query(Query::default())
            .unwrap()
            .summary
            .memory_cache,
        1
    );
    drop(quality);
    let quality = Quality::start(&directory.0);
    let snapshot = quality.query(Query::default()).unwrap();
    assert!(!snapshot.interrupted);
    assert_eq!(snapshot.summary.memory_cache, 1);
    quality.reset().unwrap();
    quality.flush();
    assert_eq!(
        quality
            .query(Query::default())
            .unwrap()
            .summary
            .queries
            .count,
        0
    );
    // Post-reset observations are isolated by generation rather than relying on wall-clock or millisecond boundaries.
    quality.collector.push(event(
        now().saturating_sub(1000),
        "query",
        "restoredCache",
        "one",
        Outcome::Answer,
    ));
    quality.flush();
    assert_eq!(
        quality
            .query(Query::default())
            .unwrap()
            .summary
            .restored_cache,
        1
    );
    drop(quality);
    assert_eq!(
        std::fs::read(directory.0.join("dns-cache.sqlite3")).unwrap(),
        b"cache sentinel"
    );
}
#[test]
fn startup_failure_is_visible_and_does_not_report_disk_reset_success() {
    let directory = Directory::new();
    let invalid = directory.0.join("not-a-directory");
    std::fs::write(&invalid, b"x").unwrap();
    let quality = Quality::start(&invalid);
    quality.collector.push(event(
        now(),
        "query",
        "upstream",
        "one",
        Outcome::NetworkUnavailable,
    ));
    quality.flush();
    let snapshot = quality.query(Query::default()).unwrap();
    assert_eq!(snapshot.mode, "memory");
    assert!(snapshot.storage_error.is_some());
    assert_eq!(snapshot.summary.queries.network_unavailable, 1);
    assert!(quality.reset().is_err());
}
#[test]
fn incompatible_schema_is_preserved_and_query_rows_are_bounded() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.file(), false).unwrap();
    let time = now();
    let mut events = Vec::new();
    for index in 0..270 {
        let mut event = event(time, "attempt", "upstream", "one", Outcome::Answer);
        event.key.identity.resolver_id = index.to_string();
        events.push(event);
    }
    store
        .commit("instance", 1, &pending(&events), 0, time)
        .unwrap();
    let snapshot = store
        .query(&Query::default(), &Pending::new(), time)
        .unwrap();
    assert!(snapshot.truncated);
    assert_eq!(snapshot.rows.len(), 256);
    assert_eq!(snapshot.summary.attempts.count, 270);
    store.db.execute_batch("PRAGMA user_version=99").unwrap();
    drop(store);
    assert!(Store::open(&directory.file(), false).is_err());
    assert_eq!(
        Connection::open(directory.file())
            .unwrap()
            .query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
            .unwrap(),
        99
    );
}
#[test]
fn include_buckets_aggregates_revisions_and_networks_per_resolver_hour() {
    let directory = Directory::new();
    let store = Store::open(&directory.file(), false).unwrap();
    let time = now();
    let hour = time / HOUR * HOUR;
    let earlier = hour - HOUR;
    let mut one = event(hour, "attempt", "upstream", "wifi", Outcome::Answer);
    one.elapsed_ms = 24.;
    let mut two = event(hour, "attempt", "upstream", "wired", Outcome::Timeout);
    two.key.identity.revision = "rev-2".into();
    let mut three = event(earlier, "attempt", "upstream", "wifi", Outcome::NxDomain);
    three.elapsed_ms = 18.;
    let query_event = event(hour, "query", "upstream", "wifi", Outcome::Answer);
    let recent = pending(&[one, two, three, query_event]);
    let without = store
        .query(
            &Query {
                hours: 24,
                ..Default::default()
            },
            &recent,
            time,
        )
        .unwrap();
    assert!(without.resolver_buckets.is_empty());
    let with = store
        .query(
            &Query {
                hours: 24,
                include_buckets: true,
                ..Default::default()
            },
            &recent,
            time,
        )
        .unwrap();
    assert_eq!(with.resolver_buckets.len(), 1);
    let resolver = &with.resolver_buckets[0];
    assert_eq!(resolver.resolver_id, "resolver");
    assert_eq!(resolver.name, "Resolver");
    assert_eq!(resolver.protocol, "udp");
    assert_eq!(resolver.points.len(), 2);
    assert_eq!(resolver.points[0].time, earlier);
    assert_eq!(resolver.points[0].succeeded, 1);
    assert_eq!(resolver.points[0].failed, 0);
    assert_eq!(resolver.points[1].time, hour);
    assert_eq!(resolver.points[1].succeeded, 1);
    assert_eq!(resolver.points[1].failed, 1);
    assert_eq!(resolver.points[1].timeouts, 1);
    assert!(resolver.points[1].p50.is_some());
}
