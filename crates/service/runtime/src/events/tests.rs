use super::*;
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("cage-events-{}", session::instance_id())))
    }
    fn path(&self) -> PathBuf {
        self.0.join("history.sqlite3")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn sink() -> Sink {
    Sink {
        instance: Arc::new(session::instance_id()),
        ..Default::default()
    }
}
fn query() -> Query {
    Query {
        since: Some(0),
        until: Some(now() + 1000),
        ..Default::default()
    }
}
fn read(journal: &Journal) -> Page {
    journal
        .request(Request::Read {
            query: Query::default(),
        })
        .unwrap()
}
#[test]
fn restart_distinguishes_normal_stop_from_unconfirmed_interruption() {
    let temp = Temp::new();
    let first = sink();
    {
        let mut store = Store::open(&temp.path()).unwrap();
        store.boot(&first).unwrap();
    }
    let second = sink();
    let mut store = Store::open(&temp.path()).unwrap();
    store.boot(&second).unwrap();
    let page = store.read(&Query::default(), 0, None).unwrap();
    let interrupted = page
        .items
        .iter()
        .find(|e| e.event.kind == Kind::BackendInterrupted)
        .unwrap();
    assert_eq!(
        interrupted.event.previous.as_deref(),
        Some(first.instance.as_str())
    );
    assert!(interrupted.event.since.is_some());
    assert!(
        !page
            .items
            .iter()
            .any(|e| e.event.kind == Kind::BackendStopped)
    );
    store
        .commit(&VecDeque::new(), second.instance.as_str(), 7, true)
        .unwrap();
    drop(store);
    let third = sink();
    let mut store = Store::open(&temp.path()).unwrap();
    store.boot(&third).unwrap();
    assert_eq!(store.metadata("dropped").as_deref(), Some("7"));
    assert_eq!(
        store
            .read(&Query::default(), 7, None)
            .unwrap()
            .items
            .iter()
            .filter(|e| e.event.kind == Kind::BackendInterrupted)
            .count(),
        1
    );
}
#[test]
fn filtered_cursor_is_stable_under_new_inserts_and_clear_does_not_reuse_ids() {
    let temp = Temp::new();
    let sink = sink();
    let mut store = Store::open(&temp.path()).unwrap();
    store.boot(&sink).unwrap();
    let events = (0..5)
        .map(|_| sink.event(Kind::ConfigChanged, Source::Backend))
        .collect();
    store.commit(&events, &sink.instance, 0, false).unwrap();
    let mut query = Query {
        kind: Some(Kind::ConfigChanged),
        limit: Some(2),
        ..Default::default()
    };
    let first = store.read(&query, 0, None).unwrap();
    assert_eq!(first.items.len(), 2);
    let cursor = first.next.unwrap();
    store
        .commit(
            &VecDeque::from([sink.event(Kind::ConfigChanged, Source::Backend)]),
            &sink.instance,
            0,
            false,
        )
        .unwrap();
    query.before = Some(cursor);
    let next = store.read(&query, 0, None).unwrap();
    assert!(next.items.iter().all(|e| e.id < cursor));
    query.source = Some(Source::DnsCache);
    assert!(store.read(&query, 0, None).unwrap().items.is_empty());
    let maximum = first.items[0].id;
    store.clear().unwrap();
    store
        .commit(
            &VecDeque::from([sink.event(Kind::ProxyEnabled, Source::Backend)]),
            &sink.instance,
            0,
            false,
        )
        .unwrap();
    assert!(store.read(&Query::default(), 0, None).unwrap().items[0].id > maximum);
}
#[test]
fn transaction_failure_is_atomic_and_retry_does_not_duplicate_events() {
    let temp = Temp::new();
    let sink = sink();
    let mut store = Store::open(&temp.path()).unwrap();
    store.boot(&sink).unwrap();
    store.db.execute_batch("CREATE TRIGGER fail BEFORE INSERT ON events WHEN NEW.kind='proxyEnabled' BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
    let events = VecDeque::from([
        sink.event(Kind::ConfigChanged, Source::Backend),
        sink.event(Kind::ProxyEnabled, Source::Backend),
    ]);
    assert!(store.commit(&events, &sink.instance, 0, false).is_err());
    assert_eq!(
        store.read(&Query::default(), 0, None).unwrap().items.len(),
        1
    );
    store.db.execute_batch("DROP TRIGGER fail;").unwrap();
    store.commit(&events, &sink.instance, 0, false).unwrap();
    store.commit(&events, &sink.instance, 0, false).unwrap();
    assert_eq!(
        store.read(&Query::default(), 0, None).unwrap().items.len(),
        3
    );
}
#[test]
fn journal_preserves_pending_records_and_reports_its_own_storage_recovery() {
    let temp = Temp::new();
    let journal = Journal::start(&temp.0);
    read(&journal);
    let db = Connection::open(temp.path()).unwrap();
    db.execute_batch("CREATE TRIGGER fail BEFORE INSERT ON events WHEN NEW.kind='proxyEnabled' BEGIN SELECT RAISE(ABORT,'failure'); END;").unwrap();
    journal.sink.record(Kind::ProxyEnabled, Source::Backend);
    let page = read(&journal);
    assert!(page.storage_error.is_some());
    assert!(
        !page
            .items
            .iter()
            .any(|e| e.event.kind == Kind::ProxyEnabled)
    );
    db.execute_batch("DROP TRIGGER fail;").unwrap();
    let page = read(&journal);
    assert!(page.storage_error.is_none());
    for kind in [
        Kind::ProxyEnabled,
        Kind::StorageFailed,
        Kind::StorageRecovered,
    ] {
        assert_eq!(
            page.items.iter().filter(|e| e.event.kind == kind).count(),
            1
        );
    }
    journal.stop();
    let mut store = Store::open(&temp.path()).unwrap();
    store.boot(&sink()).unwrap();
    assert!(
        !store
            .read(&Query::default(), 0, None)
            .unwrap()
            .items
            .iter()
            .any(|e| e.event.kind == Kind::BackendInterrupted)
    );
}
#[test]
fn observation_records_changes_and_gaps_without_claiming_sleep_or_disconnection() {
    let sink = sink();
    let mono = Instant::now();
    let mut observation = Observation {
        wall: 1000,
        monotonic: mono,
        network: None,
        initialized: false,
    };
    assert!(
        observation
            .observe(&sink, 2000, mono + Duration::from_secs(1), Some("a".into()))
            .is_empty()
    );
    let events = observation.observe(&sink, 3000, mono + Duration::from_secs(2), Some("b".into()));
    assert_eq!(events[0].kind, Kind::NetworkChanged);
    let events = observation.observe(&sink, 4000, mono + Duration::from_secs(3), None);
    assert_eq!(events[0].kind, Kind::NetworkContextLost);
    let events = observation.observe(&sink, 20_000, mono + Duration::from_secs(19), None);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, Kind::ObservationGap);
    assert_eq!(events[0].since, Some(4000));
    let events = observation.observe(
        &sink,
        5000,
        mono + Duration::from_secs(20),
        Some("b".into()),
    );
    assert!(events.iter().any(|e| e.kind == Kind::ClockChanged));
    assert!(
        events
            .iter()
            .any(|e| e.kind == Kind::NetworkContextRestored)
    );
}
#[test]
fn health_observer_emits_transitions_and_only_new_loss_counts() {
    let (sender, receiver) = mpsc::sync_channel(16);
    let sink = Sink {
        sender: Some(sender),
        ..sink()
    };
    let mut observer = Observer::new(sink, Source::DnsCache);
    observer.update(false, 0);
    observer.update(true, 2);
    observer.update(true, 2);
    observer.update(false, 5);
    observer.update(false, 0);
    observer.update(false, 1);
    let events: Vec<_> = receiver.try_iter().collect();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == Kind::StorageFailed)
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == Kind::StorageRecovered)
            .count(),
        1
    );
    assert_eq!(
        events.iter().filter_map(|e| e.count).collect::<Vec<_>>(),
        vec![2, 3, 1]
    );
}
#[test]
fn queue_and_pending_are_bounded_and_clear_rejects_old_epoch_events() {
    let (sender, _receiver) = mpsc::sync_channel(1);
    let sink = Sink {
        sender: Some(sender),
        ..sink()
    };
    sink.record(Kind::ConfigChanged, Source::Backend);
    sink.record(Kind::ConfigChanged, Source::Backend);
    assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);
    let mut pending = VecDeque::new();
    for _ in 0..PENDING + 10 {
        enqueue(
            &mut pending,
            sink.event(Kind::ConfigChanged, Source::Backend),
            &sink,
        );
    }
    assert_eq!(pending.len(), PENDING);
    assert_eq!(sink.dropped.load(Ordering::Relaxed), 11);
    let temp = Temp::new();
    let journal = Journal::start(&temp.0);
    let old = journal.sink.event(Kind::ProxyEnabled, Source::Backend);
    read(&journal);
    journal.request(Request::Clear).unwrap();
    journal.sink.emit(old);
    let page = read(&journal);
    assert!(
        !page
            .items
            .iter()
            .any(|e| e.event.kind == Kind::ProxyEnabled)
    );
    assert_eq!(page.dropped, 0);
    journal.sink.record(Kind::ProxyDisabled, Source::Backend);
    assert!(
        read(&journal)
            .items
            .iter()
            .any(|e| e.event.kind == Kind::ProxyDisabled)
    );
    journal.stop();
}
#[test]
fn ownership_and_unknown_schema_do_not_overwrite_existing_records() {
    let temp = Temp::new();
    let mut store = Store::open(&temp.path()).unwrap();
    store.boot(&sink()).unwrap();
    assert!(Store::open(&temp.path()).is_err());
    store.db.pragma_update(None, "user_version", 99).unwrap();
    drop(store);
    assert!(Store::open(&temp.path()).is_err());
    let db = Connection::open(temp.path()).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, u64>(0))
            .unwrap(),
        1
    );
}
#[test]
fn retention_query_bounds_and_row_budget_are_enforced() {
    let temp = Temp::new();
    let sink = sink();
    let mut store = Store::open(&temp.path()).unwrap();
    store.boot(&sink).unwrap();
    let mut old = sink.event(Kind::ConfigChanged, Source::Backend);
    old.time = now() - 8 * DAY;
    store
        .commit(&VecDeque::from([old]), &sink.instance, 0, false)
        .unwrap();
    store
        .commit(&VecDeque::new(), &sink.instance, 0, false)
        .unwrap();
    assert_eq!(
        store.read(&Query::default(), 0, None).unwrap().items.len(),
        1
    );
    let events = (0..201)
        .map(|_| sink.event(Kind::ConfigChanged, Source::Backend))
        .collect();
    store.commit(&events, &sink.instance, 0, false).unwrap();
    let page = store
        .read(
            &Query {
                limit: Some(65535),
                ..Default::default()
            },
            0,
            None,
        )
        .unwrap();
    assert_eq!(page.items.len(), 200);
    assert!(page.next.is_some());
    assert!(store.read(&query(), 0, None).is_err());

    store
        .db
        .execute(
            "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?1)
             INSERT INTO events(time,kind,source,instance,sequence,value)
             SELECT ?2,?3,?4,'row-budget',n,'{}' FROM seq",
            params![
                MAX_ROWS + 5,
                now(),
                code(&Kind::ConfigChanged),
                code(&Source::Backend),
            ],
        )
        .unwrap();
    store
        .commit(&VecDeque::new(), &sink.instance, 0, false)
        .unwrap();
    let count: u64 = store
        .db
        .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, MAX_ROWS);
}

#[test]
#[ignore = "helper subprocess spawned by crash recovery test"]
fn crash_worker() {
    let directory = PathBuf::from(std::env::var("CAGE_EVENTS_CRASH_TEST").expect("missing test directory"));
    let journal = Journal::start(&directory);
    journal.sink.record(Kind::ProxyEnabled, Source::Backend);
    read(&journal);
    std::fs::write(directory.join("ready"), b"ready").unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}
#[test]
fn killed_process_keeps_committed_events_and_records_uncertain_interruption_range() {
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let temp = Temp::new();
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "events::tests::crash_worker",
                "--nocapture",
            ])
            .env("CAGE_EVENTS_CRASH_TEST", &temp.0)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !temp.0.join("ready").exists() {
        assert!(Instant::now() < deadline, "child process did not become ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let journal = Journal::start(&temp.0);
    let page = read(&journal);
    assert!(
        page.items
            .iter()
            .any(|e| e.event.kind == Kind::ProxyEnabled)
    );
    let interrupted = page
        .items
        .iter()
        .find(|e| e.event.kind == Kind::BackendInterrupted)
        .unwrap();
    assert!(interrupted.event.since.is_some());
    assert!(interrupted.event.since.unwrap() <= interrupted.event.time);
    journal.stop();
}
#[test]
fn page_budget_prunes_old_records_and_allows_future_writes() {
    let temp = Temp::new();
    let sink = sink();
    let mut store = Store::open(&temp.path()).unwrap();
    store.boot(&sink).unwrap();
    for _ in 0..90 {
        let events = (0..128)
            .map(|_| {
                let mut event = sink.event(Kind::GroupChanged, Source::Backend);
                event.subject = Some("grp".repeat(128));
                event.previous = Some("old".repeat(128));
                event.current = Some("new".repeat(128));
                event
            })
            .collect();
        store.commit(&events, &sink.instance, 0, false).unwrap();
    }
    let count: u64 = store
        .db
        .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
        .unwrap();
    assert!(count < 90 * 128);
    let pages: u64 = store
        .db
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .unwrap();
    assert!(pages <= 4096);
    store
        .commit(
            &VecDeque::from([sink.event(Kind::ProxyEnabled, Source::Backend)]),
            &sink.instance,
            0,
            false,
        )
        .unwrap();
    assert_eq!(
        store.read(&Query::default(), 0, None).unwrap().items[0]
            .event
            .kind,
        Kind::ProxyEnabled
    );
}
