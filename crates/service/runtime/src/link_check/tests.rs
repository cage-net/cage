use super::*;
struct Temp(std::path::PathBuf);
impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("cage-link-{}", session::instance_id())))
    }
    fn path(&self) -> std::path::PathBuf {
        self.0.join("history.sqlite3")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn context() -> Context {
    Context { revision:1, enabled:true, config:Some(serde_json::from_value(serde_json::json!({"proxies":[{"id":"p1","name":"Test Proxy","type":"socks5","server":"127.0.0.1","port":9}]})).unwrap()) }
}
#[test]
fn validates_bounded_opt_in_settings() {
    let mut s = Settings::default();
    assert!(!s.enabled);
    assert!(validate_settings(&s).is_ok());
    s.paths = vec!["direct".into(); 2];
    assert!(validate_settings(&s).is_err());
    s.paths = vec!["direct".into()];
    s.interval_seconds = 0;
    assert!(validate_settings(&s).is_err());
    s.interval_seconds = 60;
    s.expected_status = 302;
    assert!(validate_settings(&s).is_err());
    s.expected_status = 204;
    s.url = "http://example.com".into();
    assert!(validate_settings(&s).is_err());
}
#[test]
fn outage_requires_three_failures_and_two_successes_and_gap_resets_evidence() {
    let mut previous = None;
    for n in 1..=4 {
        let p = sample(previous.as_ref(), Err("probe timed out".into()), n * 60_000, 60);
        assert_eq!(p.unhealthy, n >= 3);
        assert_eq!(p.event.as_deref(), (n == 3).then_some("unavailable"));
        previous = Some(p);
    }
    assert_eq!(
        delay(&Settings::default(), previous.as_ref()),
        Duration::from_secs(480)
    );
    let first = sample(previous.as_ref(), Ok(10), 300_000, 60);
    assert!(first.unhealthy);
    assert!(first.event.is_none());
    let second = sample(Some(&first), Ok(11), 360_000, 60);
    assert!(!second.unhealthy);
    assert_eq!(second.event.as_deref(), Some("recovered"));
    let after_gap = sample(previous.as_ref(), Err("probe timed out".into()), DAY, 60);
    assert_eq!(after_gap.failures, 1);
    assert!(!after_gap.unhealthy);
    let clock_back = sample(previous.as_ref(), Err("probe timed out".into()), 1, 60);
    assert_eq!(clock_back.failures, 1);
}
#[test]
fn settings_and_results_survive_restart_and_target_and_revision_are_isolated() {
    let temp = Temp::new();
    let settings = Settings {
        enabled: true,
        ..Default::default()
    };
    let path = paths(&context(), &settings).remove(1);
    {
        let mut store = Store::open(&temp.path()).unwrap();
        store.configure(&settings).unwrap();
        store
            .record(&path, &target(&settings), &sample(None, Ok(42), now(), 60))
            .unwrap();
    }
    let mut store = Store::open(&temp.path()).unwrap();
    assert_eq!(store.settings().unwrap(), settings);
    assert_eq!(
        store
            .latest(&path, &target(&settings))
            .unwrap()
            .unwrap()
            .latency_ms,
        Some(42)
    );
    assert!(store.latest(&path, "different target").unwrap().is_none());
    let mut changed = path.clone();
    changed.revision = "new-revision".into();
    assert!(
        store
            .latest(&changed, &target(&settings))
            .unwrap()
            .is_none()
    );
    changed = path.clone();
    changed.core_version = "new-core".into();
    assert!(
        store
            .latest(&changed, &target(&settings))
            .unwrap()
            .is_none()
    );
    changed = path.clone();
    changed.name = "Renamed".into();
    assert!(
        store
            .latest(&changed, &target(&settings))
            .unwrap()
            .is_some()
    );
    let t = now();
    store
        .record(
            &path,
            &target(&settings),
            &sample(None, Err("connect failed".into()), t, 60),
        )
        .unwrap();
    assert_eq!(
        store
            .counts(&path, &target(&settings), t - 1000, t + 1000)
            .unwrap(),
        (2, 1)
    );
    store
        .record(
            &path,
            &target(&settings),
            &sample(None, Ok(1), t - 8 * DAY, 60),
        )
        .unwrap();
    store
        .record(&path, &target(&settings), &sample(None, Ok(2), t, 60))
        .unwrap();
    assert_eq!(
        store
            .history(&path, &target(&settings), 0, t + 1000)
            .unwrap()
            .0
            .len(),
        3
    );
    let mut renamed = context();
    renamed.config.as_mut().unwrap().proxies[0].name = "New Name".into();
    assert_eq!(paths(&renamed, &settings)[1].revision, path.revision);
    let raw = std::fs::read(temp.path()).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("127.0.0.1"));
}
#[test]
fn scheduler_is_opt_in_pauses_cancels_on_context_change_and_does_not_catch_up() {
    let temp = Temp::new();
    let shared = Arc::new(Mutex::new(Arc::new(context())));
    let mut worker = Worker::open(&temp.path(), shared.clone()).unwrap();
    worker.next = Instant::now();
    worker.tick();
    assert!(worker.job.is_none());
    worker.settings.enabled = true;
    Arc::make_mut(&mut shared.lock().unwrap()).enabled = false;
    worker.tick();
    assert!(worker.job.is_none());
    Arc::make_mut(&mut shared.lock().unwrap()).enabled = true;
    worker.tick();
    worker.next = Instant::now();
    // Simulate a due time far in the past: start only one task and do not build a backlog of missed intervals.
    worker
        .due
        .insert(DIRECT.into(), Instant::now() - Duration::from_secs(3600));
    worker.tick();
    assert!(worker.job.is_some());
    assert!(worker.manual.is_empty());
    Arc::make_mut(&mut shared.lock().unwrap()).revision += 1;
    worker.tick();
    assert!(worker.job.is_none());
    assert!(worker.due.is_empty());
    // Cancellation must not record a failure sample.
    assert!(
        worker
            .snapshot(Some(DIRECT.into()), 24)
            .unwrap()
            .history
            .is_empty()
    );
    worker.settings.enabled = false;
    worker.handle(Request::Run).unwrap();
    worker.next = Instant::now();
    worker.tick();
    assert!(worker.job.is_some());
    worker.cancel();
}
#[test]
fn busy_probe_does_not_block_read_and_clear_cancels_inflight_result() {
    let temp = Temp::new();
    let mut worker = Worker::open(&temp.path(), Arc::new(Mutex::new(Arc::new(context())))).unwrap();
    let path = paths(&context(), &worker.settings).remove(0);
    let task = worker.runtime.spawn(std::future::pending());
    worker.job = Some(Job {
        path,
        target: target(&worker.settings),
        task,
    });
    let start = Instant::now();
    assert!(
        worker
            .handle(Request::Read {
                path_id: None,
                hours: None
            })
            .unwrap()
            .running
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(worker.handle(Request::Run).is_err());
    worker.handle(Request::Clear).unwrap();
    assert!(worker.job.is_none());
    assert!(
        worker
            .snapshot(Some(DIRECT.into()), 24)
            .unwrap()
            .history
            .is_empty()
    );
}
#[test]
fn unknown_paths_cannot_be_saved_and_disabled_configuration_persists() {
    let temp = Temp::new();
    let mut worker = Worker::open(&temp.path(), Arc::new(Mutex::new(Arc::new(context())))).unwrap();
    let bad = Settings {
        paths: vec!["missing".into()],
        ..Default::default()
    };
    assert!(worker.handle(Request::Configure { settings: bad }).is_err());
    let settings = Settings {
        interval_seconds: 120,
        paths: vec!["p1".into()],
        ..Default::default()
    };
    worker
        .handle(Request::Configure {
            settings: settings.clone(),
        })
        .unwrap();
    assert_eq!(worker.store.settings().unwrap(), settings);
}

#[test]
fn manual_request_after_config_change_is_not_discarded_by_scheduler() {
    let temp = Temp::new();
    let shared = Arc::new(Mutex::new(Arc::new(context())));
    let mut worker = Worker::open(&temp.path(), shared.clone()).unwrap();
    Arc::make_mut(&mut shared.lock().unwrap()).revision += 1;
    worker.handle(Request::Run).unwrap();
    worker.tick();
    assert!(worker.job.is_some());
    worker.cancel();
}
#[test]
fn queries_are_bounded_and_unknown_schema_is_preserved() {
    let temp = Temp::new();
    let mut store = Store::open(&temp.path()).unwrap();
    let settings = Settings::default();
    let path = paths(&context(), &settings).remove(0);
    let time = now();
    let tx = store.db.transaction().unwrap();
    for n in 0..1002 {
        let s = sample(None, Ok(1), time - n, 60);
        tx.execute("INSERT INTO check_samples(time,path,revision,core,target,latency,value) VALUES(?1,?2,?3,?4,?5,1,?6)",params![s.time,path.id,path.revision,path.core_version,target(&settings),serde_json::to_string(&s).unwrap()]).unwrap();
    }
    tx.commit().unwrap();
    let (samples, truncated) = store
        .history(&path, &target(&settings), time - 2000, time)
        .unwrap();
    assert_eq!(samples.len(), 1000);
    assert!(truncated);
    assert_eq!(samples.last().unwrap().time, time);
    assert_eq!(
        store
            .counts(&path, &target(&settings), time - 2000, time)
            .unwrap(),
        (1002, 1002)
    );
    store.db.pragma_update(None, "user_version", 99).unwrap();
    drop(store);
    assert!(Store::open(&temp.path()).is_err());
    let db = Connection::open(temp.path()).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM check_samples", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        1002
    );
}
#[test]
fn background_service_settings_survive_stop_and_do_not_touch_business_statistics() {
    let temp = Temp::new();
    let checks = Checks::start(&temp.0, context());
    let settings = Settings {
        interval_seconds: 120,
        paths: vec!["p1".into()],
        ..Default::default()
    };
    checks
        .request(Request::Configure {
            settings: settings.clone(),
        })
        .unwrap();
    checks.stop();
    let restarted = Checks::start(&temp.0, context());
    let snapshot = restarted
        .request(Request::Read {
            path_id: None,
            hours: None,
        })
        .unwrap();
    assert_eq!(snapshot.settings, settings);
    assert!(!snapshot.running);
    assert!(snapshot.paths.iter().all(|p| p.count == 0));
    assert!(!temp.0.join(crate::observation_db::STATS).exists());
    let history = Connection::open(temp.path()).unwrap();
    assert!(!history.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='connections')", [], |r| r.get::<_,bool>(0)).unwrap());
    restarted.stop();
}

#[test]
fn network_unavailability_does_not_count_as_proxy_failure() {
    let previous = sample(None, Err("connect failed".into()), 60_000, 60);
    let offline = sample(
        Some(&previous),
        Err(engine::link_check::ProbeError::NetworkUnavailable),
        120_000,
        60,
    );
    assert!(offline.network_unavailable);
    assert_eq!(offline.failures, 0);
    assert!(!offline.unhealthy);
    assert!(offline.event.is_none());
    let next = sample(Some(&offline), Err("connect failed".into()), 180_000, 60);
    assert_eq!(next.failures, 1);
}

#[test]
fn pause_and_resume_are_recorded_when_read_reconciles_context_before_tick() {
    use crate::events::{Journal,Kind,Request as Events};
    let temp=Temp::new();let journal=Journal::start(&temp.0);let mut current=context();
    let checks=Checks::start_observed(&temp.0,current.clone(),journal.sink.clone());
    checks.request(Request::Configure {settings:Settings {enabled:true,paths:vec!["p1".into()],..Default::default()}}).unwrap();
    for (enabled,kind) in [(false,Kind::ChecksPaused),(true,Kind::ChecksResumed)] {
        current.enabled=enabled;current.revision+=1;checks.update(current.clone());
        checks.request(Request::Read {path_id:None,hours:None}).unwrap();
        let deadline=Instant::now()+Duration::from_secs(1);
        loop {
            let page=journal.request(Events::Read {query:Default::default()}).unwrap();
            if page.items.iter().any(|e|e.event.kind==kind) {break;}
            assert!(Instant::now()<deadline,"missing state-change event");std::thread::sleep(Duration::from_millis(10));
        }
    }
    checks.stop();journal.stop();
}

#[test]
fn snapshot_includes_chronological_recent_samples_capped_at_limit() {
    let temp = Temp::new();
    let checks = Checks::start(&temp.0, context());
    let settings = Settings {
        paths: vec!["p1".into()],
        ..Default::default()
    };
    checks
        .request(Request::Configure {
            settings: settings.clone(),
        })
        .unwrap();
    checks.stop();

    let path = paths(&context(), &settings).remove(1);
    let base = now().saturating_sub(3_600_000);
    {
        let mut store = Store::open(&temp.0.join("history.sqlite3")).unwrap();
        for index in 0..30u64 {
            let result = if index % 5 == 0 {
                Err("probe timed out".into())
            } else {
                Ok(100 + index)
            };
            store
                .record(
                    &path,
                    &target(&settings),
                    &sample(None, result, base + index * 60_000, 60),
                )
                .unwrap();
        }
    }

    let restarted = Checks::start(&temp.0, context());
    let snapshot = restarted
        .request(Request::Read {
            path_id: None,
            hours: Some(24),
        })
        .unwrap();
    let p1 = snapshot.paths.iter().find(|item| item.id == "p1").unwrap();
    assert_eq!(p1.count, 30);
    assert_eq!(p1.recent.len(), RECENT_LIMIT);
    assert_eq!(p1.recent[0].time, base + 6 * 60_000);
    assert_eq!(p1.recent.last().unwrap().time, base + 29 * 60_000);
    assert!(snapshot.history.is_empty());
    restarted.stop();
}
