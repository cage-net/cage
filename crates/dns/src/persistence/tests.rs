use super::*;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RData, Record, RecordType},
};
use outbound::{Direct, Exit};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "cage-dns-cache-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> PathBuf {
        self.0.join("dns-cache.sqlite3")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn messages(ttl: u32, negative: bool) -> (Message, Message) {
    let name = Name::from_ascii("cache.example.").unwrap();
    let mut query = Message::new(19, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(name.clone(), RecordType::A));
    let mut response = Message::response(query.id, OpCode::Query);
    response.queries = query.queries.clone();
    if negative {
        response.metadata.response_code = hickory_proto::op::ResponseCode::NXDomain;
        response.add_authority(Record::from_rdata(
            name.clone(),
            ttl * 2,
            RData::SOA(hickory_proto::rr::rdata::SOA::new(
                name.clone(),
                name,
                1,
                300,
                300,
                300,
                ttl,
            )),
        ));
    } else {
        response.add_answer(Record::from_rdata(
            name,
            ttl,
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1).into()),
        ));
    }
    (query, response)
}
fn cache(context: &[u8]) -> Arc<Cache> {
    let cache = Arc::new(Cache::default());
    cache.set_network(Some(context.to_vec()));
    cache
}
#[test]
fn sqlite_roundtrip_ages_positive_and_negative_results_and_isolates_contexts() {
    let directory = Directory::new();
    let context = b"configuration/network";
    let mut store = Store::open(&directory.path()).unwrap();
    for negative in [false, true] {
        let source = cache(context);
        let (query, reply) = messages(60, negative);
        let exit = Exit::bound(Some(3));
        source.insert_in(&query, &reply, exit, source.generation());
        let mut rows = source.snapshot(context).unwrap();
        // Simulate 20 seconds of downtime while preserving original expiry timestamps.
        rows[0].stored -= 20_000;
        rows[0].expires -= 20_000;
        let now = millis(SystemTime::now()).unwrap();
        store.save(context, &rows, now).unwrap();
        drop(store);
        store = Store::open(&directory.path()).unwrap();
        assert!(store.load(b"other-configuration", now).unwrap().is_empty());
        let restored = cache(context);
        restored.restore(
            context,
            restored.generation(),
            store.load(context, now).unwrap(),
        );
        let hit = restored.get_in(&query, exit).unwrap();
        let ttl = if negative {
            hit.authorities[0].ttl
        } else {
            hit.answers[0].ttl
        };
        assert!((39..=40).contains(&ttl), "{ttl}");
        assert!(restored.get_in(&query, Exit::default()).is_none());
        assert!(store.load(context, now + 60_000).unwrap().is_empty());
        store.0.execute("DELETE FROM cache", []).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(directory.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
#[test]
fn restore_preserves_fresh_answers_and_network_generation_rejects_inflight_results() {
    let context = b"first";
    let cache = cache(context);
    let (query, response) = messages(60, false);
    let generation = cache.generation();
    cache.insert_in(&query, &response, Exit::default(), generation);
    let rows = cache.snapshot(context).unwrap();
    let (_, fresh) = messages(120, false);
    cache.insert_in(&query, &fresh, Exit::default(), generation);
    cache.restore(context, generation, rows.clone());
    assert_eq!(
        cache.get_in(&query, Exit::default()).unwrap().answers[0].ttl,
        120
    );
    cache.set_network(Some(b"second".to_vec()));
    cache.insert_in(&query, &response, Exit::default(), generation);
    cache.restore(context, generation, rows);
    assert!(cache.get_in(&query, Exit::default()).is_none());
    assert!(cache.snapshot(context).is_none());
}
#[test]
fn malformed_expired_and_backward_clock_snapshots_are_not_restored() {
    let context = b"test";
    let source = cache(context);
    let (query, reply) = messages(60, false);
    source.insert_in(&query, &reply, Exit::default(), source.generation());
    let rows = source.snapshot(context).unwrap();
    for variant in 0..4 {
        let mut rows = rows.clone();
        match variant {
            0 => rows[0].response = vec![0; 20],
            1 => {
                rows[0].stored -= 120_000;
                rows[0].expires -= 120_000;
            }
            2 => {
                rows[0].stored += 120_000;
                rows[0].expires += 120_000;
            }
            _ => rows[0].expires += 1000,
        }
        let destination = cache(context);
        destination.restore(context, destination.generation(), rows);
        assert!(
            destination.get_in(&query, Exit::default()).is_none(),
            "variant {variant}"
        );
    }
    let directory = Directory::new();
    let mut store = Store::open(&directory.path()).unwrap();
    let now = millis(SystemTime::now()).unwrap();
    store.save(context, &rows, now).unwrap();
    assert!(store.load(context, now - 1000).unwrap().is_empty());
}
#[test]
fn unsupported_database_is_preserved_and_recovery_is_bounded() {
    let directory = Directory::new();
    let store = Store::open(&directory.path()).unwrap();
    store.0.execute_batch("PRAGMA user_version=99").unwrap();
    drop(store);
    assert!(Store::open(&directory.path()).is_err());
    assert_eq!(
        Connection::open(directory.path())
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        99
    );
    assert!(Store::open(&directory.0.join("missing/failed.sqlite3")).is_err());
    // Supported platforms produce a stable network context without writing device identity to the DB.
    let first = network::read();
    assert!(first.is_some());
}
#[tokio::test]
async fn worker_restart_answers_with_original_expiry_after_upstream_stops() {
    let directory = Directory::new();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let config: crate::Config = serde_json::from_value(serde_json::json!({"upstream":[
        {"name":"test", "type":"udp", "server":"127.0.0.1", "port":address.port()}], "timeoutMs":100
    }))
    .unwrap();
    let make = || Service::new(config.clone(), |_| Ok(Arc::new(Direct))).unwrap();
    let spawn = |service: &Service| {
        let (sender, receiver) = mpsc::channel();
        let cache = service.cache.clone();
        let path = directory.path();
        let handle = std::thread::spawn(move || {
            run(path, cache, b"config".to_vec(), receiver, || {
                Some(b"network".to_vec())
            })
        });
        (sender, handle)
    };
    async fn ready(service: &Service) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while service.cache.generation() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
    let first = make();
    let (stop, worker) = spawn(&first);
    ready(&first).await;
    let (query, response) = messages(60, false);
    let server = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let request = crate::wire::query(&buffer[..length]).unwrap();
        let mut reply = response;
        reply.metadata.id = request.id;
        socket
            .send_to(&crate::wire::encode(&reply).unwrap(), peer)
            .await
            .unwrap();
    });
    let request = crate::wire::encode(&query).unwrap();
    first
        .exchange(crate::QueryContext::default(), &request)
        .await
        .unwrap();
    server.await.unwrap();
    stop.send(()).unwrap();
    worker.join().unwrap();
    drop(first);
    let second = make();
    let (stop, worker) = spawn(&second);
    tokio::time::timeout(Duration::from_secs(3), async {
        while second
            .cache
            .get_routed(&query, Exit::default(), &[0])
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let reply = second
        .exchange(crate::QueryContext::default(), &request)
        .await
        .unwrap();
    let reply = crate::wire::parse(&reply).unwrap();
    assert_eq!(reply.id, query.id);
    assert_eq!(reply.answers.len(), 1);
    assert!(reply.answers[0].ttl <= 60);
    stop.send(()).unwrap();
    worker.join().unwrap();
}

#[test]
fn restored_route_is_not_reused_after_geosite_selects_other_backends() {
    let context = b"unchanged-config-updated-geosite";
    let source = cache(context);
    let (query, response) = messages(60, false);
    source.insert_routed(
        &query,
        &response,
        Exit::default(),
        source.generation(),
        &[1, 0],
        Some(1),
    );
    let rows = source.snapshot(context).unwrap();
    let destination = cache(context);
    destination.restore(context, destination.generation(), rows);
    assert!(
        destination
            .get_routed(&query, Exit::default(), &[1, 0])
            .is_some()
    );
    assert!(
        destination
            .get_routed(&query, Exit::default(), &[0, 1])
            .is_none()
    );
    assert!(
        destination
            .get_routed(&query, Exit::default(), &[0])
            .is_none()
    );
}

#[test]
fn snapshots_bound_bytes_and_rows_and_retries_do_not_duplicate_data() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.path()).unwrap();
    let source = cache(b"budget");
    let (query, response) = messages(60, false);
    source.insert_in(&query, &response, Exit::default(), source.generation());
    let row = source.snapshot(b"budget").unwrap().pop().unwrap();
    let now = millis(SystemTime::now()).unwrap();
    let mut rows = Vec::new();
    for index in 0..(ROWS + 10) {
        let mut row = row.clone();
        row.query.extend_from_slice(&index.to_le_bytes());
        rows.push(row);
    }
    store.save(b"budget", &rows, now).unwrap();
    store.save(b"budget", &rows, now).unwrap();
    let count: usize = store
        .0
        .query_row("SELECT count(*) FROM cache", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, ROWS);
    // Large responses and multiple contexts share the same encoded byte budget.
    rows.truncate(96);
    for row in &mut rows {
        row.response.resize(60_000, 0);
    }
    store.save(b"large", &rows, now).unwrap();
    let (count, bytes): (usize, usize) = store
        .0
        .query_row(
            "SELECT count(*), sum(length(query)+length(response)+length(route)) FROM cache",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(count <= ROWS);
    assert!(bytes <= BYTES);
}

#[test]
fn version_one_cache_migration_preserves_expiry_without_inventing_resolver() {
    let directory = Directory::new();
    let mut store = Store::open(&directory.path()).unwrap();
    let source = cache(b"old");
    let (query, reply) = messages(60, false);
    source.insert_in(&query, &reply, Exit::default(), source.generation());
    let rows = source.snapshot(b"old").unwrap();
    let now = millis(SystemTime::now()).unwrap();
    store.save(b"old", &rows, now).unwrap();
    store
        .0
        .execute_batch("ALTER TABLE cache DROP COLUMN backend; PRAGMA user_version=1;")
        .unwrap();
    drop(store);
    let store = Store::open(&directory.path()).unwrap();
    let saved = store.load(b"old", now).unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].expires, rows[0].expires);
    assert_eq!(saved[0].backend, None);
    assert_eq!(
        store
            .0
            .query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
            .unwrap(),
        2
    );
}
