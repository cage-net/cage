use super::*;
use crate::{QueryContext, Service};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType},
};
use outbound::Direct;
use std::time::Duration;

fn query() -> Message {
    let mut message = Message::new(19, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(
        Name::from_ascii("private-query.example.").unwrap(),
        RecordType::A,
    ));
    message
}
fn reply(query: &Message, code: ResponseCode) -> Message {
    let mut message = Message::response(query.id, OpCode::Query);
    message.queries = query.queries.clone();
    message.metadata.response_code = code;
    if code == ResponseCode::NoError {
        message.add_answer(Record::from_rdata(
            query.queries[0].name().clone(),
            60,
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1).into()),
        ));
    }
    message
}
fn service(config: Config, collector: Arc<Collector>) -> Arc<Service> {
    let service = Service::new(config, |_| Ok(Arc::new(Direct))).unwrap();
    service.observe_quality(collector, b"configuration including private credentials");
    service
}
fn config(port: u16) -> Config {
    serde_json::from_value(serde_json::json!({"upstream":[{"name":"primary","type":"udp","server":"127.0.0.1","port":port}],"timeoutMs":300})).unwrap()
}

fn latency_event(elapsed_ms: f64) -> Event {
    let (collector, events) = Collector::new();
    let observer = Observer::new(collector, b"config", &config(53));
    observer.emit(
        None,
        None,
        "attempt",
        "upstream",
        Outcome::Answer,
        elapsed_ms,
    );
    events.try_recv().unwrap()
}

#[test]
fn fine_histogram_boundaries_and_quantiles_have_at_most_five_percent_error() {
    assert_eq!(BOUNDS[0], 1.);
    assert_eq!(BOUNDS[226], 60_000.);
    assert!(BOUNDS.windows(2).all(|pair| pair[0] < pair[1]));
    for (index, &bound) in BOUNDS[..227].iter().enumerate() {
        let mut stats = Stats::default();
        stats.record(&latency_event(bound));
        assert_eq!(stats.fine_latency_bins[index], 1);
        // Values on a boundary stay in the current bucket; the next representable float enters the next bucket.
        stats.record(&latency_event(f64::from_bits(bound.to_bits() + 1)));
        assert_eq!(stats.fine_latency_bins[index + 1], 1);
    }
    for value in [1., 8., 45., 100., 237., 295., 520., 980., 1010., 59_999.] {
        let mut stats = Stats::default();
        stats.record(&latency_event(value));
        stats.record(&latency_event(value));
        stats.record(&latency_event(60_001.));
        let estimate = stats.percentile(0.5).unwrap();
        assert!(
            estimate >= value && estimate <= value * 1.05,
            "{value}: {estimate}"
        );
    }
}

#[test]
fn underflow_overflow_and_invalid_latencies_are_handled_without_losing_valid_samples() {
    let mut stats = Stats::default();
    for value in [
        0.,
        0.1,
        60_000.,
        60_001.,
        f64::MAX,
        -1.,
        f64::NAN,
        f64::INFINITY,
    ] {
        stats.record(&latency_event(value));
    }
    assert_eq!(stats.count, 8);
    assert_eq!(stats.latency_count, 5);
    assert_eq!(stats.fine_latency_bins[0], 2);
    assert_eq!(stats.fine_latency_bins[226], 1);
    assert_eq!(stats.fine_latency_bins[227], 2);
    assert_eq!(stats.percentile(1.), Some(f64::MAX));
    let mut overflow = Stats::default();
    overflow.record(&latency_event(75_123.));
    assert_eq!(overflow.percentile(0.95), Some(75_123.));
}

#[test]
fn legacy_and_fine_histograms_merge_without_reinterpreting_old_buckets() {
    let mut legacy_bins = vec![0; 20];
    legacy_bins[11] = 3;
    let legacy: Stats = serde_json::from_value(serde_json::json!({
        "count": 3, "answers": 3, "latencyCount": 3,
        "latencyBins": legacy_bins, "maxMs": 290.
    }))
    .unwrap();
    let mut fine = Stats::default();
    for _ in 0..7 {
        fine.record(&latency_event(237.));
    }
    let mut mixed = legacy.clone();
    mixed.merge(&fine);
    let mut reversed = fine;
    reversed.merge(&legacy);
    let restored: Stats = serde_json::from_str(&serde_json::to_string(&mixed).unwrap()).unwrap();
    for stats in [mixed, reversed, restored] {
        assert_eq!(stats.count, 10);
        assert_eq!(stats.latency_count, 10);
        assert_eq!(stats.latency_bins.iter().sum::<u64>(), 3);
        assert_eq!(stats.fine_latency_bins.iter().sum::<u64>(), 7);
        assert!((237. ..=237. * 1.05).contains(&stats.percentile(0.5).unwrap()));
        assert_eq!(stats.percentile(0.95), Some(290.));
    }
}

#[tokio::test]
async fn fallback_counts_attempts_once_and_cached_answers_keep_actual_resolver() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = config(silent.local_addr().unwrap().port());
    let mut second = config.upstream[0].clone();
    second.name = "backup".into();
    second.port = Some(socket.local_addr().unwrap().port());
    config.upstream.push(second);
    let (collector, events) = Collector::new();
    let service = service(config, collector);
    let server = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let query = crate::wire::query(&buffer[..length]).unwrap();
        socket
            .send_to(
                &crate::wire::encode(&reply(&query, ResponseCode::NoError)).unwrap(),
                peer,
            )
            .await
            .unwrap();
    });
    let request = crate::wire::encode(&query()).unwrap();
    for _ in 0..2 {
        service
            .exchange(QueryContext::default(), &request)
            .await
            .unwrap();
    }
    server.await.unwrap();
    service
        .exchange_diagnostic(QueryContext::default(), &request)
        .await
        .unwrap();
    let events: Vec<_> = events.try_iter().collect();
    assert_eq!(events.len(), 4);
    let attempts: Vec<_> = events
        .iter()
        .filter(|event| event.key.kind == "attempt")
        .collect();
    assert_eq!(attempts.len(), 2);
    assert!(matches!(attempts[0].outcome, Outcome::Timeout));
    assert_eq!(attempts[1].key.identity.name, "backup");
    let queries: Vec<_> = events
        .iter()
        .filter(|event| event.key.kind == "query")
        .collect();
    assert_eq!(queries.len(), 2);
    assert_eq!(queries[0].key.source, "upstream");
    assert_eq!(queries[1].key.source, "memoryCache");
    assert!(queries.iter().all(
        |event| event.key.identity.name == "backup" && matches!(event.outcome, Outcome::Answer)
    ));
    let serialized = serde_json::to_string(&queries[0].key).unwrap();
    assert!(!serialized.contains("private-query"));
    assert!(!serialized.contains("credentials"));
    assert!(!serialized.contains("127.0.0.1"));
}

#[tokio::test]
async fn cancellation_is_not_timeout_and_does_not_leave_unfinished_attempts() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = config(socket.local_addr().unwrap().port());
    config.timeout_ms = 10_000;
    let (collector, events) = Collector::new();
    let service = service(config, collector);
    let query = crate::wire::encode(&query()).unwrap();
    let task = tokio::spawn(async move { service.exchange(QueryContext::default(), &query).await });
    let mut buffer = [0; 4096];
    tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let events: Vec<_> = events.try_iter().collect();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| matches!(event.outcome, Outcome::Cancelled))
    );
}

#[cfg(feature = "persistent-cache")]
#[tokio::test]
async fn restored_hit_is_distinct_from_ordinary_memory_hit() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = config(socket.local_addr().unwrap().port());
    let (collector, events) = Collector::new();
    let first = service(config.clone(), collector.clone());
    let context = b"matching-network";
    first.cache.set_network(Some(context.to_vec()));
    let server = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let query = crate::wire::query(&buffer[..length]).unwrap();
        socket
            .send_to(
                &crate::wire::encode(&reply(&query, ResponseCode::NoError)).unwrap(),
                peer,
            )
            .await
            .unwrap();
    });
    let request = crate::wire::encode(&query()).unwrap();
    first
        .exchange(QueryContext::default(), &request)
        .await
        .unwrap();
    server.await.unwrap();
    let rows = first.cache.snapshot(context).unwrap();
    assert_eq!(rows[0].backend, Some(0));
    drop(first);
    let restored = service(config, collector);
    restored.cache.set_network(Some(context.to_vec()));
    restored
        .cache
        .restore(context, restored.cache.generation(), rows);
    restored
        .exchange(QueryContext::default(), &request)
        .await
        .unwrap();
    let events: Vec<_> = events.try_iter().collect();
    let hit = events.last().unwrap();
    assert_eq!(hit.key.source, "restoredCache");
    assert_eq!(hit.key.identity.name, "primary");
    assert!(matches!(hit.outcome, Outcome::Answer));
}

#[tokio::test]
async fn response_classification_and_histogram_merging_do_not_treat_nxdomain_as_transport_failure()
{
    let (collector, events) = Collector::new();
    let observer = Observer::new(collector, b"config", &config(53));
    for code in [ResponseCode::NXDomain, ResponseCode::ServFail] {
        let outcome = Outcome::response(&reply(&query(), code));
        observer.emit(None, None, "query", "upstream", outcome, 0.);
    }
    let mut first = Stats::default();
    let mut second = Stats::default();
    for (index, mut event) in events.try_iter().enumerate() {
        event.elapsed_ms = if index == 0 { 10. } else { 100. };
        if index == 0 {
            first.record(&event)
        } else {
            second.record(&event)
        }
    }
    first.merge(&second);
    assert_eq!(first.count, 2);
    assert_eq!(first.nx_domain, 1);
    assert_eq!(first.server_errors, 1);
    assert_eq!(first.transport_errors, 0);
    assert_eq!(first.latency_count, 2);
    assert_eq!(first.percentile(0.95), Some(100.));
    assert!(matches!(
        Outcome::error(&std::io::Error::from(
            std::io::ErrorKind::NetworkUnreachable
        )),
        Outcome::NetworkUnavailable
    ));
    assert!(matches!(
        Outcome::error(&std::io::Error::from(std::io::ErrorKind::NetworkDown)),
        Outcome::NetworkUnavailable
    ));
    assert!(matches!(
        Outcome::error(&std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        Outcome::Overloaded
    ));
}
#[tokio::test]
async fn abandoned_deadline_and_queue_pressure_are_explicit() {
    let (collector, events) = Collector::new();
    let service = service(config(53), collector.clone());
    // Exchange deadline expired while the query has no overall deadline: exchange is recorded as timeout, query as canceled.
    let mut fact = crate::fact::Query::start(&service, true, None, flow::Transport::Udp, &[]);
    fact.begin(
        0,
        None,
        tokio::time::Instant::now() - Duration::from_millis(1),
    );
    drop(fact);
    let outcomes: Vec<_> = events
        .try_iter()
        .map(|event| (event.key.kind, event.outcome))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("attempt".into(), Outcome::Timeout),
            ("query".into(), Outcome::Cancelled)
        ]
    );
    let observer = Observer::new(collector.clone(), b"config", &config(53));
    for _ in 0..2050 {
        observer.emit(None, None, "query", "upstream", Outcome::NoData, 0.);
    }
    assert_eq!(collector.dropped(), 2);
    assert_eq!(events.try_iter().count(), 2048);
}

#[test]
fn rule_hits_count_per_window_and_reset_on_rule_change() {
    let (collector, _events) = Collector::new();
    collector.configure_rules("a", 2);
    let hour = 3_600_000;
    collector.rule_hit(Some(1), 100 * hour);
    collector.rule_hit(Some(1), 124 * hour);
    collector.rule_hit(None, 124 * hour);
    collector.rule_hit(Some(5), 124 * hour);
    assert_eq!(
        collector.rule_hits(101 * hour),
        RuleHitCounts { rules: vec![0, 1], fallback: 1 }
    );
    collector.configure_rules("a", 2);
    assert_eq!(collector.rule_hits(0).rules, vec![0, 2]);
    collector.configure_rules("b", 2);
    assert_eq!(collector.rule_hits(0), RuleHitCounts { rules: vec![0, 0], fallback: 0 });
}
