use super::*;
use crate::tests::{answer, config, query};
use outbound::Direct;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::UdpSocket;

#[test]
fn routing_validates_references_and_requires_explicit_fallback() {
    let base = json!({"upstream":[{"name":"one","type":"udp","server":"127.0.0.1"}]});
    for routing in [
        json!({"fallback":[]}),
        json!({"fallback":["missing"]}),
        json!({"fallback":["one","ONE"]}),
        json!({"fallback":["one"],"rules":[{"match":{"domain.name":[]},"upstream":["one"]}]}),
        json!({"fallback":["one"],"rules":[{"match":{"domain.suffix":[".com"]},"upstream":["one"]}]}),
        json!({"fallback":["one"],"rules":[{"match":{"domain.name":["example.com"]},"upstream":[]}]}),
    ] {
        let mut value = base.clone();
        value["routing"] = routing;
        assert!(
            serde_json::from_value::<Config>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }
    let mut value = base;
    value["routing"] = json!({"rules":[]});
    assert!(serde_json::from_value::<Config>(value).is_err());
}

#[test]
fn routing_matches_exact_suffix_boundaries_and_first_rule() {
    let config: Config = serde_json::from_value(json!({
        "upstream":[
            {"name":"first","type":"udp","server":"127.0.0.1"},
            {"name":"second","type":"udp","server":"127.0.0.2"}
        ],
        "routing":{
            "rules":[
                {"match":{"domain.name":["Exact.Example."]},"upstream":["SECOND"]},
                {"match":{"domain.suffix":["Example."]},"upstream":["first"]}
            ],
            "fallback":["second"]
        }
    }))
    .unwrap();
    config.validate().unwrap();
    let router = routing::Router::new(&config, &geo::DataFiles::default()).unwrap();
    let select = |name| {
        router
            .select(&Name::from_ascii(name).unwrap(), RecordType::A)
            .to_vec()
    };
    assert_eq!(select("EXACT.EXAMPLE."), [1]);
    assert_eq!(select("example"), [0]);
    assert_eq!(select("sub.example"), [0]);
    assert_eq!(select("notexample"), [1]);
    assert_eq!(select("example.net"), [1]);
}

#[test]
fn routing_resolves_unicode_backend_names_like_validation() {
    let mut settings = config("udp", "127.0.0.1:53".parse().unwrap());
    settings.upstream[0].name = "ÄDNS".into();
    settings.routing = Some(serde_json::from_value(json!({"fallback":["ädns"]})).unwrap());
    settings.validate().unwrap();
    let router = routing::Router::new(&settings, &geo::DataFiles::default()).unwrap();
    assert_eq!(
        router.select(&Name::from_ascii("example.com").unwrap(), RecordType::A),
        [0]
    );
}

async fn backend(count: usize) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            observed.fetch_add(1, Ordering::SeqCst);
            socket
                .send_to(&answer(&buffer[..length], count), peer)
                .await
                .unwrap();
        }
    });
    (address, calls, task)
}

#[tokio::test]
async fn routes_queries_and_cache_without_leaking_failed_selection() {
    let (first, first_calls, first_task) = backend(1).await;
    let (second, second_calls, second_task) = backend(2).await;
    let mut settings = config("udp", first);
    let mut upstream = settings.upstream[0].clone();
    upstream.name = "other".into();
    upstream.port = Some(second.port());
    settings.upstream.push(upstream);
    settings.routing = Some(
        serde_json::from_value(json!({
            "rules":[{"match":{"domain.suffix":["selected.test"]},"upstream":["other"]}],
            "fallback":["test"]
        }))
        .unwrap(),
    );
    let service = Service::new(settings.clone(), |_| Ok(Arc::new(Direct))).unwrap();
    for (id, name, expected) in [
        (1, "selected.test", 2),
        (2, "a.selected.test", 2),
        (3, "default.test", 1),
        (4, "selected.test", 2),
    ] {
        let reply = service
            .exchange(QueryContext::default(), &query(id, name))
            .await
            .unwrap();
        let response = wire::parse(&reply).unwrap();
        assert_eq!(response.answers.len(), expected);
        assert_eq!(response.id, id);
    }
    assert_eq!(first_calls.load(Ordering::SeqCst), 1);
    assert_eq!(second_calls.load(Ordering::SeqCst), 2);
    second_task.abort();
    settings.timeout_ms = 100;
    let service = Service::new(settings.clone(), |_| Ok(Arc::new(Direct))).unwrap();
    let reply = service
        .exchange(QueryContext::default(), &query(5, "failed.selected.test"))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().response_code,
        ResponseCode::ServFail
    );
    assert_eq!(first_calls.load(Ordering::SeqCst), 1);
    settings.routing.as_mut().unwrap().rules[0]
        .upstream
        .push("test".into());
    let service = Service::new(settings, |_| Ok(Arc::new(Direct))).unwrap();
    let reply = service
        .exchange(QueryContext::default(), &query(6, "backup.selected.test"))
        .await
        .unwrap();
    assert_eq!(wire::parse(&reply).unwrap().answers.len(), 1);
    assert_eq!(first_calls.load(Ordering::SeqCst), 2);
    first_task.abort();
}

fn routing_config(rules: serde_json::Value) -> Config {
    serde_json::from_value(json!({
        "upstream": [
            {"name":"selected","type":"udp","server":"127.0.0.1"},
            {"name":"default","type":"udp","server":"127.0.0.2"}
        ],
        "routing": {"rules": rules, "fallback": ["default"]}
    }))
    .unwrap()
}

#[test]
fn routing_rejects_ambiguous_conditions_and_reserved_script_references() {
    for condition in [
        json!({}),
        json!({"domain.name":["a.test"],"domain.suffix":["b.test"]}),
        json!({"unknown":["a.test"]}),
        json!({"domain.name":"a.test"}),
    ] {
        let result = serde_json::from_value::<routing::Rule>(
            json!({"match":condition,"upstream":["selected"]}),
        );
        assert!(result.is_err(), "{condition}");
    }
    for condition in [
        json!({"domain.name":[]}),
        json!({"domain.geo":[]}),
        json!({"query.type":[]}),
        json!({"query.type":["NOT_A_TYPE"]}),
        json!({"inline_script":" "}),
        json!({"inline_script":"query.domain &&"}),
        json!({"script":"named-script"}),
    ] {
        let settings = routing_config(json!([{"match":condition,"upstream":["selected"]}]));
        assert!(settings.validate().is_err(), "{condition}");
    }
    let unsupported =
        routing_config(json!([{"match":{"script":"todo-script"},"upstream":["selected"]}]));
    assert!(
        unsupported
            .validate()
            .unwrap_err()
            .contains("named script references are not supported yet")
    );
    let mut document = serde_json::to_value(routing_config(json!([]))).unwrap();
    document["routing"]["rules"] = json!([{"domain":["old.test"],"upstream":["selected"]}]);
    assert!(serde_json::from_value::<Config>(document).is_err());
}

#[cfg(not(feature = "script"))]
#[test]
fn routing_inline_script_is_rejected_without_script_feature() {
    let settings = routing_config(json!([
        {"match":{"inline_script":"query.type === 'AAAA'"},"upstream":["selected"]}
    ]));
    assert!(
        settings
            .validate()
            .unwrap_err()
            .contains("Feature 'script' is not enabled")
    );
}

#[cfg(feature = "script")]
#[test]
fn routing_inline_script_receives_normalized_domain_and_actual_type() {
    let settings = routing_config(json!([
        {"match":{"inline_script":"(query.domain === 'xn--fiqs8s.test' || query.domain === 'example.test') && !(query.type === 'A')"},"upstream":["selected"]},
        {"match":{"query.type":["a","https","IXFR"]},"upstream":["default"]}
    ]));
    settings.validate().unwrap();
    let router = routing::Router::new(&settings, &geo::DataFiles::default()).unwrap();
    let name = Name::from_utf8("EXAMPLE.test.").unwrap();
    assert_eq!(
        router.select_detail(&name, RecordType::AAAA),
        (Some(0), Some("inline_script"), &[0][..])
    );
    assert_eq!(
        router.select_detail(&name, RecordType::A),
        (Some(1), Some("query.type"), &[1][..])
    );
    assert_eq!(
        router.select(&Name::from_utf8("中国.test.").unwrap(), RecordType::AAAA),
        [0]
    );
    assert_eq!(
        router
            .select_detail(&Name::from_ascii("other.test").unwrap(), RecordType::HTTPS)
            .1,
        Some("query.type")
    );
    assert_eq!(
        router
            .select_detail(&Name::from_ascii("other.test").unwrap(), RecordType::TXT)
            .0,
        None
    );
    let detected = detect_query(&settings, "example.test", "AAAA", &[]).unwrap();
    assert_eq!(detected.matched_by, "inline_script");
    assert_eq!(detected.upstream, ["selected"]);
    assert!(detect_query(&settings, "example.test", "BAD", &[]).is_err());
}

#[cfg(feature = "script")]
#[test]
fn routing_script_errors_invalid_results_and_timeouts_continue_matching() {
    for expression in [
        "(() => { throw new Error('bad') })()",
        "'truthy'",
        "Promise.resolve(true)",
        "(() => { while (true) {} })()",
        "geosite(query.domain, 'undeclared')",
    ] {
        let settings = routing_config(json!([
            {"match":{"inline_script":expression},"upstream":["selected"]},
            {"match":{"domain.suffix":["test"]},"upstream":["default"]}
        ]));
        settings.validate().unwrap();
        let router = routing::Router::new(&settings, &geo::DataFiles::default()).unwrap();
        let name = Name::from_ascii("example.test").unwrap();
        for _ in 0..2 {
            assert_eq!(
                router.select_detail(&name, RecordType::AAAA).0,
                Some(1),
                "{expression}"
            );
        }
    }
}

#[cfg(feature = "script")]
#[tokio::test]
async fn routes_wire_query_types_and_reuses_only_the_selected_cache() {
    let (first, first_calls, first_task) = backend(1).await;
    let (second, second_calls, second_task) = backend(2).await;
    let mut settings = config("udp", first);
    let mut upstream = settings.upstream[0].clone();
    upstream.name = "ipv6".into();
    upstream.port = Some(second.port());
    settings.upstream.push(upstream);
    settings.routing = Some(serde_json::from_value(json!({
        "rules": [{"match":{"inline_script":"query.type === 'AAAA' && query.domain === 'typed.test'"},"upstream":["ipv6"]}],
        "fallback": ["test"]
    })).unwrap());
    let service = Service::new(settings, |_| Ok(Arc::new(Direct))).unwrap();
    for (id, record_type, expected) in [
        (1, RecordType::AAAA, 2),
        (2, RecordType::A, 1),
        (3, RecordType::AAAA, 2),
    ] {
        let mut message = wire::parse(&query(id, "typed.test")).unwrap();
        message.queries[0].set_query_type(record_type);
        let request = wire::encode(&message).unwrap();
        let response = service
            .exchange(QueryContext::default(), &request)
            .await
            .unwrap();
        let response = wire::parse(&response).unwrap();
        assert_eq!(response.answers.len(), expected);
        assert_eq!(response.id, id);
    }
    assert_eq!(first_calls.load(Ordering::SeqCst), 1);
    assert_eq!(second_calls.load(Ordering::SeqCst), 1);
    first_task.abort();
    second_task.abort();
}
