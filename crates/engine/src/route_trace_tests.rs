use crate::{Engine, ProxyConfig, Route};
use flow::{FlowDescriptor, RouteTrace};
use serde_json::json;
use std::sync::Arc;

fn flow() -> FlowDescriptor {
    serde_json::from_value(json!({"id":1,"transport":"tcp","destination":{"host":"203.0.113.1","port":443},"domain":"web.test","network":{}})).unwrap()
}
fn config(name: &str, kind: &str) -> ProxyConfig {
    let mut document = json!({"rules":[format!("TAG,browser,{name}")],"classifiers":[{"when":"MATCH","set":{"browser":true,"category":"video"}},{"when":"DST-PORT,80","set":{"other":true}}],"proxies":[{"name":"landing","type":"socks5","server":"127.0.0.1","port":1080,"dialer":"entry"},{"name":"entry","type":"http","server":"127.0.0.1","port":1081}],"groups":[{"name":name,"type":kind,"source":{"type":"manual","members":["landing","entry"]}}]});
    if kind == "load-balance" {
        document["groups"][0]["strategy"] = json!("round-robin");
    }
    if kind == "select" {
        document["groups"][0]["selected"] = json!("landing");
    }
    serde_json::from_value(document).unwrap()
}
fn recorded(engine: &Engine) -> (Route, Arc<RouteTrace>) {
    let mut descriptor = flow();
    let route = engine.decide_with_metadata(&mut descriptor).0;
    (route, descriptor.route_trace.unwrap())
}
#[test]
fn records_executed_tags_group_and_fixed_chain_without_credentials() {
    let config = config("work", "select");
    let engine = Engine::new(&config).unwrap();
    let (route, trace) = recorded(&engine);
    assert_eq!(route, Route::Proxy(0));
    assert!(trace.complete);
    assert_eq!(trace.tag_rules.len(), 2);
    assert_eq!(&*trace.tag_rules[0].rule, "MATCH");
    assert_eq!(
        trace.policy.as_ref().unwrap().selected.as_deref(),
        Some("landing")
    );
    assert_eq!(
        trace.outbounds.iter().map(|h| &*h.name).collect::<Vec<_>>(),
        vec!["landing", "entry"]
    );
    let (_, next) = recorded(&engine);
    assert!(Arc::ptr_eq(&trace.outbounds, &next.outbounds));
    assert!(Arc::ptr_eq(&trace.tag_rules[0], &next.tag_rules[0]));
    let encoded = serde_json::to_string(&trace).unwrap();
    assert!(!encoded.contains("127.0.0.1"));
    assert!(!encoded.contains("server"));
    assert!(!encoded.contains("password"));
    let mut imported = Some(serde_json::from_str::<Arc<RouteTrace>>(&encoded).unwrap());
    engine.finalize_route_trace(&mut imported, route);
    assert!(Arc::ptr_eq(&trace.outbounds, &imported.unwrap().outbounds));
}
#[test]
fn selection_is_recorded_once_and_retained_across_switches_and_generations() {
    let mut cfg = config("trace-fallback-test", "fallback");
    let engine = Engine::new(&cfg).unwrap();
    crate::auto_group::slot("trace-fallback-test").set(Some("landing"));
    let (_, old) = recorded(&engine);
    crate::auto_group::slot("trace-fallback-test").set(Some("entry"));
    let (_, new) = recorded(&engine);
    assert_eq!(
        old.policy.as_ref().unwrap().selected.as_deref(),
        Some("landing")
    );
    assert_eq!(
        new.policy.as_ref().unwrap().selected.as_deref(),
        Some("entry")
    );
    cfg.proxies[0].dialer = None;
    cfg.proxy_groups[0].kind = crate::GroupType::Select;
    let next = Engine::new(&cfg).unwrap();
    assert_eq!(recorded(&next).1.outbounds.len(), 1);
    assert_eq!(old.outbounds.len(), 2);
    let cfg = config("trace-balance-test", "load-balance");
    let balanced = Engine::new(&cfg).unwrap();
    for expected in ["landing", "entry", "landing", "entry"] {
        let (route, trace) = recorded(&balanced);
        assert_eq!(
            balanced.proxy_name(match route {
                Route::Proxy(i) => i,
                _ => panic!("expected proxy"),
            }),
            Some(expected)
        );
        assert_eq!(
            trace.policy.as_ref().unwrap().selected.as_deref(),
            Some(expected)
        );
    }
}
#[test]
fn endpoints_default_and_truncation_are_explicit() {
    let cfg:ProxyConfig=crate::fixtures::parse(json!({"rules":["MATCH,wired"],"endpoints":[{"name":"wired","type":"interface","interface":"en7"}]})).unwrap();
    let trace = recorded(&Engine::new(&cfg).unwrap()).1;
    assert_eq!(trace.outbounds[0].protocol.as_ref(), "interface");
    let mut cfg = config("trace-tags-test", "select");
    cfg.classifier = vec![
        serde_json::from_value(json!({
            "when":"MATCH", "set":(0..70).map(|i| (format!("t{i}"), true))
                .collect::<std::collections::BTreeMap<_, _>>()
        }))
        .unwrap(),
    ];
    cfg.rules = vec!["MATCH,DIRECT".into()];
    let engine = Engine::new(&cfg).unwrap();
    let trace = recorded(&engine).1;
    assert_eq!(trace.tag_rules.len(), 64);
    assert!(!trace.complete);
    assert!(trace.policy.is_none());
    assert_eq!(trace.outbounds[0].name.as_ref(), "DIRECT");
}

#[test]
#[ignore = "manual performance measurement"]
fn route_trace_cost_baseline() {
    use std::{hint::black_box, time::Instant};
    let engine = Engine::new(&config("trace-perf-test", "select")).unwrap();
    let mut descriptor = flow();
    const COUNT: u32 = 100_000;
    let before = Instant::now();
    for _ in 0..COUNT {
        black_box(engine.decide_with_rule(black_box(&descriptor)));
    }
    let baseline = before.elapsed();
    let before = Instant::now();
    for _ in 0..COUNT {
        black_box(engine.decide_with_metadata(black_box(&mut descriptor)));
    }
    let recorded = before.elapsed();
    eprintln!(
        "decisions={COUNT} baseline_ns={} recorded_ns={} trace_struct_bytes={} serialized_bytes={}",
        baseline.as_nanos() / u128::from(COUNT),
        recorded.as_nanos() / u128::from(COUNT),
        std::mem::size_of::<RouteTrace>(),
        serde_json::to_vec(descriptor.route_trace.as_ref().unwrap())
            .unwrap()
            .len()
    );
}

#[test]
fn global_mode_and_between_decision_reload_record_the_actual_outbound() {
    let mut cfg = config("trace-global-test", "select");
    cfg.routing = Some(
        serde_json::from_value(json!({"mode":"global","global":{"outbound":"trace-global-test"}}))
            .unwrap(),
    );
    let engine = Engine::new(&cfg).unwrap();
    let mut trace = Some(recorded(&engine).1);
    assert_eq!(trace.as_ref().unwrap().tag_rules.len(), 2);
    assert_eq!(
        trace
            .as_ref()
            .unwrap()
            .policy
            .as_ref()
            .unwrap()
            .name
            .as_ref(),
        "trace-global-test"
    );
    let original = trace.clone().unwrap();
    cfg.proxies.swap(0, 1);
    let new = Engine::new(&cfg).unwrap();
    new.finalize_route_trace(&mut trace, Route::Proxy(0));
    assert_eq!(trace.as_ref().unwrap().outbounds[0].name.as_ref(), "entry");
    assert!(trace.as_ref().unwrap().policy.is_none());
    assert!(!trace.as_ref().unwrap().complete);
    assert_eq!(original.outbounds[0].name.as_ref(), "landing");
}
