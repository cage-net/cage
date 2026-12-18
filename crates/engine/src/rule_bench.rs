//! Rule-matching benchmark; run explicitly with:
//! `CAGE_GEO_DIR=/path/to/geo cargo test -p engine --release --lib rule_bench -- --ignored --nocapture`.
//! Outputs one JSON line per scenario; `nsPerDecision` is the median across iterations.
use super::*;
use flow::{Endpoint, FlowDescriptor, NetworkContext, Transport};
use std::hint::black_box;
use std::time::{Duration, Instant};

const NODES: &str = r#"[{"name":"hk","type":"socks5","server":"127.0.0.1","port":1080},
    {"name":"office","type":"socks5","server":"127.0.0.1","port":1081}]"#;
const COUNTRIES: [&str; 5] = ["JP", "KR", "DE", "FR", "GB"];

/// Mixes rules in typical proportions: 40% domain-suffix, 20% exact domain, 10% keyword, 20% IP CIDR, and 5% each for GEOIP and port.
fn mixed_rules(count: usize) -> Vec<String> {
    let mut rules: Vec<_> = (0..count)
        .map(|index| match index % 20 {
            0..8 => format!("DOMAIN-SUFFIX,s{index}.example,hk"),
            8..12 => format!("DOMAIN,d{index}.example,office"),
            12..14 => format!("DOMAIN-KEYWORD,kw{index}x,REJECT"),
            14..18 => format!(
                "IP-CIDR,10.{}.{}.0/24,DIRECT",
                index / 256 % 256,
                index % 256
            ),
            18 => format!("GEOIP,{},PASS", COUNTRIES[index / 20 % COUNTRIES.len()]),
            _ => format!("DST-PORT,{},REJECT", 1000 + index),
        })
        .collect();
    rules.push("MATCH,DIRECT".into());
    rules
}

fn flow(domain: Option<&str>) -> FlowDescriptor {
    FlowDescriptor {
        source_mac: None,
        route_trace: None,
        id: 0,
        transport: Transport::Tcp,
        source: None,
        destination: Endpoint {
            host: "1.1.1.1".into(),
            port: 443,
        },
        domain: domain.map(str::to_owned),
        domain_source: None,
        query_domain: None,
        tags: Default::default(),
        protocol: None,
        application: None,
        network: NetworkContext {
            interface: None,
            interface_type: None,
            service: None,
            is_bound: None,
        },
        inbound: None,
    }
}

fn measure(engine: &Engine, flow: &FlowDescriptor, expected: Route) -> f64 {
    assert_eq!(engine.decide(flow), expected);
    let mut samples: Vec<f64> = (0..7)
        .map(|_| {
            let started = Instant::now();
            let mut iterations = 0u64;
            while started.elapsed() < Duration::from_millis(200) {
                for _ in 0..16 {
                    black_box(engine.decide_with_rule(black_box(flow)));
                }
                iterations += 16;
            }
            started.elapsed().as_nanos() as f64 / iterations as f64
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn report(rules: usize, case: &str, engine: &Engine, flow: &FlowDescriptor, expected: Route) {
    let nanos = measure(engine, flow, expected);
    println!(r#"{{"rules":{rules},"case":"{case}","nsPerDecision":{nanos:.0}}}"#);
}

#[test]
#[ignore = "explicit release benchmark; see module documentation"]
fn rule_matching_benchmark() {
    let geo_file = geo::DataFile::Ip.name();
    let Some(geo_dir) = std::env::var_os("CAGE_GEO_DIR")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
    else {
        panic!("set CAGE_GEO_DIR to a directory containing {geo_file} before running rule_matching_benchmark");
    };
    assert!(
        geo_dir.join(geo_file).is_file(),
        "CAGE_GEO_DIR={} does not contain {geo_file}",
        geo_dir.display()
    );
    for count in [1_000, 10_000] {
        let rules = mixed_rules(count);
        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"rules":rules,"proxies":serde_json::from_str::<serde_json::Value>(NODES).unwrap()}))
        .unwrap();
        let engine = Engine::new(&config).unwrap();
        let last_suffix = (0..count).rev().find(|index| index % 20 < 8).unwrap();
        report(
            count,
            "domainMiss",
            &engine,
            &flow(Some("nomatch.test")),
            Route::Direct,
        );
        report(
            count,
            "domainHitLast",
            &engine,
            &flow(Some(&format!("a.s{last_suffix}.example"))),
            Route::Proxy(0),
        );
        report(count, "ipOnlyMiss", &engine, &flow(None), Route::Direct);

        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "ruleSets": [{
                "name": "large",
                "rules": (0..count).map(|index| format!("DOMAIN-SUFFIX,r{index}.example")).collect::<Vec<_>>(),
            }],
            "rules": ["RULE-SET,large,REJECT", "MATCH,DIRECT"],
        }))
        .unwrap();
        let engine = Engine::new(&config).unwrap();
        report(
            count,
            "ruleSetMiss",
            &engine,
            &flow(Some("nomatch.test")),
            Route::Direct,
        );
        report(
            count,
            "ruleSetHitLast",
            &engine,
            &flow(Some(&format!("a.r{}.example", count - 1))),
            Route::Block,
        );
    }
}
