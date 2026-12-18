use super::*;
use crate::ProxyConfig;

fn request(host: &str) -> Request {
    serde_json::from_value(serde_json::json!({"host":host})).unwrap()
}

fn engine(rules: &[&str]) -> Engine {
    Engine::new(&crate::fixtures::parse(serde_json::json!({"rules":rules})).unwrap()).unwrap()
}

#[cfg(feature = "script")]
#[test]
fn script_diagnostics_preserve_classifier_values() {
    let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"scripts":[{"name":"check","code":"function match(flow) { return flow.tags.ready; }"}],"rules":["script.ref,check,DIRECT","TAG,ready,REJECT"],"classifiers":[{"when":"MATCH","set":{"ready":true}}]})).unwrap();
    let engine = Engine::new(&config).unwrap();
    let result = engine.test_flow(&request("192.0.2.1").flow(None));
    assert!(!result.certain);
    assert!(
        result
            .matches
            .iter()
            .any(|matched| matched.rule.as_deref() == Some("TAG,ready,REJECT"))
    );
    assert_eq!(result.missing, ["script result (not simulated)"]);
    assert_eq!(result.tags.get("ready"), Some(&flow::TagValue::Bool(true)));
}

#[tokio::test]
async fn tag_detection_propagates_unknown_assignments_and_definite_overwrites() {
    let classifier = |classifier| {
        let config = serde_json::from_value(serde_json::json!({"rules":["TAG,interactive,REJECT","MATCH,PASS"],"classifiers":classifier})).unwrap();
        Engine::new(&config).unwrap()
    };
    let first = serde_json::json!({"when":"PROCESS-NAME,chrome","set":{"browser":true}});
    let second = serde_json::json!({"when":"TAG,browser","set":{"interactive":true}});
    let engine = classifier(vec![first.clone(), second.clone()]);
    let report = engine
        .test_rule(request("github.com"), outbound::Exit::default())
        .await
        .unwrap();
    let result = &report.results[0];
    assert!(!result.certain);
    assert_eq!(result.missing, ["process"]);
    assert_eq!(result.matches.len(), 2);
    assert_eq!(result.tag_assignments.len(), 2);
    assert!(result.tags.is_empty());
    assert!(
        result
            .tag_assignments
            .iter()
            .all(|assignment| !assignment.certain)
    );

    let mut req = request("github.com");
    req.process = Some("chrome".into());
    let report = engine
        .test_rule(req, outbound::Exit::default())
        .await
        .unwrap();
    assert!(report.results[0].certain);
    assert_eq!(report.results[0].matches[0].route, "blocked");

    let overwrite = serde_json::json!({"when":"MATCH","set":{"browser":false}});
    let engine = classifier(vec![first, overwrite, second]);
    let report = engine
        .test_rule(request("github.com"), outbound::Exit::default())
        .await
        .unwrap();
    assert!(report.results[0].certain);
    assert_eq!(report.results[0].matches[0].route, "pass");
}

#[tokio::test]
async fn rule_test_preserves_order_defaults_and_real_decisions() {
    let engine = engine(&[
        "DOMAIN,example.com,PASS",
        "DOMAIN-SUFFIX,example.com,REJECT",
    ]);
    for (host, expected) in [
        ("example.com", "pass"),
        ("api.EXAMPLE.com.", "blocked"),
        ("other.test", "direct"),
    ] {
        let request = request(host);
        let flow = request.flow(None);
        let report = engine
            .test_rule(request, outbound::Exit::default())
            .await
            .unwrap();
        let evaluation = &report.results[0];
        assert!(evaluation.certain);
        assert_eq!(evaluation.matches.len(), 1);
        assert_eq!(evaluation.matches[0].route, expected);
        assert_eq!(
            evaluation.matches[0].rule.as_deref(),
            engine.decide_with_rule(&flow).1
        );
    }
}

#[tokio::test]
async fn rule_test_unknown_ip_under_not_is_not_a_certain_match() {
    let engine = engine(&["NOT,((IP-CIDR,10.0.0.0/8)),REJECT", "MATCH,DIRECT"]);
    let report = engine
        .test_rule(request("example.com"), outbound::Exit::default())
        .await
        .unwrap();
    let evaluation = &report.results[0];
    assert!(!evaluation.certain);
    assert_eq!(evaluation.missing, ["destination IP"]);
    assert_eq!(evaluation.matches.len(), 2);
    for (ip, expected) in [("10.1.1.1", "direct"), ("192.0.2.1", "blocked")] {
        let mut request = request("example.com");
        request.address = Some(ip.parse().unwrap());
        let report = engine
            .test_rule(request, outbound::Exit::default())
            .await
            .unwrap();
        assert!(report.results[0].certain);
        assert_eq!(report.results[0].matches[0].route, expected);
    }
}

#[tokio::test]
async fn rule_test_boolean_short_circuit_removes_irrelevant_missing_fields() {
    for (rule, host, expected) in [
        (
            "AND,((DOMAIN,other.test),(IP-CIDR,10.0.0.0/8)),REJECT",
            "example.com",
            "direct",
        ),
        (
            "OR,((DOMAIN,example.com),(IP-CIDR,10.0.0.0/8)),REJECT",
            "example.com",
            "blocked",
        ),
    ] {
        let report = engine(&[rule])
            .test_rule(request(host), outbound::Exit::default())
            .await
            .unwrap();
        assert!(report.results[0].certain);
        assert!(report.results[0].missing.is_empty());
        assert_eq!(report.results[0].matches[0].route, expected);
    }
}

#[tokio::test]
async fn rule_test_protocol_process_and_bare_ip_require_explicit_context() {
    let engine = engine(&[
        "AND,((PROCESS-NAME,curl),(PROTOCOL,TLS)),REJECT",
        "DOMAIN,example.com,PASS",
        "MATCH,DIRECT",
    ]);
    let mut request = request("example.com");
    let report = engine
        .test_rule(request.clone(), outbound::Exit::default())
        .await
        .unwrap();
    assert!(!report.results[0].certain);
    assert_eq!(
        report.results[0].missing,
        ["application protocol", "process"]
    );
    request.process = Some("curl".into());
    request.protocol = Some(AppProtocol::Tls);
    let report = engine
        .test_rule(request.clone(), outbound::Exit::default())
        .await
        .unwrap();
    assert!(report.results[0].certain);
    assert_eq!(report.results[0].matches[0].route, "blocked");
    request.host = "192.0.2.1".into();
    request.process = Some("other".into());
    let report = engine
        .test_rule(request, outbound::Exit::default())
        .await
        .unwrap();
    assert!(!report.results[0].certain);
    assert_eq!(report.results[0].missing, ["domain"]);
}

#[tokio::test]
async fn rule_test_expands_rule_sets_and_reports_selected_group_member() {
    let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"ruleSets":[{"name":"web","rules":["DOMAIN,example.com"]}],"rules":["# disabled: DOMAIN,disabled.test,REJECT","RULE-SET,web,group"],"proxies":[{"name":"node-a","type":"socks5","server":"127.0.0.1","port":9}],"groups":[{"name":"group","type":"select","source":{"type":"all"},"selected":"node-a"}]}))
    .unwrap();
    let engine = Engine::new(&config).unwrap();
    let report = engine
        .test_rule(request("example.com"), outbound::Exit::default())
        .await
        .unwrap();
    let result = &report.results[0];
    assert!(result.certain);
    assert_eq!(result.matches[0].target, "group");
    assert_eq!(result.matches[0].outbound.as_deref(), Some("node-a"));
    let report = engine
        .test_rule(request("disabled.test"), outbound::Exit::default())
        .await
        .unwrap();
    assert_eq!(report.results[0].matches[0].rule, None);
}

#[cfg(feature = "script")]
#[tokio::test]
async fn rule_test_scripts_are_explicitly_unsimulated() {
    let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "scripts":[{"name":"script","code":"function match() { return true; }"}],
        "rules":["script.ref,script,REJECT"]
    }))
    .unwrap();
    let engine = Engine::new(&config).unwrap();
    let report = engine
        .test_rule(request("example.com"), outbound::Exit::default())
        .await
        .unwrap();
    assert!(!report.results[0].certain);
    assert_eq!(report.results[0].matches.len(), 2);
    assert_eq!(report.results[0].missing, ["script result (not simulated)"]);
}

#[tokio::test]
async fn rule_test_reads_current_auto_group_selection_without_rebuilding() {
    let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"rules":["MATCH,rule-test-auto"],"proxies":[{"name":"node-a","type":"socks5","server":"127.0.0.1","port":9},{"name":"node-b","type":"socks5","server":"127.0.0.1","port":9}],"groups":[{"name":"rule-test-auto","type":"latency","source":{"type":"all"}}]}))
    .unwrap();
    let engine = Engine::new(&config).unwrap();
    let slot = crate::auto_group::slot("rule-test-auto");
    for name in ["node-b", "node-a"] {
        slot.set(Some(name));
        let report = engine
            .test_rule(request("example.com"), outbound::Exit::default())
            .await
            .unwrap();
        assert!(report.results[0].certain);
        assert_eq!(report.results[0].matches[0].outbound.as_deref(), Some(name));
    }
    slot.set(None);
}

#[tokio::test]
async fn rule_test_udp_cannot_match_a_tcp_application_protocol() {
    let engine = engine(&["PROTOCOL,TLS,REJECT", "MATCH,DIRECT"]);
    let mut request = request("example.com");
    request.transport = Transport::Udp;
    let report = engine
        .test_rule(request, outbound::Exit::default())
        .await
        .unwrap();
    assert!(report.results[0].certain);
    assert_eq!(report.results[0].matches[0].route, "direct");
}

#[tokio::test]
async fn rule_test_preserves_trailing_dot_keyword_semantics() {
    let engine = engine(&["DOMAIN-KEYWORD,example.com.,REJECT"]);
    let request = request("EXAMPLE.com.");
    let descriptor = request.flow(None);
    let report = engine
        .test_rule(request, outbound::Exit::default())
        .await
        .unwrap();
    assert!(report.results[0].certain);
    assert_eq!(
        report.results[0].matches[0].rule.as_deref(),
        engine.decide_with_rule(&descriptor).1
    );
    assert_eq!(report.results[0].matches[0].route, "blocked");
}

#[test]
fn rule_test_validates_target_and_transport() {
    for host in [
        "",
        "https://example.com",
        "example.com:443",
        "bad host",
        "*.example.com",
    ] {
        assert!(request(host).validate().is_err(), "{host}");
    }
    let mut request = request("example.com");
    request.protocol = Some(AppProtocol::Quic);
    assert!(request.validate().is_err());
    request.transport = Transport::Udp;
    assert!(request.validate().is_ok());
    request.resolve = true;
    request.address = Some("192.0.2.1".parse().unwrap());
    assert!(request.validate().is_err());
    request.address = None;
    request.host = "::1".into();
    assert!(request.validate().is_err());
}

#[tokio::test]
async fn rule_test_resolves_both_families_and_evaluates_each_address() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let responder = tokio::spawn(async move {
        for _ in 0..2 {
            let mut buffer = [0; 512];
            let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = &buffer[..size];
            let ipv4 = query[size - 4..size - 2] == [0, 1];
            let mut response = query.to_vec();
            response[2..4].copy_from_slice(&[0x81, 0x80]);
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&query[size - 4..]);
            response.extend_from_slice(&60u32.to_be_bytes());
            let address: Vec<u8> = if ipv4 {
                vec![192, 0, 2, 1]
            } else {
                "2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec()
            };
            response.extend_from_slice(&(address.len() as u16).to_be_bytes());
            response.extend_from_slice(&address);
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let config:ProxyConfig = crate::fixtures::parse(serde_json::json!({"dns":{"timeoutMs":200,"upstreams":[{"name":"local","type":"udp","server":"127.0.0.1","port":port}]},"rules":["IP-CIDR,192.0.2.0/24,REJECT","MATCH,PASS"]})).unwrap();
    let engine = Engine::new(&config).unwrap();
    let mut request = request("example.test");
    request.resolve = true;
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        engine.test_rule(request, outbound::Exit::default()),
    )
    .await
    .unwrap()
    .unwrap();
    responder.await.unwrap();
    assert_eq!(report.results.len(), 2);
    assert!(report.results.iter().all(|result| result.certain));
    assert_eq!(report.results[0].matches[0].route, "blocked");
    assert_eq!(report.results[1].matches[0].route, "pass");
}

#[tokio::test]
async fn rule_test_resolve_preserves_partial_success_and_reports_total_failure() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let responder = tokio::spawn(async move {
        loop {
            let mut buffer = [0; 512];
            let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let mut response = buffer[..size].to_vec();
            let aaaa = response[size - 4..size - 2] == [0, 28];
            // good.test: A returns SERVFAIL and AAAA succeeds; bad.test: both families fail.
            let success = aaaa && response[13..17] == *b"good";
            response[2..4].copy_from_slice(if success {
                &[0x81, 0x80]
            } else {
                &[0x81, 0x82]
            });
            if success {
                response[6..8].copy_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                response.extend_from_slice(
                    &"2001:db8::2"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets(),
                );
            }
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let config:ProxyConfig = crate::fixtures::parse(serde_json::json!({"dns":{"timeoutMs":100,"upstreams":[{"name":"local","type":"udp","server":"127.0.0.1","port":port}]},"rules":["MATCH,DIRECT"]})).unwrap();
    let engine = Engine::new(&config).unwrap();
    let mut input = request("good.test");
    input.resolve = true;
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        engine.test_rule(input.clone(), outbound::Exit::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(report.results.len(), 1);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.starts_with("A lookup failed:"))
    );
    assert!(report.results[0].address.unwrap().is_ipv6());
    input.host = "bad.test".into();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        engine.test_rule(input, outbound::Exit::default()),
    )
    .await
    .unwrap();
    responder.abort();
    assert!(result.unwrap_err().contains("no addresses"));
}
