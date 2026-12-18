use super::parse::{parse, parse_provider};
use super::*;
use crate::{Action, Controller, SavedState};
use engine::{
    ProxyConfig,
    providers::{Provider, ProviderFormat, Resources},
};
use serde_json::json;
use std::io::{Read, Write};
use std::sync::Arc;

fn rule_provider(format: ProviderFormat) -> Provider {
    serde_json::from_value(json!({"id":"domains", "name":"Direct Domains", "url":"https://example.com/rules", "format":format})).unwrap()
}

fn validate_resources(provider: Provider, resources: Resources) -> Result<(), String> {
    let mut config: ProxyConfig = serde_json::from_value(json!({"rules":["RULE-SET,domains/default,DIRECT","MATCH,REJECT"],"provider":{"sources":[provider]}}))
    .unwrap();
    config
        .provider_resources
        .insert("domains".into(), resources);
    config.validate()
}

#[test]
fn native_source_supplies_scripts_separately_from_rule_sets() {
    let resources = parse(
        br#"{"scripts":[{"id":"check","name":"Check","code":"function match() { return true; }"}]}"#,
        &[],
    ).unwrap();
    assert!(resources.rule_sets.is_empty());
    assert_eq!(resources.scripts[0].id.as_deref(), Some("check"));
    let mut config: ProxyConfig = serde_json::from_value(json!({"rules":["script.ref,domains/check,DIRECT"],"provider":{"sources":[rule_provider(ProviderFormat::Auto)]}})).unwrap();
    config
        .provider_resources
        .insert("domains".into(), resources);
    #[cfg(feature = "script")]
    assert!(config.validate().is_ok());
    #[cfg(not(feature = "script"))]
    assert!(
        config
            .validate()
            .unwrap_err()
            .contains(&engine::feature_disabled("script"))
    );
}

#[test]
fn standalone_clash_formats_compose_and_validate() {
    for (format, body) in [
        (
            ProviderFormat::ClashDomain,
            "payload: ['example.com', '+.example.org', '.example.net']",
        ),
        (ProviderFormat::ClashIpcidr, "192.0.2.0/24\n2001:db8::/32"),
        (
            ProviderFormat::ClashClassical,
            "payload: ['DOMAIN,example.com', 'IP-CIDR,192.0.2.0/24,no-resolve']",
        ),
    ] {
        let provider = rule_provider(format);
        let resources = parse_provider(body.as_bytes(), &[], &provider).unwrap();
        assert!(resources.proxies.is_empty());
        assert_eq!(resources.rule_sets.len(), 1);
        assert_eq!(resources.rule_sets[0].id.as_deref(), Some("default"));
        assert_eq!(resources.rule_sets[0].name, provider.name);
        validate_resources(provider, resources).unwrap();
    }
    let provider = rule_provider(ProviderFormat::ClashClassical);
    for body in ["UNKNOWN,example.com", "DOMAIN,example.com,DIRECT"] {
        let resources = parse_provider(body.as_bytes(), &[], &provider).unwrap();
        assert!(validate_resources(provider.clone(), resources).is_err());
    }
    let legacy: Provider = serde_json::from_value(
        json!({"id":"old", "name":"Legacy Source", "url":"https://example.com/sub"}),
    )
    .unwrap();
    assert_eq!(legacy.format, ProviderFormat::Auto);
}

#[test]
fn standalone_singbox_conditions_match_through_provider_reference() {
    let body = br#"{"version":5,"rules":[{"domain":["exact.example"],"domain_suffix":["suffix.example",".sub.example"],"domain_keyword":"needle","ip_cidr":["192.0.2.0/24","2001:db8::/32"],"network":"tcp"}]}"#;
    let provider = rule_provider(ProviderFormat::SingBoxJson);
    let resources = parse_provider(body, &[], &provider).unwrap();
    let mut config: ProxyConfig = serde_json::from_value(json!({"rules":["RULE-SET,domains/default,DIRECT","MATCH,REJECT"],"provider":{"sources":[provider]}})).unwrap();
    config
        .provider_resources
        .insert("domains".into(), resources);
    let engine = engine::Engine::new(&config).unwrap();
    for (domain, ip, transport, matched) in [
        ("exact.example", "203.0.113.1", "tcp", true),
        ("child.exact.example", "203.0.113.1", "tcp", false),
        ("suffix.example", "203.0.113.1", "tcp", true),
        ("deep.child.suffix.example", "203.0.113.1", "tcp", true),
        ("sub.example", "203.0.113.1", "tcp", false),
        ("child.sub.example", "203.0.113.1", "tcp", true),
        ("a-needle.example", "203.0.113.1", "tcp", true),
        ("unmatched.example", "192.0.2.1", "tcp", true),
        ("unmatched.example", "2001:db8::1", "tcp", true),
        ("exact.example", "192.0.2.1", "udp", false),
    ] {
        let flow: flow::FlowDescriptor = serde_json::from_value(json!({"id":0,"transport":transport,"destination":{"host":ip,"port":443},"domain":domain,"network":{"interface":null,"is_bound":null}})).unwrap();
        assert_eq!(
            engine.decide(&flow),
            if matched {
                engine::Route::Direct
            } else {
                engine::Route::Block
            },
            "{domain} {ip} {transport}"
        );
    }
}

#[test]
fn standalone_clash_update_switches_format_and_preserves_valid_cache() {
    let directory =
        std::env::temp_dir().join(format!("cage-clash-provider-{}", session::instance_id()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for body in [
            b"payload: ['+.example.com']".as_slice(),
            b"payload: ['192.0.2.0/24']".as_slice(),
            b"payload: ['UNKNOWN,example.com']".as_slice(),
            include_bytes!("../../../../config/subscription/tests/fixtures/srs/v2.srs").as_slice(),
            b"SRS\x02invalid".as_slice(),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            stream.read(&mut request).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len(),
            )
            .unwrap();
            stream.write_all(body).unwrap();
        }
    });
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let mut provider = rule_provider(ProviderFormat::ClashDomain);
    provider.url = format!("http://{address}/rules");
    provider.update_interval_hours = 0;
    let mut config: ProxyConfig =
        serde_json::from_value(json!({"rules":["MATCH,DIRECT"],"provider":{"sources":[provider]}}))
            .unwrap();
    let apply = |config: ProxyConfig, revision| {
        assert!(
            controller
                .handle(crate::Request {
                    protocol_version: crate::PROTOCOL_VERSION,
                    request_id: session::instance_id(),
                    action: Action::Apply {
                        config,
                        expected_revision: revision
                    },
                })
                .error
                .is_none()
        );
    };
    let update = || -> Snapshot {
        let snapshots: Vec<Snapshot> = serde_json::from_str(
            &controller
                .provider_request(Request::Update {
                    id: "domains".into(),
                })
                .unwrap(),
        )
        .unwrap();
        snapshots.into_iter().next().unwrap()
    };
    apply(config.clone(), 0);
    let first = update();
    assert!(first.error.is_none(), "{:?}", first.error);
    config.rules = vec![
        "RULE-SET,domains/default,DIRECT".into(),
        "MATCH,REJECT".into(),
    ];
    config.providers[0].format = ProviderFormat::ClashIpcidr;
    config.providers[0].name = "IP Rules".into();
    apply(config.clone(), 2);
    let second = update();
    assert!(second.error.is_none(), "{:?}", second.error);
    assert_eq!(second.resources.rule_sets[0].id.as_deref(), Some("default"));
    assert_eq!(
        second.resources.rule_sets[0].rules,
        ["IP-CIDR,192.0.2.0/24"]
    );
    config.providers[0].format = ProviderFormat::ClashClassical;
    apply(config.clone(), 4);
    let failed = update();
    assert!(failed.error.is_some());
    assert_eq!(failed.last_updated_at, second.last_updated_at);
    assert_eq!(
        failed.resources.rule_sets[0].rules,
        second.resources.rule_sets[0].rules
    );
    config.providers[0].format = ProviderFormat::SingBoxSrs;
    apply(config, 5);
    let binary = update();
    assert!(binary.error.is_none(), "{:?}", binary.error);
    assert_eq!(binary.resources.rule_sets[0].id.as_deref(), Some("default"));
    let corrupt = update();
    assert!(corrupt.error.is_some());
    assert_eq!(
        corrupt.resources.rule_sets[0].rules,
        binary.resources.rule_sets[0].rules
    );
    assert_eq!(corrupt.last_updated_at, binary.last_updated_at);
    server.join().unwrap();
    drop(controller);
    let restored = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    restored
        .state
        .lock()
        .unwrap()
        .saved
        .config
        .as_ref()
        .unwrap()
        .validate()
        .unwrap();
    drop(restored);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn platform_provider_updates_while_disabled_preserve_cache_and_path_on_invalid_content() {
    let directory =
        std::env::temp_dir().join(format!("cage-provider-proxy-{}", session::instance_id()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for body in [
            r#"{"ruleSets":[{"id":"web","name":"Web","rules":["DOMAIN,example.com"]}]}"#,
            "invalid",
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            for connect in [true, false] {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    assert_eq!(stream.read(&mut byte).unwrap(), 1);
                    request.push(byte[0]);
                }
                if connect {
                    assert!(
                        String::from_utf8(request)
                            .unwrap()
                            .starts_with("CONNECT not-resolvable.invalid:80 ")
                    );
                    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let config: ProxyConfig = serde_json::from_value(json!({"rules":["RULE-SET,a/web,DIRECT","MATCH,REJECT"],"provider":{"update":{"mode":"direct"}},"proxies":[{"name":"Update Proxy","type":"http","server":"127.0.0.1","port":port}],"platforms":{(std::env::consts::OS):{
            "provider":{"update":{"mode":"outbound","outbound":"Update Proxy"},"sources":[{"id":"a","name":"A","url":"http://not-resolvable.invalid/sub","updateIntervalHours":0}]}
        }}})).unwrap();
    assert!(
        controller
            .handle(crate::Request {
                protocol_version: crate::PROTOCOL_VERSION,
                request_id: session::instance_id(),
                action: Action::Apply {
                    config,
                    expected_revision: 0
                },
            })
            .error
            .is_none()
    );
    assert!(!controller.state.lock().unwrap().saved.enabled);
    let update = || -> Snapshot {
        serde_json::from_str::<Vec<Snapshot>>(
            &controller
                .provider_request(Request::Update { id: "a".into() })
                .unwrap(),
        )
        .unwrap()
        .remove(0)
    };
    let first = controller
        .provider_snapshots(controller.state.lock().unwrap().saved.config.as_ref())
        .remove(0);
    assert!(first.error.is_none(), "{:?}", first.error);
    assert_eq!(first.last_updated_via.as_deref(), Some("Update Proxy"));
    let failed = update();
    assert!(failed.error.is_some());
    assert_eq!(failed.last_updated_at, first.last_updated_at);
    assert_eq!(failed.last_updated_via, first.last_updated_via);
    assert_eq!(
        failed.resources.rule_sets[0].rules,
        first.resources.rule_sets[0].rules
    );
    server.join().unwrap();
    drop(controller);
    let restored = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    assert_eq!(
        restored.provider_snapshots(restored.state.lock().unwrap().saved.config.as_ref())[0]
            .last_updated_via
            .as_deref(),
        Some("Update Proxy")
    );
    drop(restored);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn providers_update_preserves_cache_on_failure_and_restores_after_restart() {
    let directory = std::env::temp_dir().join(format!("cage-provider-{}", session::instance_id()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let bundle = r#"{"ruleSets":[{"id":"web","name":"Web","rules":["DOMAIN-SUFFIX,remote.example"]}],"proxies":[{"id":"jp","name":"Japan","type":"socks5","server":"127.0.0.2","port":1080}]}"#;
        for body in [
            bundle,
            bundle,
            r#"{"ruleSets":[{"id":"extra","name":"Extra","rules":["DOMAIN,extra.example"]}]}"#,
            "invalid",
            r#"{"ruleSets":[],"proxies":[]}"#,
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).unwrap();
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
        }
    });
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let config: ProxyConfig = serde_json::from_value(json!({"rules":["RULE-SET,a/web,a/jp","RULE-SET,b/extra,a/jp","MATCH,DIRECT"],"provider":{"sources":[{"id":"a","name":"A","url":format!("http://{address}/sub"),"updateIntervalHours":0},{"id":"b","name":"B","url":format!("http://{address}/extra"),"updateIntervalHours":0},{"id":"unused","name":"Unused","url":"http://127.0.0.1:1/sub","updateIntervalHours":0}]}})).unwrap();
    let apply = |controller: &Controller, config: ProxyConfig, revision: u64| {
        controller.handle(crate::Request {
            protocol_version: crate::PROTOCOL_VERSION,
            request_id: session::instance_id(),
            action: Action::Apply {
                config,
                expected_revision: revision,
            },
        })
    };
    let mut invalid = config.clone();
    invalid.rules[0] = "RULE-SET,a/unknown,a/jp".into();
    let rejected = apply(&controller, invalid, 0);
    assert!(rejected.error.unwrap().contains("a/unknown"));
    assert_eq!(rejected.status.revision, 0);
    assert!(!directory.join("config.json").exists());
    assert!(!directory.join("providers/a.json").exists());

    let applied = apply(&controller, config.clone(), 0);
    assert!(applied.error.is_none(), "{:?}", applied.error);
    assert_eq!(applied.status.revision, 1);
    let first = controller.provider_snapshots(Some(&config));
    assert_eq!(first[1].resources.rule_sets[0].id.as_deref(), Some("extra"));
    assert!(first[2].last_attempt_at.is_none());
    assert!(first[0].error.is_none(), "{:?}", first[0]);
    assert_eq!(first[0].last_updated_via.as_deref(), Some("DIRECT"));
    assert_eq!(first[0].resources.proxies[0].id.as_deref(), Some("jp"));
    assert_eq!(
        first[0].node_ids.get("a/jp"),
        Some(&engine::providers::node_identity("a/jp"))
    );
    assert!(apply(&controller, config.clone(), 1).error.is_none());
    let failed: Vec<Snapshot> = serde_json::from_str(
        &controller
            .provider_request(Request::Update { id: "a".into() })
            .unwrap(),
    )
    .unwrap();
    assert!(failed[0].error.is_some());
    assert_eq!(failed[0].last_updated_at, first[0].last_updated_at);
    assert_eq!(failed[0].resources.proxies.len(), 1);
    let removed: Vec<Snapshot> = serde_json::from_str(
        &controller
            .provider_request(Request::Update { id: "a".into() })
            .unwrap(),
    )
    .unwrap();
    assert!(removed[0].error.is_some());
    assert_eq!(removed[0].resources.proxies.len(), 1);
    server.join().unwrap();
    let document = std::fs::read_to_string(directory.join("config.json")).unwrap();
    assert!(!document.contains("remote.example"));
    assert!(!document.contains("lastUpdatedAt"));
    assert!(directory.join("providers/a.json").exists());
    let mut local_only = config.clone();
    local_only.providers.clear();
    assert!(apply(&controller, local_only, 2).error.is_some());
    drop(controller);
    let restored = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let state = restored.state.lock().unwrap();
    let effective = state.saved.config.as_ref().unwrap().effective().unwrap();
    assert_eq!(effective.proxies[0].name, "a/jp");
    effective.validate().unwrap();
    drop(effective);
    drop(state);
    drop(restored);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn providers_parse_rules_only_without_importing_remote_routes() {
    let resources = parse(
        br#"{"ruleSets":[{"id":"web","name":"web","icon":"globe","rules":["DOMAIN,example.com"]}],"rules":["MATCH,REJECT"]}"#,
        &[],
    )
    .unwrap();
    assert!(resources.proxies.is_empty());
    assert_eq!(resources.rule_sets[0].id.as_deref(), Some("web"));
    assert_eq!(resources.rule_sets[0].icon.as_deref(), Some("globe"));
    assert!(parse(br#"{"proxies":[{"name":"broken","type":"socks5"}]}"#, &[]).is_err());
}

#[test]
fn providers_update_without_a_frontend_connection() {
    let directory =
        std::env::temp_dir().join(format!("cage-provider-auto-{}", session::instance_id()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = [0; 4096];
        stream.read(&mut input).unwrap();
        let body = r#"{"ruleSets":[{"id":"web","name":"web","rules":["DOMAIN,example.com"]}]}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });
    let config:ProxyConfig=serde_json::from_value(json!({"rules":["MATCH,DIRECT"],"provider":{"sources":[{"id":"a","name":"A","url":format!("http://{address}/rules"),"updateIntervalHours":1}]}})).unwrap();
    let storage = crate::Storage::in_directory(&directory);
    crate::save_state(
        &storage,
        &SavedState {
            revision: 0,
            enabled: false,
            config: Some(config),
        },
    )
    .unwrap();
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let state = controller.state.lock().unwrap();
        if state.saved.revision > 0 {
            assert_eq!(
                state.saved.config.as_ref().unwrap().provider_resources["a"]
                    .rule_sets
                    .len(),
                1
            );
            break;
        }
        drop(state);
        assert!(std::time::Instant::now() < deadline, "background auto-update did not finish");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let events = controller.handle(crate::Request {
        protocol_version: crate::PROTOCOL_VERSION,
        request_id: session::instance_id(),
        action: Action::Events {
            request: crate::events::Request::Read {
                query: crate::events::Query {
                    kind: Some(crate::events::Kind::ConfigChanged),
                    ..Default::default()
                },
            },
        },
    });
    let page: crate::events::Page = serde_json::from_str(&events.answer.unwrap()).unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].event.revision, Some(1));
    server.join().unwrap();
    drop(controller);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn phase1_etag_304_metadata_structured_error_and_discovery() {
    let directory =
        std::env::temp_dir().join(format!("cage-provider-p1-{}", session::instance_id()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let origin = format!("http://{address}");
    let origin_for_server = origin.clone();

    let server = std::thread::spawn(move || {
        // 1: /.well-known/cage-provider.json
        // 2: /api/v1/rule-sets catalog
        // 3: /api/v1/nodes -> 200 with structured provider/account + ETag "r1"
        // 4: /api/v1/nodes (If-None-Match: "r1") -> 304 with updated Subscription-Userinfo
        // 5: /api/v1/nodes (If-None-Match: "r1") -> 403 quota_exceeded with actionUrl
        // 6: invalid 200 body with a new ETag, 7: retry with the last accepted ETag.
        for step in 0..7 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            match step {
                0 => {
                    assert!(req.starts_with("GET /.well-known/cage-provider.json "));
                    let body = format!(
                        r#"{{"schemaVersion":1,"issuer":"{origin_for_server}","provider":{{"id":"acme","name":"Acme"}},"capabilities":{{"nodes":{{"endpoint":"{origin_for_server}/api/v1/nodes","formats":["cage"]}},"ruleSets":{{"endpoint":"{origin_for_server}/api/v1/rule-sets","publicCatalog":true}}}}}}"#
                    );
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                }
                1 => {
                    assert!(req.starts_with("GET /api/v1/rule-sets "));
                    let body = format!(
                        r#"{{"schemaVersion":1,"rev":2,"bundleUrl":"{origin_for_server}/api/v1/rule-sets/bundle","ruleSets":[{{"id":"streaming","name":"Streaming","visibility":"public","version":1,"ruleCount":1,"url":"{origin_for_server}/api/v1/rule-sets/streaming"}}]}}"#
                    );
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                }
                2 => {
                    assert!(req.starts_with("GET /api/v1/nodes "));
                    let body = r#"{"schemaVersion":1,"provider":{"id":"acme","name":"Acme Cloud","homepageUrl":"https://portal.acme.example","notices":[{"id":"n1","level":"info","title":"Notice","message":"Upgrade soon"}]},"account":{"status":"active","quotaBytes":1000,"usedBytes":100,"uploadBytes":40,"downloadBytes":60},"proxies":[{"id":"hk-1","name":"HK 01","country":"HK","multiplier":1.5,"type":"socks5","server":"127.0.0.2","port":1080}],"ruleSets":[{"id":"streaming","name":"Streaming","rules":["DOMAIN-SUFFIX,netflix.com"]}]}"#;
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"r1\"\r\nSubscription-Userinfo: upload=40; download=60; total=1000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                }
                3 => {
                    assert!(
                        req.to_lowercase().contains("if-none-match: \"r1\"\r\n"),
                        "{req}"
                    );
                    write!(
                        stream,
                        "HTTP/1.1 304 Not Modified\r\nETag: \"r1\"\r\nSubscription-Userinfo: upload=120; download=280; total=1000\r\nConnection: close\r\n\r\n"
                    )
                    .unwrap();
                }
                4 => {
                    let body = r#"{"error":{"code":"quota_exceeded","message":"Traffic quota reached","actionUrl":"https://portal.acme.example/billing"}}"#;
                    write!(
                        stream,
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nSubscription-Userinfo: upload=400; download=600; total=1000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                }
                5 => {
                    let body = r#"{"proxies":[{"kind":"invalid"}]}"#;
                    write!(stream, "HTTP/1.1 200 OK\r\nETag: \"r2\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
                6 => {
                    assert!(req.to_lowercase().contains("if-none-match: \"r1\"\r\n"), "{req}");
                    write!(stream, "HTTP/1.1 304 Not Modified\r\nETag: \"r1\"\r\nSubscription-Userinfo: upload=500\r\nConnection: close\r\n\r\n").unwrap();
                }
                _ => unreachable!(),
            }
        }
    });

    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();

    // Step 1: Discover provider & catalog even before any config exists
    let discovered: DiscoveryResult = serde_json::from_str(
        &controller
            .provider_request(Request::Discover {
                target: address.to_string(),
                authorization: None,
            })
            .unwrap(),
    )
    .unwrap();
    assert_eq!(discovered.discovery.provider.id.as_deref(), Some("acme"));
    let catalog = discovered.rule_set_catalog.expect("catalog loaded");
    assert_eq!(catalog.rule_sets.len(), 1);
    assert_eq!(catalog.rule_sets[0].id, "streaming");

    // Step 2: Apply config with provider source -> triggers initial fetch
    let config: ProxyConfig = serde_json::from_value(json!({
        "rules": ["RULE-SET,acme/streaming,acme/hk-1", "MATCH,DIRECT"],
        "provider": {
            "sources": [{
                "id": "acme",
                "name": "Acme",
                "url": format!("{origin}/api/v1/nodes"),
                "updateIntervalHours": 0
            }]
        }
    }))
    .unwrap();
    let applied = controller.handle(crate::Request {
        protocol_version: crate::PROTOCOL_VERSION,
        request_id: session::instance_id(),
        action: Action::Apply {
            config,
            expected_revision: 0,
        },
    });
    assert!(applied.error.is_none(), "{:?}", applied.error);
    assert_eq!(applied.status.revision, 1);
    let snap1 = controller
        .provider_snapshots(controller.state.lock().unwrap().saved.config.as_ref())
        .remove(0);
    assert_eq!(snap1.etag.as_deref(), Some("\"r1\""));
    let meta1 = snap1.meta.as_ref().expect("meta persisted");
    assert_eq!(meta1.provider.as_ref().unwrap().notices.len(), 1);
    assert_eq!(meta1.account.as_ref().unwrap().used_bytes, Some(100));

    // Step 3: Conditional refresh -> 304 Not Modified updates userinfo without bumping config revision
    let snap2: Snapshot = serde_json::from_str::<Vec<Snapshot>>(
        &controller
            .provider_request(Request::Update { id: "acme".into() })
            .unwrap(),
    )
    .unwrap()
    .remove(0);
    assert!(snap2.error.is_none(), "{:?}", snap2.error);
    assert_eq!(controller.state.lock().unwrap().saved.revision, 1);
    let ui2 = snap2.meta.as_ref().unwrap().userinfo.unwrap();
    assert_eq!(ui2.upload, Some(120));
    assert_eq!(ui2.download, Some(280));
    assert_eq!(snap2.meta.as_ref().unwrap().account.as_ref().unwrap().used_bytes, Some(400));

    // Step 4: Structured 403 error sets error_code, error_action_url, stop_auto_refresh, keeps resources
    let snap3: Snapshot = serde_json::from_str::<Vec<Snapshot>>(
        &controller
            .provider_request(Request::Update { id: "acme".into() })
            .unwrap(),
    )
    .unwrap()
    .remove(0);
    assert_eq!(snap3.error_code.as_deref(), Some("quota_exceeded"));
    assert_eq!(
        snap3.error_action_url.as_deref(),
        Some("https://portal.acme.example/billing")
    );
    assert!(snap3.stop_auto_refresh);
    assert_eq!(snap3.resources.proxies.len(), 1);
    assert_eq!(snap3.meta.as_ref().unwrap().userinfo.unwrap().download, Some(600));
    let update = || -> Snapshot {
        serde_json::from_str::<Vec<Snapshot>>(
            &controller.provider_request(Request::Update { id: "acme".into() }).unwrap(),
        ).unwrap().remove(0)
    };
    let invalid = update();
    assert!(invalid.error.is_some());
    assert_eq!(invalid.etag.as_deref(), Some("\"r1\""));
    assert_eq!(invalid.resources.proxies.len(), 1);
    let retried = update();
    assert!(retried.error.is_none());
    assert_eq!(retried.meta.unwrap().account.unwrap().used_bytes, Some(1000));
    assert_eq!(controller.state.lock().unwrap().saved.revision, 1);

    server.join().unwrap();
    drop(controller);
    std::fs::remove_dir_all(directory).unwrap();
}
