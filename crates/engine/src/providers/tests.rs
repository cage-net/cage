use super::*;
use crate::ProxyConfig;
use serde_json::json;

fn update_config(update: serde_json::Value, proxy_port: u16) -> ProxyConfig {
    crate::fixtures::parse(json!({"rules":["MATCH,DIRECT"],"provider":{"update":update},"proxies":[{"id":"node-id","name":"Update Node","type":"http","server":"127.0.0.1","port":proxy_port}],"groups":[{"name":"provider-update-test","source":{"type":"all"},"selected":"Update Node","type":"select"}]})).unwrap()
}

fn update_provider(url: String) -> Provider {
    serde_json::from_value(json!({"id":"rules", "name":"Rules", "url":url})).unwrap()
}

fn http_request(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).unwrap(), 1);
        data.push(byte[0]);
    }
    String::from_utf8(data).unwrap()
}

#[test]
fn update_settings_validate_and_resolve_resource_references() {
    let mut config = update_config(json!({"mode":"outbound","outbound":"node-id"}), 1080);
    config.validate().unwrap();
    let mut remote = self::config();
    remote.provider_update = Some(ProviderUpdate::Outbound {
        outbound: "a/jp".into(),
    });
    remote.validate().unwrap();
    remote.rules = vec!["MATCH,DIRECT".into()];
    remote.provider_resources.clear();
    assert!(remote.validate().unwrap_err().contains("a/jp"));
    assert_eq!(
        config
            .effective()
            .unwrap()
            .provider_update
            .as_ref()
            .unwrap()
            .outbound(),
        Some("Update Node")
    );
    for invalid in [
        json!({"mode":"direct","outbound":"Update Node"}),
        json!({"mode":"outbound"}),
        json!({"mode":"outbound","outbound":"DIRECT"}),
        json!({"mode":"other"}),
    ] {
        assert!(
            serde_json::from_value::<ProviderUpdate>(invalid.clone()).is_err()
                || update_config(invalid, 1080).validate().is_err()
        );
    }
    config.providers = vec![update_provider("https://example.com".into())];
    config.providers[0].provider_update = Some(ProviderUpdate::Outbound {
        outbound: "missing".into(),
    });
    assert!(config.validate().is_err());
    config.providers[0].provider_update = Some(ProviderUpdate::Direct {});
    config.validate().unwrap();
}

#[tokio::test]
async fn update_uses_proxy_group_preserves_domain_and_pins_redirect_path() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for (host, response) in [
            (
                "unresolvable.invalid:80",
                "HTTP/1.1 302 Found\r\nLocation: http://second.invalid/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                "second.invalid:80",
                "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload",
            ),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let connect = http_request(&mut stream);
            assert!(
                connect.starts_with(&format!("CONNECT {host} ")),
                "{connect}"
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            let request = http_request(&mut stream);
            assert!(request.starts_with("GET "));
            if host.starts_with("second") {
                assert!(!request.to_lowercase().contains("authorization:"));
            } else {
                assert!(
                    request
                        .to_lowercase()
                        .contains("authorization: bearer test")
                );
            }
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    let config = update_config(
        json!({"mode":"outbound","outbound":"provider-update-test"}),
        port,
    );
    let mut provider = update_provider("http://unresolvable.invalid/first".into());
    provider.authorization = Some("Bearer test".into());
    let (body, _, via) = fetch(&provider, &config).await.unwrap();
    assert_eq!(body, b"payload");
    assert_eq!(via, "provider-update-test");
    server.join().unwrap();
}

#[tokio::test]
async fn direct_first_retries_network_failure_and_source_override_wins() {
    use std::io::Write;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        assert!(http_request(&mut stream).starts_with("CONNECT "));
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        http_request(&mut stream);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });
    let config = update_config(json!({"mode":"direct-first","outbound":"node-id"}), port);
    let mut provider = update_provider(format!("http://{address}/rules"));
    let (body, _, via) = fetch(&provider, &config).await.unwrap();
    assert_eq!(body, b"ok");
    assert_eq!(via, "Update Node");
    server.join().unwrap();
    provider.provider_update = Some(ProviderUpdate::Direct {});
    assert!(
        fetch(&provider, &config)
            .await
            .unwrap_err()
            .contains("Unable to connect to provider")
    );
    provider.provider_update = Some(ProviderUpdate::Outbound {
        outbound: "node-id".into(),
    });
    let empty = update_config(json!({"mode":"direct"}), port);
    assert!(
        fetch(&provider, &empty)
            .await
            .unwrap_err()
            .contains("Unable to connect to provider")
    );
}

#[tokio::test]
async fn direct_first_does_not_retry_http_errors_and_direct_override_succeeds() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let config = update_config(
        json!({"mode":"direct-first","outbound":"Update Node"}),
        proxy.local_addr().unwrap().port(),
    );
    let server = std::thread::spawn(move || {
        for response in [
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".as_slice(),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            http_request(&mut stream);
            stream.write_all(response).unwrap();
        }
    });
    let mut provider = update_provider(format!("http://{address}/rules"));
    assert!(fetch(&provider, &config).await.unwrap_err().contains("401"));
    let mut proxy_only = config.clone();
    proxy_only.provider_update = Some(ProviderUpdate::Outbound {
        outbound: "Update Node".into(),
    });
    provider.provider_update = Some(ProviderUpdate::Direct {});
    assert_eq!(fetch(&provider, &proxy_only).await.unwrap().2, "DIRECT");
    assert_eq!(
        proxy.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    server.join().unwrap();
}

#[tokio::test]
async fn specified_outbound_never_falls_back_to_accessible_direct_target() {
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let config = update_config(json!({"mode":"outbound","outbound":"Update Node"}), port);
    let provider = update_provider(format!("http://{}/rules", target.local_addr().unwrap()));
    assert!(fetch(&provider, &config).await.is_err());
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn empty_group_reports_unavailable_and_direct_first_preserves_both_errors() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    let mut config = update_config(
        json!({"mode":"direct-first","outbound":"provider-update-test"}),
        1080,
    );
    config.proxies.clear();
    config.proxy_groups[0].selected = None;
    let provider = update_provider(format!("http://{address}/rules"));
    let error = fetch(&provider, &config).await.unwrap_err();
    assert!(
        error.contains("Direct: Unable to connect to provider"),
        "{error}"
    );
    assert!(
        error.contains("Outbound: No available nodes in selected update outbound"),
        "{error}"
    );
}
#[tokio::test]
async fn provider_headers_follow_same_origin_redirects_without_leaking_authorization() {
    use std::io::{Read, Write};
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let first_address = first.local_addr().unwrap();
    let second_address = second.local_addr().unwrap();
    fn headers(stream: &mut std::net::TcpStream) -> String {
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut input = Vec::new();
        while !input.windows(4).any(|w| w == b"\r\n\r\n") {
            let mut bytes = [0; 1024];
            let count = stream.read(&mut bytes).unwrap();
            assert!(count > 0);
            input.extend_from_slice(&bytes[..count]);
        }
        String::from_utf8(input).unwrap().to_lowercase()
    }
    let same_origin = std::thread::spawn(move || {
        for location in ["/same".to_owned(), format!("http://{second_address}/final")] {
            let (mut stream, _) = first.accept().unwrap();
            let request = headers(&mut stream);
            assert!(request.contains("user-agent: custom-client/1.0\r\n"));
            assert!(request.contains("authorization: bearer example-test-token\r\n"));
            write!(stream,"HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        }
    });
    let cross_origin = std::thread::spawn(move || {
        let (mut stream, _) = second.accept().unwrap();
        let request = headers(&mut stream);
        assert!(request.contains("user-agent: custom-client/1.0\r\n"));
        assert!(!request.contains("authorization:"));
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
        .unwrap();
    });
    let mut provider:Provider=serde_json::from_value(json!({"id":"a","name":"A","url":format!("http://{first_address}/start"),"userAgent":"Custom-Client/1.0","authorization":"Bearer example-test-token"})).unwrap();
    let (body, _) = download(&provider, outbound::Exit::default())
        .await
        .unwrap();
    assert_eq!(body, b"{}");
    same_origin.join().unwrap();
    cross_origin.join().unwrap();
    provider.authorization = Some("Bearer bad\r\nInjected: value".into());
    assert!(provider.validate().is_err());
}
fn config() -> ProxyConfig {
    let mut config:ProxyConfig=crate::fixtures::parse(json!({"ruleSets":[{"id":"web","name":"Web","rules":["DOMAIN-SUFFIX,local.example"]}],"rules":["AND,((RULE-SET,web),(NOT,((RULE-SET,a/web)))),Dev","RULE-SET,a/web,a/jp","MATCH,DIRECT"],"provider":{"sources":[{"id":"a","name":"A","url":"https://a.example/sub","updateIntervalHours":0}]},"proxies":[{"id":"jp","name":"Japan","type":"socks5","server":"127.0.0.1","port":1080}],"groups":[{"name":"Dev","type":"select","source":{"type":"manual","members":["jp","a/jp"]},"selected":"a/jp"}]})).unwrap();
    config.provider_resources.insert("a".into(),serde_json::from_value(json!({"ruleSets":[{"id":"web","name":"Web","rules":["RULE-SET,leaf"]},{"id":"leaf","name":"leaf","rules":["DOMAIN-SUFFIX,remote.example"]}],"proxies":[{"id":"jp","name":"Japan","type":"socks5","server":"127.0.0.2","port":1080}]})).unwrap());
    config
}
#[test]
fn providers_compose_same_names_and_nested_references_without_exporting_cache() {
    let config = config();
    let serialized = serde_json::to_value(&config).unwrap();
    assert!(!serialized.to_string().contains("remote.example"));
    let effective = config.effective().unwrap();
    assert_eq!(
        effective
            .proxies
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["Japan", "a/jp"]
    );
    assert_eq!(effective.proxy_groups[0].selected.as_deref(), Some("a/jp"));
    assert!(effective.rules[0].text().unwrap().contains("RULE-SET,Web"));
    assert_eq!(effective.rule_sets[1].rules, ["RULE-SET,a/leaf"]);
    effective.validate().unwrap();
    assert_eq!(
        config.rules[0],
        "AND,((RULE-SET,web),(NOT,((RULE-SET,a/web)))),Dev"
    );
}
#[test]
fn classifier_resolves_local_and_remote_rule_sets_in_mixed_conditions() {
    let mut config = config();
    config.classifier = serde_json::from_value(json!([{
        "when":{"type":"and","conditions":[
            "RULE-SET,a/web",
            {"type":"not","condition":{"type":"rule.set","value":["web"]}}
        ]},
        "set":{"source":"remote"}
    }]))
    .unwrap();

    let engine = crate::Engine::new(&config).unwrap();
    let mut flow = serde_json::from_value(json!({
        "id":1,"transport":"tcp","destination":{"host":"remote.example","port":443},
        "domain":"remote.example","network":{}
    }))
    .unwrap();
    assert_eq!(
        engine.decide_with_metadata(&mut flow).0,
        crate::Route::Proxy(1)
    );
    assert_eq!(
        flow.tags.get("source"),
        Some(&flow::TagValue::String("remote".into()))
    );

    config.provider_resources.clear();
    assert_eq!(config.missing_provider().as_deref(), Some("a"));
}

#[test]
fn providers_do_not_fall_back_to_other_sources_or_overwrite_local_resources() {
    let mut config = config();
    config.rules = vec!["RULE-SET,leaf,DIRECT".into()];
    assert!(config.effective().unwrap_err().contains("leaf"));
    config.rules = vec!["RULE-SET,a/web,a/jp".into()];
    config.provider_resources.clear();
    assert!(config.effective().is_err());
}
#[test]
fn providers_filter_by_source_and_display_name_and_survive_platform_merge() {
    let mut config = config();
    config.proxy_groups=serde_json::from_value(json!([{"name":"Dev","source":{"type":"filter","providers":["a"],"name":"Japan"},"selected":"a/jp","type":"select"}])).unwrap();
    config
        .platforms
        .insert(std::env::consts::OS.into(), json!({"egress":{"dscp":8}}));
    let effective = config.effective().unwrap();
    assert_eq!(
        effective.proxy_groups[0]
            .members(&effective.proxies)
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["a/jp"]
    );
    assert_eq!(effective.proxy_groups[0].selected.as_deref(), Some("a/jp"));
    effective.validate().unwrap();
}
#[test]
fn providers_validate_ids_and_preserve_regex_and_disabled_text() {
    let mut config = config();
    config.rules = vec![
        "PROCESS-PATH-REGEX,^/tmp/RULE-SET/web$,a/jp".into(),
        "# disabled: INVALID,x,y".into(),
        "IP-CIDR,192.0.2.0/24,a/jp,no-resolve".into(),
    ];
    let effective = config.effective().unwrap();
    assert_eq!(effective.rules, config.rules);
    config.providers[0].id = "../bad".into();
    assert!(config.effective().is_err());
}

#[test]
fn named_script_references_preserve_provider_scope() {
    let mut config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"scripts":[{"id":"check","name":"Local Check","code":"function match() { return false; }"}],"rules":["rule.set,office/conditions,REJECT","script.ref,check,DIRECT"],"provider":{"sources":[{"id":"office","name":"Office","url":"https://example.com/config"}]}})).unwrap();
    config.provider_resources.insert("office".into(), serde_json::from_value(serde_json::json!({
        "ruleSets": [{"name":"conditions", "rules":["NOT,((script.ref,check))"]}],
        "scripts": [{"id":"check", "name":"Remote Check", "code":"function match() { return false; }"}]
    })).unwrap());
    let effective = config.effective().unwrap();
    assert_eq!(
        effective.rule_sets[0].rules,
        ["NOT,((script.ref,office/check))"]
    );
    assert_eq!(effective.scripts[1].name, "office/check");
    assert_eq!(effective.rules[1], "script.ref,Local Check,DIRECT");
    #[cfg(feature = "script")]
    assert!(effective.policy().is_ok());
    #[cfg(not(feature = "script"))]
    assert!(
        effective
            .policy()
            .unwrap_err()
            .contains(&crate::feature_disabled("script"))
    );
}

#[tokio::test]
async fn backup_refresh_url_has_its_own_validator_and_strips_cross_origin_auth() {
    use std::io::Write;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = closed.local_addr().unwrap();
    drop(closed);

    let backup = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let backup_addr = backup.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s1, _) = backup.accept().unwrap();
        let req1 = http_request(&mut s1).to_lowercase();
        assert!(!req1.contains("if-none-match:"), "{req1}");
        assert!(!req1.contains("authorization:"), "{req1}");
        s1.write_all(
            b"HTTP/1.1 200 OK\r\nETag: \"backup-v1\"\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbackup",
        )
        .unwrap();
    });

    let config = update_config(json!({"mode":"direct"}), 1080);
    let mut provider = update_provider(format!("http://{dead_addr}/api/v1/nodes"));
    provider.authorization = Some("Bearer secret-token".into());
    let outcome = fetch_conditional(
        &provider,
        &config,
        Some("\"v1\""),
        &[format!("http://{backup_addr}/api/v1/nodes")],
    )
    .await
    .unwrap();
    match outcome {
        FetchOutcome::Modified { body, headers, via } => {
            assert_eq!(via, "DIRECT");
            assert_eq!(body, b"backup");
            assert!(!headers.iter().any(|(key, _)| key.eq_ignore_ascii_case("etag")));
        }
        other => panic!("expected Modified, got {other:?}"),
    }
    server.join().unwrap();
}
