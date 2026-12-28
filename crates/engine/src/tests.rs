#[test]
fn resource_icon_ids_round_trip_through_engine_config() {
    let input = config(
        r#"{"ruleSets":[{"name":"Streaming","rules":["DOMAIN-SUFFIX,example.com"],"icon":"film"},{"name":"Default","rules":["DOMAIN-SUFFIX,example.net"]}],"groups":[{"name":"Work","source":{"type":"manual","members":[]},"icon":"briefcase-business","type":"select"},{"name":"Default","source":{"type":"all"},"type":"select"}]}"#,
    );
    let saved = serde_json::to_value(&input).unwrap();
    assert_eq!(saved["groups"][0]["icon"], "briefcase-business");
    assert_eq!(saved["ruleSets"][0]["icon"], "film");
    assert!(saved["groups"][1].get("icon").is_none());
    assert!(saved["ruleSets"][1].get("icon").is_none());
    let restored: ProxyConfig = crate::fixtures::parse(saved).unwrap();
    assert_eq!(
        restored.proxy_groups[0].icon.as_deref(),
        Some("briefcase-business")
    );
    assert_eq!(restored.rule_sets[0].icon.as_deref(), Some("film"));
}

#[test]
fn classifier_reuses_rulesets_matches_before_routing_and_resets_each_decision() {
    let cfg = config(
        r#"{"ruleSets":[{"name":"github","rules":["DOMAIN-SUFFIX,github.com"]}],"rules":["TAG,category=\"development\",REJECT","RULE-SET,github,PASS","MATCH,DIRECT"],"classifiers":[{"when":{"type":"rule.set","value":"github"},"set":{"service":"github","category":"code"}},{"when":{"type":"and","conditions":["RULE-SET,github",{"type":"dst.port","value":[443,444]}]},"set":{"encrypted-port":true}},{"when":"AND,((RULE-SET,github),(TAG,encrypted-port))","set":{"category":"development"}}]}"#,
    );
    let engine = super::Engine::new(&cfg).unwrap();
    let mut connection = flow("github.com");
    assert_eq!(
        engine.decide_with_metadata(&mut connection).0,
        super::Route::Block
    );
    assert_eq!(
        connection.tags.get("service"),
        Some(&flow::TagValue::String("github".into()))
    );
    assert_eq!(
        connection.tags.get("category"),
        Some(&flow::TagValue::String("development".into()))
    );
    connection.destination.port = 80;
    assert_eq!(
        engine.decide_with_metadata(&mut connection).0,
        super::Route::Pass
    );
    assert_eq!(
        connection.tags.get("category"),
        Some(&flow::TagValue::String("code".into()))
    );
    connection.domain = Some("example.com".into());
    connection.destination.host = "example.com".into();
    assert_eq!(
        engine.decide_with_metadata(&mut connection).0,
        super::Route::Direct
    );
    assert!(connection.tags.is_empty());
}

#[test]
fn tags_survive_final_decision_and_protocol_candidates_are_isolated() {
    let cfg = config(
        r#"{"rules":["TAG,ssh,REJECT","MATCH,PASS"],"classifiers":[{"when":"PROTOCOL,SSH","set":{"ssh":true}}]}"#,
    );
    let engine = super::Engine::new(&cfg).unwrap();
    let mut flow = flow("192.0.2.190");
    assert!(engine.depends_on_protocol(&flow));
    flow.protocol = Some(flow::AppProtocol::Ssh);
    assert_eq!(
        engine.decide_with_metadata(&mut flow).0,
        super::Route::Block
    );
    assert_eq!(flow.tags.get("ssh"), Some(&flow::TagValue::Bool(true)));
    flow.protocol = Some(flow::AppProtocol::Http);
    assert_eq!(engine.decide_with_metadata(&mut flow).0, super::Route::Pass);
    assert!(flow.tags.is_empty());
}

#[test]
fn classifier_validates_dimensions_and_preserves_unknown_under_negation() {
    let cfg = config(
        r#"{"rules":["TAG,app=\"chrome\",DIRECT"],"classifiers":[{"when":"MATCH","set":{"app":true}}]}"#,
    );
    let err = cfg.validate().unwrap_err();
    assert!(
        err.contains("app") && err.to_ascii_lowercase().contains("type"),
        "{err}"
    );
    let cfg = config(r#"{"ruleSets":[{"name":"set","rules":["NOT,((TAG,app))"]}]}"#);
    assert!(
        cfg.validate()
            .unwrap_err()
            .contains("Rule set conditions cannot read classification tags")
    );
    let cfg = config(r#"{"rules":["MATCH,TAG:app"]}"#);
    assert!(cfg.validate().unwrap_err().contains("Unknown outbound: TAG:app"));
    let cfg = config(
        r#"{"rules":["TAG,browser,DIRECT","TAG,other,REJECT"],"classifiers":[{"when":"PROCESS-NAME,chrome","set":{"browser":true}},{"when":{"type":"not","condition":"PROCESS-NAME,chrome"},"set":{"other":true}}]}"#,
    );
    let engine = super::Engine::new(&cfg).unwrap();
    assert!(engine.validate_packet_rules().is_ok());
    assert!(engine.netfilter_process_rules().unwrap().is_empty());
    let mut connection = flow("example.com");
    assert_eq!(
        engine.decide_with_metadata(&mut connection).0,
        super::Route::Direct
    );
    assert!(connection.tags.is_empty());
}

#[test]
fn dns_hijack_precedes_connection_rules_and_validates_outbounds() {
    let mut config = config(
        r#"{"dns":{"hijack":["udp:53","tcp:53"],"upstreams":[{"name":"dns","type":"udp","server":"127.0.0.1"}]},"rules":["MATCH,REJECT"]}"#,
    );
    let engine = super::Engine::new(&config).unwrap();
    let mut flow = flow("192.0.2.53");
    flow.destination.port = 53;
    for transport in [flow::Transport::Tcp, flow::Transport::Udp] {
        flow.transport = transport;
        assert_eq!(
            engine.decide_with_rule(&flow),
            (super::Route::Direct, Some("DNS"))
        );
    }
    flow.destination.port = 443;
    assert_eq!(engine.decide(&flow), super::Route::Block);
    config.dns.as_mut().unwrap().upstream[0].outbound = Some("missing".into());
    assert!(config.validate().unwrap_err().contains("DNS outbound"));
    config.dns = None;
    assert!(serde_json::to_value(&config).unwrap().get("dns").is_none());
}
#[test]
fn node_dnssec_is_opt_in_and_requires_an_authenticated_backend() {
    let mut config = config(
        r#"{"dns":{"upstreams":[{"name":"plain","type":"system"},{"name":"secure","type":"dot","server":"192.0.2.53"}]},"proxies":[{"name":"node","type":"socks5","server":"node.example.com","port":1080,"dns":{"upstream":"plain","dnssec":false}}]}"#,
    );
    config.validate().unwrap();
    config.outbounds().unwrap();

    let policy = config.proxies[0].dns.as_mut().unwrap();
    policy.dnssec = true;
    assert!(config.outbounds().is_err());

    let policy = config.proxies[0].dns.as_mut().unwrap();
    policy.upstream = Some("secure".into());
    config.validate().unwrap();
    config.outbounds().unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(
        saved["proxies"][0]["dns"],
        serde_json::json!({"upstream": "secure", "dnssec": true})
    );

    let mut old_field = saved;
    old_field["proxies"][0]["dns"] =
        serde_json::json!({"upstream": "secure", "requireDnssec": true});
    assert!(crate::fixtures::parse(old_field).is_err());
    assert!(crate::share_proxy_uri(&config.proxies[0]).error.is_some());

    config.dns.as_mut().unwrap().upstream[1].outbound = Some("node".into());
    assert!(config.outbounds().is_err());
}

#[tokio::test]
async fn node_dnssec_failure_does_not_fall_back_to_system_resolution() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"dns":{"timeoutMs":1000,"upstreams":[{"name":"secure","type":"dot","server":"127.0.0.1","port":resolver.local_addr().unwrap().port()}]},"proxies":[{"name":"node","type":"socks5","server":"localhost","port":proxy.local_addr().unwrap().port(),"dns":{"upstream":"secure","dnssec":true}}]}))
    .unwrap();
    let resolver_task = tokio::spawn(async move {
        while let Ok((stream, _)) = resolver.accept().await {
            drop(stream);
        }
    });
    let target = outbound::Target {
        host: "192.0.2.5".into(),
        port: 443,
    };
    let exit = outbound::Exit::default();

    let strict = config.proxy_outbound("node").unwrap();
    tokio::select! {
        result = strict.connect_tcp(&target, exit) => assert!(result.is_err()),
        accepted = proxy.accept() => panic!("strict lookup fell back to localhost: {:?}", accepted.err()),
    }

    config.proxies[0].dns.as_mut().unwrap().dnssec = false;
    let ordinary = config.proxy_outbound("node").unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[4..8], &[192, 0, 2, 5]);
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 1, 1])
            .await
            .unwrap();
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        ordinary.connect_tcp(&target, exit),
    )
    .await
    .unwrap()
    .unwrap();
    handle.await.unwrap();
    resolver_task.abort();
}

#[test]
fn system_dns_backend_validates_without_server_or_proxy() {
    let config =
        config(r#"{"dns":{"hijack":["udp:53"],"upstreams":[{"name":"local","type":"system"}]}}"#);
    config.validate().unwrap();
    let engine = super::Engine::new(&config).unwrap();
    let mut flow = flow("192.0.2.53");
    flow.destination.port = 53;
    flow.transport = flow::Transport::Udp;
    assert_eq!(
        engine.decide_with_rule(&flow),
        (super::Route::Direct, Some("DNS"))
    );
    let json = serde_json::to_value(&config).unwrap();
    assert_eq!(
        json["dns"]["upstreams"][0],
        serde_json::json!({"name":"local","type":"system"})
    );
}
#[test]
fn transparent_inbound_configuration_and_rules() {
    let config = config(
        r#"{"rules":["INBOUND-PROTO,TRANSPARENT,DIRECT"],"inbounds":[{"name":"linux","type":"transparent","listen":"0.0.0.0:12345","bypassMark":255}]}"#,
    );
    assert!(config.validate().is_ok());
    assert_eq!(config.inbounds[0].bypass_mark, Some(255));
    let mut descriptor = flow("example.com");
    descriptor.inbound = Some(flow::InboundContext {
        user_id: None,
        name: "linux".into(),
        proto: flow::InboundProtocol::Transparent,
        port: 12345,
    });
    assert_eq!(
        Engine::new(&config).unwrap().decide(&descriptor),
        Route::Direct
    );
    let mut invalid = config.clone();
    invalid.inbounds[0].bypass_mark = Some(0);
    assert!(invalid.validate().is_err());
    invalid.inbounds[0].kind = super::InboundKind::Mixed;
    invalid.inbounds[0].bypass_mark = Some(255);
    assert!(invalid.validate().is_err());
    invalid.inbounds[0].bypass_mark = None;
    assert!(invalid.validate().is_ok());
}

#[test]
fn optimistic_connect_inbound_configuration_and_validation() {
    let config = config(
        r#"{"inbounds":[{"name":"local","type":"mixed","listen":"127.0.0.1:1080","optimisticConnect":true},{"name":"s5","type":"socks5","listen":"127.0.0.1:1081","optimisticConnect":false}]}"#,
    );
    assert!(config.validate().is_ok());
    assert_eq!(config.inbounds[0].optimistic_connect, Some(true));
    assert_eq!(config.inbounds[1].optimistic_connect, Some(false));
    let encoded = serde_json::to_value(&config).unwrap();
    assert_eq!(encoded["inbounds"][0]["optimisticConnect"], true);
    assert_eq!(encoded["inbounds"][1]["optimisticConnect"], false);

    let default_cfg =
        config_from_json(serde_json::json!({"inbounds":[{"name":"local","type":"mixed","listen":"127.0.0.1:1080"}]}));
    assert_eq!(default_cfg.inbounds[0].optimistic_connect, None);
    assert!(serde_json::to_value(&default_cfg).unwrap()["inbounds"][0]
        .get("optimisticConnect")
        .is_none());

    let mut invalid = default_cfg;
    invalid.inbounds[0].kind = super::InboundKind::Transparent;
    invalid.inbounds[0].bypass_mark = Some(255);
    invalid.inbounds[0].optimistic_connect = Some(true);
    assert!(invalid.validate().is_err());
}

fn config_from_json(value: serde_json::Value) -> ProxyConfig {
    let parsed: ProxyConfig = serde_json::from_value(value).unwrap();
    parsed.validate().unwrap();
    parsed
}
use super::*;
use flow::{AppProtocol, DomainSource, FlowDescriptor};

#[test]
fn bypass_dscp_defaults_and_validates_range() {
    let config: ProxyConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(config.bypass_dscp, 0);
    assert!(serde_json::to_value(&config).unwrap()["egress"]["dscp"].is_null());
    for value in [0, 7, 63, 64, 255] {
        let parsed =
            serde_json::from_value::<ProxyConfig>(serde_json::json!({"egress":{"dscp":value}}));
        assert_eq!(
            parsed.is_ok_and(|config| config.validate().is_ok()),
            value <= 63
        );
    }
    for value in [
        serde_json::json!(-1),
        serde_json::json!(256),
        serde_json::json!(1.5),
        serde_json::json!(null),
    ] {
        assert!(crate::fixtures::parse(serde_json::json!({"egress":{"dscp":value}})).is_err());
    }
}

#[test]
fn dialer_resolves_forward_references_and_preserves_config() {
    let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"rules":["MATCH,exit"],"proxies":[{"name":"exit","type":"socks5","server":"exit.test","port":1080,"dialer":"ENTRY"},{"name":"entry","type":"socks5","server":"entry.test","port":1080,"dialer":"direct"}]}))
    .unwrap();
    config.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&config).unwrap()["proxies"][0]["dialer"],
        "ENTRY"
    );
}

#[test]
fn dialer_rejects_invalid_dependencies() {
    for dialer in ["missing", "PASS", "REJECT", "", "a", " A "] {
        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies": [
            {"name":"a", "type":"socks5", "server":"localhost", "port":1080, "dialer":dialer}
        ]}))
        .unwrap();
        assert!(config.validate().is_err(), "{dialer}");
    }
    let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies": [
        {"name":"a", "type":"socks5", "server":"localhost", "port":1080, "dialer":"b"},
        {"name":"b", "type":"socks5", "server":"localhost", "port":1080, "dialer":"c"},
        {"name":"c", "type":"socks5", "server":"localhost", "port":1080, "dialer":"A"}
    ]}))
    .unwrap();
    assert!(config.validate().unwrap_err().contains("a → b → c → a"));
}

#[test]
fn outbound_indices_list_proxies_before_endpoints() {
    let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"rules":["MATCH,wired"],"proxies":[{"name":"hk","type":"socks5","server":"hk.test","port":1080,"dialer":"wired"}],"endpoints":[{"name":"wired","type":"interface","interface":"en7"}]}))
    .unwrap();
    config.validate().unwrap();
    let engine = Engine::new(&config).unwrap();
    // Interface endpoints connect to targets by IP just like direct, and are not counted as proxies.
    assert_eq!(engine.decide(&flow("example.com")), Route::Proxy(1));
    assert_eq!(engine.proxy_name(1), Some("wired"));
    assert!(engine.proxy_is_direct(1));
    assert!(!engine.proxy_is_direct(0));
}

#[test]
fn endpoints_validate_upstreams_and_credentials() {
    let parse = |proxies: serde_json::Value, endpoints: serde_json::Value| -> ProxyConfig {
        crate::fixtures::parse(serde_json::json!({"proxies": proxies, "endpoints": endpoints}))
            .unwrap()
    };
    let hk = serde_json::json!({"name":"hk", "type":"socks5", "server":"hk.test", "port":1080});
    let warp = |dialer: &str| serde_json::json!({"name":"warp","type":"warp","dialer":dialer,"account":{"server":"162.159.198.1","privateKey":"AA==","peerPublicKey":"","ipv4":"172.16.0.2","type":"manual"}});
    parse(
        serde_json::json!([{"name":"jp", "type":"socks5", "server":"jp.test", "port":1080, "dialer":"wired"}]),
        serde_json::json!([{"name":"wired", "type":"interface", "interface":"USB 10/100/1G/2.5G LAN"}]),
    )
    .validate()
    .unwrap();
    // Auto-registration happens on first use; validation does not touch the network.
    let config = parse(
        serde_json::json!([]),
        serde_json::json!([{"name":"warp","type":"warp","account":{"acceptTerms":true,"storage":"memory","license":"abc-123","type":"auto"}}]),
    );
    config.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&config).unwrap()["endpoints"][0],
        serde_json::json!({"name":"warp","type":"warp","account":{"acceptTerms":true,"storage":"memory","license":"abc-123","type":"auto"}})
    );
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let wireguard = |extra: serde_json::Value| {
        let mut endpoint = serde_json::json!({"name":"wg","type":"wireguard","privateKey":key,"ipv4":"10.0.0.2","peers":[{"server":"wg.test","publicKey":key}]});
        for (key, value) in extra.as_object().unwrap() {
            if key == "reserved" {
                endpoint["peers"][0]["reserved"] = value.clone();
            } else if key == "peerPublicKey" {
                endpoint["peers"][0]["publicKey"] = value.clone();
            } else if value.is_null() {
                endpoint.as_object_mut().unwrap().remove(key);
            } else {
                endpoint[key] = value.clone();
            }
        }
        endpoint
    };
    // Reserved bytes may be written as integers or Base64 and are preserved as-is; defaults are omitted.
    for reserved in [serde_json::json!([1, 2, 3]), serde_json::json!("AQID")] {
        let endpoint = wireguard(serde_json::json!({"reserved":reserved, "dialer":"wg0"}));
        let upstream = wireguard(serde_json::json!({"name":"wg0"}));
        let config = parse(
            serde_json::json!([]),
            serde_json::json!([endpoint.clone(), upstream]),
        );
        config.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&config).unwrap()["endpoints"][0],
            endpoint
        );
    }
    for (proxies, endpoints, message) in [
        (
            serde_json::json!([]),
            serde_json::json!([wireguard(serde_json::json!({"reserved":"AQIDBA=="}))]),
            "reserved",
        ),
        (
            serde_json::json!([]),
            serde_json::json!([wireguard(serde_json::json!({"ipv4":null}))]),
            "IPv4 or IPv6",
        ),
        (
            serde_json::json!([]),
            serde_json::json!([wireguard(serde_json::json!({"peerPublicKey":"AA=="}))]),
            "peer public key",
        ),
        (
            serde_json::json!([hk]),
            serde_json::json!([{"name":"wired", "type":"interface", "interface":"en7", "dialer":"hk"}]),
            "cannot specify a dialer",
        ),
        (
            serde_json::json!([hk]),
            serde_json::json!([{"name":"wired", "type":"interface", "interface":" en7"}]),
            "interface name",
        ),
        (
            serde_json::json!([hk]),
            serde_json::json!([{"name":"HK", "type":"interface", "interface":"en7"}]),
            "Duplicate outbound name",
        ),
        (
            serde_json::json!([]),
            serde_json::json!([warp("DIRECT")]),
            "private key",
        ),
        (
            serde_json::json!([]),
            serde_json::json!([{"name":"warp","type":"warp","account":{"type":"auto"}}]),
            "acceptTerms",
        ),
        (
            serde_json::json!([]),
            serde_json::json!([{"name":"warp","type":"warp","account":{"acceptTerms":true,"license":"a b","type":"auto"}}]),
            "invalid license",
        ),
        (
            serde_json::json!([]),
            serde_json::json!([{"name":"warp","type":"warp","account":{"privateKey":"AA==","type":"manual"}}]),
            "must provide",
        ),
        (
            serde_json::json!([]),
            serde_json::json!([{"name":"warp","type":"warp","account":{"server":"162.159.198.1","privateKey":"AA==","peerPublicKey":"","ipv4":"172.16.0.2","type":"manual","acceptTerms":true}}]),
            "cannot set",
        ),
        (
            serde_json::json!([]),
            serde_json::json!([{"name":"warp","type":"warp","transport":"wireguard","account":{"server":"162.159.198.1","privateKey":"AA==","peerPublicKey":"","ipv4":"172.16.0.2","type":"manual"}}]),
            "WireGuard transport",
        ),
    ] {
        match serde_json::from_value::<ProxyConfig>(
            serde_json::json!({"proxies":proxies,"endpoints":endpoints}),
        ) {
            Ok(config) => {
                let error = config.validate().unwrap_err();
                assert!(error.contains(message), "{error}");
            }
            Err(_shape_error) => {}
        }
    }
}

#[test]
fn endpoint_dialers_accept_proxies_and_reject_mixed_cycles() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    for transport in ["auto", "h2", "h3", "wireguard"] {
        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies":[{"name":"entry","type":"socks5","server":"localhost","port":1080},{"name":"final","type":"socks5","server":"localhost","port":1081,"dialer":"wg"}],"endpoints":[{"name":"wg","type":"wireguard","privateKey":key,"ipv4":"10.0.0.2","dialer":"warp","peers":[{"server":"localhost","publicKey":key}]},{"name":"warp","type":"warp","transport":transport,"dialer":"ENTRY","account":{"acceptTerms":true,"storage":"memory","type":"auto"}}]})).unwrap();
        config.validate().unwrap();
        assert_eq!(config.outbounds().unwrap().len(), 4);
        let mut cycle = config.clone();
        cycle.proxies[0].dialer = Some("final".into());
        assert!(cycle.validate().unwrap_err().contains("Circular dialer reference"));
    }
    // WireGuard can also reference a proxy directly while still validating missing dialers.
    let mut config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies":[{"name":"entry","type":"socks5","server":"localhost","port":1080}],"endpoints":[{"name":"wg","type":"wireguard","privateKey":key,"ipv4":"10.0.0.2","dialer":"entry","peers":[{"server":"localhost","publicKey":key}]}]})).unwrap();
    config.validate().unwrap();
    assert_eq!(config.outbounds().unwrap().len(), 2);
    config.endpoints[0].dialer = Some("missing".into());
    assert!(config.validate().unwrap_err().contains("Unknown dialer"));
}

#[test]
fn dialer_depth_limit_is_independent_of_node_order() {
    for reversed in [false, true] {
        let mut proxies = (0..65).map(|index| serde_json::json!({
            "name":format!("p{index}"), "type":"socks5", "server":"localhost", "port":1080,
            "dialer": if index == 0 { "DIRECT".to_owned() } else { format!("p{}", index - 1) }
        })).collect::<Vec<_>>();
        if reversed {
            proxies.reverse();
        }
        let config: ProxyConfig =
            crate::fixtures::parse(serde_json::json!({"proxies":proxies})).unwrap();
        assert!(config.validate().unwrap_err().contains("64"));
    }
}
use flow::{Endpoint, NetworkContext, Transport};

fn config(json: &str) -> ProxyConfig {
    crate::fixtures::parse(serde_json::from_str(json).unwrap()).unwrap()
}

#[test]
fn application_filter_modes_identity_and_validation() {
    let parse = |mode: &str, names: serde_json::Value| -> ProxyConfig {
        crate::fixtures::parse(
            serde_json::json!({"capture":{"apps":{"mode":mode,(if mode=="exclude"{"exclude"}else{"include"}):names}}}),
        )
        .unwrap()
    };
    for mode in ["all", "include", "exclude"] {
        let cfg = parse(mode, serde_json::json!(["curl.exe"]));
        let engine = Engine::new(&cfg).unwrap();
        let filter = engine.application_filter();
        assert_eq!(filter.captures(Some("CURL.EXE"), true), mode != "exclude");
        assert_eq!(
            filter.captures(Some("othercurl.exe"), true),
            mode != "include"
        );
        assert_eq!(filter.captures(None, true), mode != "include");
        assert_eq!(filter.captures(Some("CURL.EXE"), false), mode != "include");
        assert!(
            filter
                .validate_backend(crate::BackendKind::Netfilter)
                .is_ok()
        );
        assert!(filter.validate_backend(crate::BackendKind::Linux).is_ok());
        assert!(
            filter
                .validate_backend(crate::BackendKind::Listeners)
                .is_ok()
        );
        assert_eq!(
            filter
                .backend_warning(crate::BackendKind::Listeners)
                .is_some(),
            mode != "all"
        );
        assert_eq!(
            filter
                .validate_backend(crate::BackendKind::MacosPacket)
                .is_ok(),
            mode == "all"
        );
        let saved = serde_json::to_value(&cfg).unwrap()["capture"]["apps"].clone();
        let (active, inactive) = if mode == "exclude" {
            ("exclude", "include")
        } else {
            ("include", "exclude")
        };
        assert_eq!(saved[active], serde_json::json!(["curl.exe"]));
        assert!(saved[inactive].is_null() || saved[inactive] == serde_json::json!([]));
        assert!(saved.get("processNames").is_none());
    }
    // Both lists are stored separately and only the active mode's list takes effect; switching modes leaves both lists intact.
    let both = |mode: &str| -> ProxyConfig {
        crate::fixtures::parse(serde_json::json!({"capture":{"apps":{"mode":mode,"include":["curl.exe"],"exclude":["other.exe"]}}}))
        .unwrap()
    };
    let include = both("include");
    assert!(include.application_filter.captures(Some("curl.exe"), true));
    assert!(!include.application_filter.captures(Some("other.exe"), true));
    let exclude = both("exclude");
    assert!(exclude.application_filter.captures(Some("curl.exe"), true));
    assert!(!exclude.application_filter.captures(Some("other.exe"), true));
    assert!(
        Engine::new(&{
            let mut cfg = include.clone();
            cfg.application_filter.exclude.push("dir/curl".into());
            cfg
        })
        .is_err()
    );
    assert!(
        !parse("include", serde_json::json!([]))
            .application_filter
            .captures(Some("curl.exe"), true)
    );
    assert!(
        parse("exclude", serde_json::json!([]))
            .application_filter
            .captures(Some("curl.exe"), true)
    );
    for name in ["", " ", " curl.exe", "dir/curl", "*.exe", "a\0b"] {
        assert!(Engine::new(&parse("include", serde_json::json!([name]))).is_err());
    }
    assert!(
        crate::fixtures::parse(serde_json::json!({"capture":{"apps":{"mode":"other"}}})).is_err()
    );
}

#[test]
fn application_filter_with_tun_preserves_transparent_filter_and_packet_routing() {
    for mode in ["include", "exclude"] {
        let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({"rules":["INBOUND-PROTO,tun,DIRECT","MATCH,REJECT"],"capture":{"apps":{"mode":mode,(if mode=="exclude"{"exclude"}else{"include"}):["curl.exe"]}},"inbounds":[{"name":"packet","type":"tun","interfaceName":"packet-a","bypass":{"type":"mark","mark":255}},{"name":"local","type":"mixed","listen":"127.0.0.1:1080"}]}))
        .unwrap();
        assert!(cfg.validate().is_ok());
        let saved = serde_json::to_value(&cfg).unwrap();
        let restored: ProxyConfig = crate::fixtures::parse(saved).unwrap();
        assert!(restored.validate().is_ok());
        let engine = Engine::new(&restored).unwrap();
        assert_eq!(engine.application_filter(), &cfg.application_filter);
        assert_eq!(
            engine.application_filter().captures(Some("curl.exe"), true),
            mode == "include"
        );
        assert_eq!(
            engine
                .application_filter()
                .captures(Some("other.exe"), true),
            mode == "exclude"
        );
        let mut descriptor = flow("test.example");
        descriptor.inbound = Some(flow::InboundContext {
            user_id: None,
            name: "packet".into(),
            proto: flow::InboundProtocol::Tun,
            port: 0,
        });
        assert_eq!(engine.decide(&descriptor), Route::Direct);
        descriptor.inbound.as_mut().unwrap().proto = flow::InboundProtocol::Http;
        assert_eq!(engine.decide(&descriptor), Route::Block);
    }
}

#[test]
fn bypass_cidr_validates_and_preserves_configuration() {
    for invalid in ["192.168.1.1", ".example.com", "192.168.0.0/33", "::/129"] {
        let value = serde_json::json!({"capture":{"bypass":{"cidrs":[invalid]}}});
        assert!(crate::fixtures::parse(value).is_err());
    }
    assert!(
        crate::fixtures::parse(serde_json::json!({"capture":{"bypass":{"cidrs":"10.0.0.0/8"}}}))
            .is_err()
    );
    let cfg = config(
        r#"{"rules":["MATCH,REJECT"],"capture":{"bypass":{"cidrs":["192.168.1.9/24","fc00::/7"]}}}"#,
    );
    assert_eq!(
        serde_json::to_value(&cfg).unwrap()["capture"]["bypass"]["cidrs"][0],
        "192.168.1.9/24"
    );
    let engine = Engine::new(&cfg).unwrap();
    assert!(
        engine
            .bypass_cidr()
            .contains(&"192.168.1.0/24".parse().unwrap())
    );
    // Explicit proxy and packet-backend routing decisions are unaffected by capture scope settings.
    assert_eq!(engine.decide(&flow("example.com")), Route::Block);
    let empty = Engine::new(&config("{}")).unwrap();
    assert_eq!(
        empty.capture_cidr(false),
        vec!["0.0.0.0/0".parse().unwrap()]
    );
    assert_eq!(empty.capture_cidr(true), vec!["::/0".parse().unwrap()]);
}

#[test]
fn bypass_warnings_only_report_fully_covered_destination_rules() {
    let cfg = config(
        r#"{"rules":["IP-CIDR,10.0.0.0/8,REJECT","IP-CIDR,10.1.0.0/16,PASS","IP-CIDR,0.0.0.0/0,DIRECT","SRC-IP-CIDR,10.0.0.0/8,REJECT","IP-CIDR6,fd00::/8,REJECT","MATCH,DIRECT"],"capture":{"bypass":{"cidrs":["10.0.0.0/9","10.128.0.0/9","fc00::/7"]}}}"#,
    );
    let warnings = cfg.bypass_warnings();
    assert_eq!(warnings.len(), 3);
    assert!(warnings[0].starts_with("Rule #1 "));
    assert!(warnings[1].starts_with("Rule #2 "));
    assert!(warnings[2].starts_with("Rule #5 "));
    assert!(
        config(r#"{"rules":["MATCH,DIRECT"]}"#)
            .bypass_warnings()
            .is_empty()
    );
}

#[test]
fn bypass_cidr_complement_respects_overlaps_and_address_boundaries() {
    let cfg = config(
        r#"{"capture":{"bypass":{"cidrs":["10.0.0.0/8","10.1.0.0/16","192.168.0.0/16","fc00::/7","::1/128"]}}}"#,
    );
    let engine = Engine::new(&cfg).unwrap();
    for (address, captured) in [
        ("9.255.255.255", true),
        ("10.0.0.0", false),
        ("10.255.255.255", false),
        ("11.0.0.0", true),
        ("192.168.0.0", false),
        ("192.168.255.255", false),
        ("192.169.0.0", true),
        ("255.255.255.255", true),
        ("::", true),
        ("::1", false),
        ("::2", true),
        ("fc00::", false),
        ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
        ("fe00::", true),
    ] {
        let ip: std::net::IpAddr = address.parse().unwrap();
        let nets = engine.capture_cidr(ip.is_ipv6());
        assert_eq!(
            nets.iter().any(|net| net.contains(&ip)),
            captured,
            "{address}"
        );
        for (index, net) in nets.iter().enumerate() {
            assert!(
                !engine
                    .bypass_cidr()
                    .iter()
                    .any(|excluded| excluded.contains(net) || net.contains(excluded))
            );
            assert!(
                !nets[index + 1..]
                    .iter()
                    .any(|other| other.contains(net) || net.contains(other))
            );
        }
    }
    let all = Engine::new(&config(
        r#"{"capture":{"bypass":{"cidrs":["0.0.0.0/0","::/0"]}}}"#,
    ))
    .unwrap();
    assert!(all.capture_cidr(false).is_empty());
    assert!(all.capture_cidr(true).is_empty());
}

#[test]
fn proxy_country_survives_config_round_trip() {
    let json = serde_json::json!({"proxies":[{"name":"jp","type":"socks5","server":"localhost","port":1080,"country":"JP"},{"name":"us","type":"tuic","server":"localhost","port":443,"uuid":"00000000-0000-0000-0000-000000000001","password":"test","country":"US"},{"name":"hk","type":"vless","server":"localhost","port":443,"uuid":"00000000-0000-0000-0000-000000000002","country":"HK","tls":{}},{"name":"legacy","type":"socks5","server":"localhost","port":1080}]});
    let config: ProxyConfig = crate::fixtures::parse(json).unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    for (index, country) in ["JP", "US", "HK"].iter().enumerate() {
        assert_eq!(config.proxies[index].country.as_deref(), Some(*country));
        assert_eq!(saved["proxies"][index]["country"], *country);
    }
    assert!(config.proxies[3].country.is_none());
    assert!(saved["proxies"][3].get("country").is_none());
}

fn flow(domain: &str) -> FlowDescriptor {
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
        domain: Some(domain.into()),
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

#[test]
fn dns_hints_decide_only_when_candidates_agree() {
    fn response(name: &str, address: [u8; 4]) -> Vec<u8> {
        let mut wire = vec![0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        for label in name.split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.extend_from_slice(&[0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
        wire.extend_from_slice(&address);
        wire
    }
    fn at(host: &str) -> FlowDescriptor {
        let mut flow = flow("");
        flow.domain = None;
        flow.destination.host = host.into();
        flow
    }
    let engine = Engine::new(&config(
        r#"{"rules":["DOMAIN-SUFFIX,a.test,hk","DOMAIN,b.test,hk","MATCH,DIRECT"],"proxies":[{"name":"hk","type":"socks5","server":"127.0.0.1","port":1080}]}"#,
    ))
    .unwrap();
    let hints = dns::Hints::global();
    // Single candidate: populate domain and return the matched rule.
    hints.ingest(&response("x.a.test", [198, 51, 100, 1]));
    let (hinted, route, rule) = engine.hinted(&at("198.51.100.1")).unwrap();
    assert_eq!(hinted.domain.as_deref(), Some("x.a.test"));
    assert_eq!(hinted.domain_source, Some(DomainSource::Dns));
    assert_eq!(
        (route, rule),
        (Route::Proxy(0), Some("DOMAIN-SUFFIX,a.test,hk"))
    );
    // Multiple candidates agree on route via different rules: keep route, omit domain and rule.
    hints.ingest(&response("y.a.test", [198, 51, 100, 2]));
    hints.ingest(&response("b.test", [198, 51, 100, 2]));
    let (hinted, route, rule) = engine.hinted(&at("198.51.100.2")).unwrap();
    assert!(engine.hinted_rule_identity(&hinted, rule).is_none());
    assert_eq!((hinted.domain, route, rule), (None, Route::Proxy(0), None));
    // Ignore hints when candidates disagree, domain is already present, or no hint exists.
    hints.ingest(&response("z.a.test", [198, 51, 100, 3]));
    hints.ingest(&response("c.test", [198, 51, 100, 3]));
    assert!(engine.hinted(&at("198.51.100.3")).is_none());
    let mut named = at("198.51.100.1");
    named.domain = Some("c.test".into());
    assert!(engine.hinted(&named).is_none());
    assert!(engine.hinted(&at("198.51.100.4")).is_none());

    // Compute tags per candidate independently; keep only shared tags instead of reusing the first candidate's classification.
    let tagged = Engine::new(&config(r#"{"rules":["TAG,only-a,REJECT","TAG,only-b,REJECT","MATCH,DIRECT"],"classifiers":[{"when":"MATCH","set":{"shared":true}},{"when":"DOMAIN,a.tags.test","set":{"only-a":true}},{"when":"DOMAIN,b.tags.test","set":{"only-b":true}}]}"#)).unwrap();
    hints.ingest(&response("a.tags.test", [203, 0, 113, 221]));
    let (first, route, _) = tagged.hinted(&at("203.0.113.221")).unwrap();
    assert_eq!(route, Route::Block);
    assert!(first.tags.contains_key("only-a"));
    hints.ingest(&response("b.tags.test", [203, 0, 113, 221]));
    let (both, route, rule) = tagged.hinted(&at("203.0.113.221")).unwrap();
    assert_eq!((route, rule), (Route::Block, None));
    assert_eq!(
        both.tags,
        [("shared".into(), flow::TagValue::Bool(true))].into()
    );
}

#[test]
fn tun_inbounds_validate_and_match_independently() {
    let config = config(
        r#"{"rules":["INBOUND,work,REJECT","INBOUND-PROTO,tun,DIRECT","MATCH,REJECT"],"inbounds":[{"name":"main","type":"tun","interfaceName":"packet-a","bypass":{"type":"mark","mark":255}},{"name":"work","type":"tun","interfaceName":"packet-b","bypass":{"type":"interface","interface":"en0"}},{"name":"local","type":"mixed","listen":"127.0.0.1:1080"}]}"#,
    );
    let engine = Engine::new(&config).unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert!(saved["inbounds"][0].get("listen").is_none());
    let restored: ProxyConfig = crate::fixtures::parse(saved).unwrap();
    assert!(restored.validate().is_ok());
    let mut descriptor = flow("test.example");
    descriptor.inbound = Some(flow::InboundContext {
        user_id: None,
        name: "main".into(),
        proto: flow::InboundProtocol::Tun,
        port: 0,
    });
    assert_eq!(engine.decide(&descriptor), Route::Direct);
    descriptor.inbound.as_mut().unwrap().name = "work".into();
    assert_eq!(engine.decide(&descriptor), Route::Block);
    descriptor.inbound.as_mut().unwrap().name = "MAIN".into();
    descriptor.inbound.as_mut().unwrap().proto = flow::InboundProtocol::Http;
    assert_eq!(engine.decide(&descriptor), Route::Block);
}

#[test]
fn rejects_invalid_tun_configurations() {
    let base = serde_json::json!({"name":"main","type":"tun","interfaceName":"packet-a","bypass":{"type":"mark","mark":255}});
    for patch in [
        serde_json::json!({"interfaceName":null}),
        serde_json::json!({"interfaceName":"bad/name"}),
        serde_json::json!({"bypassMark":0}),
        serde_json::json!({"bypassMark":null}),
        serde_json::json!({"bypassInterface":"en0"}),
        serde_json::json!({"bypassMark":null,"bypassInterface":"packet-a"}),
        serde_json::json!({"bypassMark":null,"bypassInterface":" "}),
        serde_json::json!({"listen":"127.0.0.1:1080"}),
        serde_json::json!({"type":"mixed","listen":"127.0.0.1:1080"}),
    ] {
        let mut inbound = base.clone();
        inbound
            .as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        let parsed =
            serde_json::from_value::<ProxyConfig>(serde_json::json!({"inbounds":[inbound]}));
        assert!(
            !parsed.is_ok_and(|config| config.validate().is_ok()),
            "{patch}"
        );
    }
    for second in [
        serde_json::json!({"name":"other","type":"tun","interfaceName":"PACKET-A","bypass":{"type":"mark","mark":255}}),
        serde_json::json!({"name":"other","type":"tun","interfaceName":"packet-b","bypass":{"type":"interface","interface":"packet-a"}}),
    ] {
        let config: ProxyConfig =
            crate::fixtures::parse(serde_json::json!({"inbounds":[base,second]})).unwrap();
        assert!(config.validate().is_err());
    }
}

#[test]
fn validates_multiple_inbounds() {
    let valid = config(
        r#"{"inbounds":[{"name":"main","type":"mixed","listen":"127.0.0.1:1080"},{"name":"work","type":"mixed","listen":"127.0.0.1:1081"}]}"#,
    );
    assert!(valid.validate().is_ok());
    let duplicate_name = config(
        r#"{"inbounds":[{"name":"main","type":"mixed","listen":"127.0.0.1:1080"},{"name":"MAIN","type":"mixed","listen":"127.0.0.1:1081"}]}"#,
    );
    assert!(duplicate_name.validate().is_err());
    let duplicate_port = config(
        r#"{"inbounds":[{"name":"main","type":"mixed","listen":"127.0.0.1:1080"},{"name":"other","type":"mixed","listen":"127.0.0.1:1080"}]}"#,
    );
    assert!(duplicate_port.validate().is_err());
}

#[test]
fn mixed_inbound_accepts_wildcard_and_interface_addresses() {
    for listen in [
        "0.0.0.0:1080",
        "[::]:1080",
        "192.168.1.2:1080",
        "[fd00::1]:1080",
    ] {
        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "inbounds": [{"name":"main", "type":"mixed", "listen":listen}]
        }))
        .unwrap();
        assert!(config.validate().is_ok(), "{listen}");
    }
    let multiple = config(
        r#"{"inbounds":[{"name":"main","type":"mixed","listen":["127.0.0.1:1080","0.0.0.0:1081","[::]:1082"]}]}"#,
    );
    assert!(multiple.validate().is_ok());
}

fn server_inbound(kind: &str) -> serde_json::Value {
    let mut inbound = serde_json::json!({
        "name": "server", "type": kind, "listen": "0.0.0.0:443",
        "users": [{"uuid": "00000000-0000-0000-0000-000000000001"}]
    });
    if kind == "tuic" {
        inbound["users"][0]["password"] = serde_json::json!("secret");
        inbound["tls"] = serde_json::json!({
            "certificate": "server.pem", "privateKey": "server.key", "alpn": ["h3"]
        });
    }
    inbound
}

#[test]
fn remote_inbound_roundtrip_and_listener_copy() {
    for kind in ["tuic", "vless"] {
        let mut inbound = server_inbound(kind);
        if kind == "vless" {
            inbound["network"] = serde_json::json!("ws");
            inbound["wsPath"] = serde_json::json!("/proxy");
        } else {
            inbound["congestion"] = serde_json::json!("bbr");
            inbound["tls"]["zeroRtt"] = serde_json::json!(true);
        }
        let config: ProxyConfig =
            crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]})).unwrap();
        assert!(config.validate().is_ok());
        let saved = serde_json::to_value(&config.inbounds[0]).unwrap();
        let decoded: super::InboundConfig = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(decoded.at("[::1]:443".parse().unwrap())).unwrap()["users"],
            saved["users"]
        );
        assert_eq!(serde_json::to_value(&decoded).unwrap(), saved);
        assert_eq!(
            decoded.at("[::1]:443".parse().unwrap()).tls.is_some(),
            kind == "tuic"
        );
    }
}

#[test]
fn remote_inbounds_validate_credentials_and_tls() {
    for kind in ["tuic", "vless"] {
        for replacement in [
            serde_json::json!([]),
            serde_json::json!([{"uuid": "invalid", "password": "secret"}]),
            serde_json::json!([
                {"uuid": "00000000-0000-0000-0000-000000000001", "password": "secret"},
                {"uuid": "00000000000000000000000000000001", "password": "secret"}
            ]),
        ] {
            let mut inbound = server_inbound(kind);
            inbound["users"] = replacement;
            let parsed = crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]}));
            assert!(!parsed.is_ok_and(|config| config.validate().is_ok()));
        }
        for tls in [
            serde_json::json!({"certificate": " ", "privateKey": "server.key"}),
            serde_json::json!({"certificate": "server.pem", "privateKey": ""}),
            serde_json::json!({"certificate": "server.pem", "privateKey": "server.key", "alpn": [""]}),
        ] {
            let mut inbound = server_inbound(kind);
            inbound["tls"] = tls;
            let parsed = crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]}));
            assert!(!parsed.is_ok_and(|config| config.validate().is_ok()));
        }
    }
    for (field, value) in [
        ("tls", serde_json::Value::Null),
        (
            "users",
            serde_json::json!([{"uuid": "00000000-0000-0000-0000-000000000001"}]),
        ),
        ("network", serde_json::json!("ws")),
    ] {
        let mut inbound = server_inbound("tuic");
        inbound[field] = value;
        let parsed = crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]}));
        assert!(!parsed.is_ok_and(|config| config.validate().is_ok()));
    }
    for path in ["", "proxy", "/bad path", "/bad\npath", "/bad#fragment"] {
        let mut inbound = server_inbound("vless");
        inbound["network"] = serde_json::json!("ws");
        inbound["wsPath"] = serde_json::json!(path);
        let parsed = crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]}));
        assert!(!parsed.is_ok_and(|config| config.validate().is_ok()));
    }
}

#[test]
fn vision_users_require_vless_over_tcp_and_tls() {
    let tls = serde_json::json!({"certificate": "server.pem", "privateKey": "server.key"});
    let vision = |kind: &str, network: &str, tls: Option<&serde_json::Value>, flow: &str| {
        let mut inbound = server_inbound(kind);
        if !flow.is_empty() {
            inbound["users"][0]["flow"] = serde_json::json!(flow);
        }
        inbound["network"] = serde_json::json!(network);
        if network == "ws" {
            inbound["wsPath"] = serde_json::json!("/proxy");
        }
        if let Some(tls) = tls {
            inbound["tls"] = tls.clone();
        }
        crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]}))
            .map_err(|e| e.to_string())?
            .validate()
    };
    assert!(vision("vless", "tcp", Some(&tls), "xtls-rprx-vision").is_ok());
    assert!(vision("vless", "tcp", None, "").is_ok());
    for result in [
        vision("vless", "tcp", None, "xtls-rprx-vision"),
        vision("vless", "ws", Some(&tls), "xtls-rprx-vision"),
        vision("vless", "tcp", Some(&tls), "xtls-rprx-direct"),
        vision("tuic", "tcp", None, "xtls-rprx-vision"),
    ] {
        assert!(result.is_err());
    }
}

#[test]
fn listener_conflicts_are_transport_specific() {
    let tuic = server_inbound("tuic");
    let vless = server_inbound("vless");
    let mut vless = vless;
    vless["name"] = serde_json::json!("tcp-server");
    let config: ProxyConfig =
        crate::fixtures::parse(serde_json::json!({"inbounds": [tuic.clone(), vless.clone()]}))
            .unwrap();
    assert!(config.validate().is_ok());
    for original in [tuic, vless] {
        let mut duplicate = original.clone();
        duplicate["name"] = serde_json::json!("duplicate");
        let config: ProxyConfig =
            crate::fixtures::parse(serde_json::json!({"inbounds": [original, duplicate]})).unwrap();
        assert!(config.validate().is_err());
    }
}

#[test]
fn local_inbounds_reject_remote_protocol_parameters() {
    for (field, value) in [
        (
            "users",
            serde_json::json!([{"uuid": "00000000-0000-0000-0000-000000000001"}]),
        ),
        (
            "tls",
            serde_json::json!({"certificate": "server.pem", "privateKey": "server.key"}),
        ),
        ("network", serde_json::json!("ws")),
        ("wsPath", serde_json::json!("/proxy")),
        ("congestionController", serde_json::json!("bbr")),
    ] {
        let mut inbound =
            serde_json::json!({"name": "local", "type": "mixed", "listen": "127.0.0.1:1080"});
        inbound[field] = value;
        let parsed = crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]}));
        assert!(!parsed.is_ok_and(|config| config.validate().is_ok()));
    }
}

#[test]
fn inbound_listens_on_one_or_many_addresses() {
    let dual = config(
        r#"{"inbounds":[{"name":"main","type":"mixed","listen":["127.0.0.1:1080","[::1]:1080"]}]}"#,
    );
    assert!(dual.validate().is_ok());
    assert_eq!(dual.inbounds[0].listen.len(), 2);
    let json = serde_json::to_value(&dual.inbounds[0]).unwrap();
    assert_eq!(
        json["listen"],
        serde_json::json!(["127.0.0.1:1080", "[::1]:1080"])
    );
    let single =
        config(r#"{"inbounds":[{"name":"main","type":"mixed","listen":"127.0.0.1:1080"}]}"#);
    assert_eq!(
        serde_json::to_value(&single.inbounds[0]).unwrap()["listen"],
        serde_json::json!("127.0.0.1:1080")
    );
    assert_eq!(
        serde_json::to_value(&single.inbounds[0]).unwrap(),
        serde_json::json!({"name": "main", "type": "mixed", "listen": "127.0.0.1:1080"})
    );
    for invalid in [
        r#"{"inbounds":[{"name":"a","type":"mixed","listen":[]}]}"#,
        r#"{"inbounds":[{"name":"a","type":"mixed","listen":["127.0.0.1:1080","127.0.0.1:1080"]}]}"#,
        r#"{"inbounds":[{"name":"a","type":"mixed","listen":["127.0.0.1:1080","[::1]:0"]}]}"#,
        r#"{"inbounds":[{"name":"a","type":"mixed","listen":["0.0.0.0:1080","0.0.0.0:1080"]}]}"#,
        r#"{"inbounds":[{"name":"a","type":"mixed","listen":"127.0.0.1:1080"},{"name":"b","type":"mixed","listen":["[::1]:1081","127.0.0.1:1080"]}]}"#,
    ] {
        assert!(config(invalid).validate().is_err(), "{invalid}");
    }
}

const NODES: &str = r#"[
    {"name":"hk","type":"socks5","server":"127.0.0.1","port":1080,"tags":["asia","fast"]},
    {"name":"Office","type":"socks5","server":"10.0.0.1","port":1081}
]"#;

#[test]
fn rules_resolve_proxy_names_case_insensitively() {
    let config = config(&format!(
        r#"{{"proxies":{NODES},"rules":["DOMAIN-SUFFIX,a.com,HK","DOMAIN-SUFFIX,b.com,office","DOMAIN-SUFFIX,c.com,REJECT"]}}"#
    ));
    let engine = Engine::new(&config).unwrap();
    assert_eq!(engine.decide(&flow("x.a.com")), Route::Proxy(0));
    assert_eq!(engine.decide(&flow("b.com")), Route::Proxy(1));
    assert_eq!(engine.decide(&flow("c.com")), Route::Block);
    assert_eq!(engine.decide(&flow("d.com")), Route::Direct);
    assert!(engine.proxy(1).is_some() && engine.proxy(2).is_none());
    assert_eq!(config.proxies[0].tags, ["asia", "fast"]);
    assert!(config.proxies[1].tags.is_empty());
}

#[test]
fn geo_rules_use_destination_ip_and_reliable_domain_in_order() {
    if geo::DataFile::Site.local_path().is_err() || geo::DataFile::Ip.local_path().is_err() {
        return;
    }
    let config =
        config(r#"{"rules":["GEOIP,LAN,PASS","GEOSITE,CN,PASS","GEOIP,CN,PASS","MATCH,REJECT"]}"#);
    let engine = Engine::new(&config).unwrap();
    let mut connection = flow("www.example.com");
    connection.destination.host = "10.1.2.3".into();
    assert_eq!(engine.decide(&connection), Route::Pass);
    connection.destination.host = "1.1.1.1".into();
    connection.domain = Some("www.baidu.com".into());
    assert_eq!(engine.decide(&connection), Route::Pass);
    connection.domain = None;
    assert_eq!(engine.decide(&connection), Route::Block);
    connection.destination.host = "223.5.5.5".into();
    assert_eq!(engine.decide(&connection), Route::Pass);
    assert!(engine.uses_domain());
}

#[test]
fn protocol_matters_only_when_candidates_decide_differently() {
    let engine = Engine::new(&config(
        r#"{"rules":["AND,((DST-PORT,22),(PROTOCOL,SSH)),DIRECT","PROTOCOL,QUIC,REJECT","MATCH,PASS"]}"#,
    ))
    .unwrap();
    let mut connection = flow("example.com");
    assert!(!engine.depends_on_protocol(&connection));
    connection.destination.port = 22;
    assert!(engine.depends_on_protocol(&connection));
    connection.protocol = Some(AppProtocol::Ssh);
    assert!(!engine.depends_on_protocol(&connection));
    assert_eq!(engine.decide(&connection), Route::Direct);
    let mut datagram = flow("example.com");
    datagram.transport = Transport::Udp;
    assert!(engine.depends_on_protocol(&datagram));
    let plain = Engine::new(&config(r#"{"rules":["DST-PORT,22,DIRECT"]}"#)).unwrap();
    assert!(!plain.depends_on_protocol(&flow("example.com")));
    for protocol in [
        AppProtocol::Socks4,
        AppProtocol::Socks5,
        AppProtocol::HttpConnect,
    ] {
        let engine = Engine::new(&config(&format!(
            r#"{{"rules":["PROTOCOL,{},REJECT","MATCH,PASS"]}}"#,
            protocol.name()
        )))
        .unwrap();
        let mut connection = flow("proxy.example");
        assert!(engine.depends_on_protocol(&connection));
        connection.protocol = Some(protocol);
        assert_eq!(engine.decide(&connection), Route::Block);
        connection.transport = Transport::Udp;
        connection.protocol = None;
        assert!(!engine.depends_on_protocol(&connection));
    }
}

#[test]
fn rejects_invalid_proxies_and_unknown_policies() {
    let invalid = |proxies: &str, rules: &str| {
        let json = format!(r#"{{"proxies":{proxies},"rules":{rules}}}"#);
        config(&json).validate().unwrap_err()
    };
    let node = |name: &str, extra: &str| {
        format!(r#"[{{"name":"{name}","type":"socks5","server":"h","port":1{extra}}}]"#)
    };
    assert!(invalid(&node("pass", ""), "[]").contains("Reserved"));
    assert!(invalid(&node("", ""), "[]").contains("name"));
    assert!(invalid(&node("a,b", ""), "[]").contains("name"));
    assert!(invalid(&node("a", r#","tags":["x","X"]"#), "[]").contains("duplicate"));
    assert!(invalid(&node("a", r#","tags":[" x"]"#), "[]").contains("tag"));
    assert!(
        invalid(
            r#"[{"name":"a","type":"socks5","server":"h","port":0}]"#,
            "[]"
        )
        .contains("port")
    );
    let twice = r#"[{"name":"a","type":"socks5","server":"h","port":1},{"name":"A","type":"socks5","server":"h","port":2}]"#;
    assert!(invalid(twice, "[]").contains("Duplicate outbound name"));
    assert!(invalid(&node("a", ""), r#"["MATCH,b"]"#).contains("Unknown outbound"));
    // Without configured proxies, PROXY is no longer a valid policy.
    assert!(invalid("[]", r#"["MATCH,PROXY"]"#).contains("Unknown outbound"));
    assert!(config(r#"{"rules":["MATCH,PASS"]}"#).validate().is_ok());
    assert!(config(r#"{"rules":["MATCH,DIRECT"]}"#).validate().is_ok());
}

#[test]
fn routes_direct_and_pass() {
    let config = config(
        r#"{"rules":["DOMAIN,pass.example,PASS","DOMAIN,direct.example,DIRECT","MATCH,PASS"]}"#,
    );
    let engine = Engine::new(&config).unwrap();
    assert_eq!(engine.decide(&flow("pass.example")), Route::Pass);
    assert_eq!(engine.decide(&flow("direct.example")), Route::Direct);
    assert_eq!(engine.decide(&flow("other.example")), Route::Pass);
}

#[test]
fn netfilter_keeps_unsupported_pass_in_rule_order() {
    let config = config(
        r#"{"rules":["PROCESS-NAME,curl.exe,PASS","DOMAIN,blocked.example,REJECT","DOMAIN,pass.example,PASS","MATCH,DIRECT"]}"#,
    );
    assert_eq!(
        config.netfilter_process_rules().unwrap(),
        vec![("curl.exe".into(), Route::Pass)]
    );
    let engine = Engine::new(&config).unwrap();
    assert_eq!(engine.decide(&flow("blocked.example")), Route::Block);
    let (route, rule) = engine.decide_with_rule(&flow("pass.example"));
    assert_eq!(
        (route, rule),
        (Route::Pass, Some("DOMAIN,pass.example,PASS"))
    );
    let selected = engine.select(route).unwrap();
    assert_eq!(selected.name, "DIRECT");
    assert!(!selected.proxied);
    assert_eq!(engine.decide(&flow("other.example")), Route::Direct);
}

#[test]
fn records_first_matching_rule_and_distinguishes_default() {
    let engine = Engine::new(&config(
        r#"{"rules":[" DOMAIN,example.com,DIRECT ","DOMAIN-SUFFIX,example.com,REJECT"]}"#,
    ))
    .unwrap();
    assert_eq!(
        engine.decide_with_rule(&flow("example.com")),
        (Route::Direct, Some("DOMAIN,example.com,DIRECT"))
    );
    assert_eq!(
        engine.decide_with_rule(&flow("api.example.com")),
        (Route::Block, Some("DOMAIN-SUFFIX,example.com,REJECT"))
    );
    assert_eq!(
        engine.decide_with_rule(&flow("other.com")),
        (Route::Direct, None)
    );
}

/// Semantic baseline for rule matching: case/dot normalization, cross-type priority order, rule sets, and boolean composition.
#[test]
fn rule_matching_keeps_normalization_order_and_composition() {
    let engine = Engine::new(&config(&format!(
        r#"{{"proxies":{NODES},
            "ruleSets":[{{"name":"set","rules":["DOMAIN-SUFFIX,.Set.Example.","DOMAIN,Exact.Example","DOMAIN-KEYWORD,Tracker"]}}],
            "rules":[
                "DOMAIN-SUFFIX,.Suffix.Example.,hk",
                "DOMAIN-SUFFIX,.,REJECT",
                "IP-CIDR,9.9.9.0/24,REJECT",
                "DOMAIN,www.ordered.example,office",
                "DOMAIN-SUFFIX,ordered.example,hk",
                "AND,((RULE-SET,set),(DST-PORT,443)),office",
                "NOT,((RULE-SET,set)),PASS",
                "IP-CIDR6,2001:db8::/32,REJECT",
                "MATCH,DIRECT"]}}"#
    )))
    .unwrap();
    let decide = |domain: Option<&str>, host: &str, port: u16| {
        let mut connection = flow("");
        connection.domain = domain.map(str::to_owned);
        connection.destination.host = host.into();
        connection.destination.port = port;
        engine.decide_with_rule(&connection)
    };
    let at = |domain| decide(Some(domain), "1.1.1.1", 443).0;
    // Rule values trim leading/trailing dots, ignore case, and match suffixes on full label boundaries only.
    assert_eq!(at("A.SUFFIX.example."), Route::Proxy(0));
    assert_eq!(at("suffix.EXAMPLE"), Route::Proxy(0));
    assert_eq!(at("notsuffix.example"), Route::Pass);
    // A suffix that becomes empty after trimming dots matches no domain.
    assert_eq!(at("any.example"), Route::Pass);
    // First match wins regardless of rule type.
    assert_eq!(
        decide(Some("www.ordered.example"), "9.9.9.9", 443).0,
        Route::Block
    );
    assert_eq!(at("WWW.ordered.example."), Route::Proxy(1));
    assert_eq!(at("api.ordered.example"), Route::Proxy(0));
    // Suffix, exact domain, and keyword rules inside a rule set compose with other conditions.
    for domain in ["a.set.example", "exact.example", "adTRACKERs.example"] {
        assert_eq!(
            decide(Some(domain), "1.1.1.1", 443).0,
            Route::Proxy(1),
            "{domain}"
        );
        assert_eq!(
            decide(Some(domain), "1.1.1.1", 80).0,
            Route::Direct,
            "{domain}"
        );
    }
    assert_eq!(at("sub.exact.example"), Route::Pass);
    // Without a domain, only IP predicates can match; when destination host is a domain string, IP predicates do not match.
    assert_eq!(
        decide(None, "2001:db8::1", 443),
        (Route::Pass, Some("NOT,((RULE-SET,set)),PASS"))
    );
    assert_eq!(decide(None, "9.9.9.1", 443).0, Route::Block);
    assert_eq!(
        decide(Some("a.set.example"), "9.9.9.9.example", 443).0,
        Route::Proxy(1)
    );
}

#[test]
fn geo_codes_ignore_case() {
    if geo::DataFile::Site.local_path().is_err() || geo::DataFile::Ip.local_path().is_err() {
        return;
    }
    let engine = Engine::new(&config(
        r#"{"rules":["GEOSITE,cn,PASS","GEOIP,us,REJECT","GEOIP,cn,PASS","MATCH,DIRECT"]}"#,
    ))
    .unwrap();
    let mut connection = flow("www.baidu.com");
    assert_eq!(engine.decide(&connection), Route::Pass);
    connection.domain = None;
    connection.destination.host = "223.5.5.5".into();
    assert_eq!(engine.decide(&connection), Route::Pass);
    connection.destination.host = "10.0.0.1".into();
    assert_eq!(engine.decide(&connection), Route::Direct);
}

#[test]
fn rule_sets_match_conditions_and_take_decision_from_reference() {
    let engine = Engine::new(&config(
        r#"{"ruleSets":[{"name":"domains","rules":["DOMAIN-SUFFIX,example.com"]},{"name":"services","rules":["RULE-SET,domains","DOMAIN,other.com"]}],"rules":["AND,((RULE-SET,services),(NETWORK,TCP)),REJECT","RULE-SET,services,DIRECT","MATCH,PASS"]}"#,
    )).unwrap();
    assert!(engine.uses_domain());
    assert_eq!(engine.decide(&flow("a.example.com")), Route::Block);
    let mut udp = flow("other.com");
    udp.transport = Transport::Udp;
    assert_eq!(engine.decide(&udp), Route::Direct);
    assert_eq!(
        engine.decide_with_rule(&udp).1,
        Some("RULE-SET,services,DIRECT")
    );
    assert_eq!(engine.decide(&flow("unmatched.com")), Route::Pass);
}

#[cfg(not(feature = "script"))]
#[test]
fn script_rules_are_rejected_without_script_feature() {
    let named = config(
        r#"{"scripts":[{"name":"script","code":"function match(flow) { return true; }"}],
            "rules":["script.ref,script,REJECT"]}"#,
    );
    assert!(
        named
            .validate()
            .unwrap_err()
            .contains(&crate::feature_disabled("script"))
    );
    let inline = config(r#"{"rules":["script.inline,\"flow.destination.port === 443\",REJECT"]}"#);
    assert!(
        inline
            .validate()
            .unwrap_err()
            .contains(&crate::feature_disabled("script"))
    );
}

#[cfg(feature = "script")]
#[test]
fn named_scripts_match_in_rule_order() {
    let engine = Engine::new(&config(
        r#"{"scripts":[{"name":"script","code":"function match(flow) { return flow.domain.endsWith('.example.com') && flow.protocol === 'tls'; }"}],
            "rules":["DOMAIN,first.example.com,PASS","script.ref,script,REJECT"]}"#,
    ))
    .unwrap();
    let mut tls = flow("a.example.com");
    tls.protocol = Some(AppProtocol::Tls);
    assert_eq!(
        engine.decide_with_rule(&tls),
        (Route::Block, Some("script.ref,script,REJECT"))
    );
    let mut first = flow("first.example.com");
    first.protocol = Some(AppProtocol::Tls);
    assert_eq!(engine.decide(&first), Route::Pass);
    assert_eq!(engine.decide(&flow("other.org")), Route::Direct);
    // When protocol is unknown, the script outcome depends on protocol and must wait for inspection.
    assert!(engine.depends_on_protocol(&flow("a.example.com")));
}

#[cfg(feature = "script")]
#[test]
fn script_ref_resolves_names_and_ids_in_separate_namespace() {
    let cfg = config(
        r###"{
        "scripts":[{"id":"secure","name":"secure-conn","code":"function match(flow) { return flow.destination.port === 443; }"}],
        "ruleSets":[{"name":"secure-conn","rules":["DOMAIN,ordinary.example"]},
                    {"name":"protected","rules":["AND,((script.ref,SECURE),(NOT,((DOMAIN,excluded.example))))"]}],
        "rules":["# disabled: script.ref,missing,REJECT","rule.set,secure-conn,PASS","rule.set,protected,REJECT","script.ref,secure-conn,DIRECT","MATCH,PASS"]
    }"###,
    );
    let engine = Engine::new(&cfg).unwrap();
    assert_eq!(engine.decide(&flow("ordinary.example")), Route::Pass);
    assert_eq!(engine.decide(&flow("secure.example")), Route::Block);
    assert_eq!(engine.decide(&flow("excluded.example")), Route::Direct);
    let saved = serde_json::to_value(&cfg).unwrap();
    assert_eq!(saved["scripts"][0]["id"], "secure");
    assert!(saved["scripts"][0].get("type").is_none());
    assert!(saved["scripts"][0].get("rules").is_none());
}

#[cfg(feature = "script")]
#[test]
fn inline_scripts_match_as_rules_and_nested_rule_set_conditions() {
    let mut cfg = config(r#"{"rules":["MATCH,PASS"]}"#);
    let mut set = config(r#"{"ruleSets":[{"name":"web","rules":["MATCH"]}]}"#)
        .rule_sets
        .remove(0);
    set.rules =
        vec![r#"NOT,((script.inline,"flow.domain?.includes(""skip"", 0) === true"))"#.into()];
    cfg.rule_sets.push(set);
    cfg.rules = vec![
        r#"# disabled: script.inline,"flow.",REJECT"#.into(),
        r#"AND,((RULE-SET,web),(OR,((DOMAIN,other.example),(script.inline,"flow.domain?.endsWith("".example"") === true")))),REJECT"#.into(),
        r#"script.inline,"/\.example$/.test(flow.domain ?? """")",DIRECT"#.into(),
        "MATCH,PASS".into(),
    ];
    let engine = Engine::new(&cfg).unwrap();
    assert_eq!(engine.decide(&flow("test.example")), Route::Block);
    assert_eq!(engine.decide(&flow("skip.example")), Route::Direct);
    assert_eq!(engine.decide(&flow("test.org")), Route::Pass);

    cfg.rules[0] = cfg.rules[0]
        .text()
        .unwrap()
        .strip_prefix("# disabled: ")
        .unwrap()
        .into();
    let err = cfg.validate().unwrap_err();
    assert!(
        err.to_ascii_lowercase().contains("inline script"),
        "{err}"
    );
    cfg.rules.remove(0);
    cfg.rule_sets[0].rules[0] = r#"script.inline,"flow.""#.into();
    assert!(cfg.validate().unwrap_err().contains("Rule set 'web'"));
}

#[cfg(feature = "script")]
#[test]
fn named_scripts_validate_code() {
    let error = |code: &str| {
        crate::fixtures::parse(serde_json::json!({
            "scripts": [{"name": "s", "code": code}],
            "rules": ["script.ref,s,DIRECT"],
        }))
        .unwrap()
        .validate()
        .unwrap_err()
    };
    let syntax_err = error("function match(flow) {\n  return flow.(;\n}");
    assert!(
        syntax_err.starts_with("Script 's': ") && syntax_err.contains("2"),
        "{syntax_err}"
    );
    assert!(error("const x = 1;").contains("match"));
    assert!(
        config(r#"{"rules":["script.ref,s,DIRECT"]}"#)
            .validate()
            .unwrap_err()
            .contains("does not exist")
    );
    assert!(serde_json::from_str::<crate::ProxyConfig>(
        r#"{"ruleSets":[{"name":"s","type":"script","code":"function match() { return true; }"}]}"#
    ).is_err());
}

#[test]
fn rule_set_references_validate_missing_and_cycles() {
    let missing = config(r#"{"rules":["RULE-SET,missing,PASS"]}"#);
    assert!(missing.validate().unwrap_err().contains("does not exist"));
    let cycle = config(
        r#"{"ruleSets":[{"name":"a","rules":["RULE-SET,b"]},{"name":"b","rules":["RULE-SET,a"]}],"rules":[]}"#,
    );
    assert!(
        cycle
            .validate()
            .unwrap_err()
            .contains("Circular rule set reference")
    );
    let with_decision =
        config(r#"{"ruleSets":[{"name":"a","rules":["DOMAIN,example.com,REJECT"]}],"rules":[]}"#);
    let err = with_decision.validate().unwrap_err();
    assert!(err.contains("Rule set 'a'"), "{err}");
}

#[test]
fn hysteria2_configuration_defaults_alias_and_validation() {
    let node = serde_json::json!({"name":"hy", "type":"hysteria2", "server":"localhost", "port":443, "password":"user:secret"});
    let parse = |node| {
        crate::fixtures::parse(serde_json::json!({"rules":["MATCH,hy"],"proxies":[node]})).unwrap()
    };
    let cfg = parse(node.clone());
    cfg.validate().unwrap();
    Engine::new(&cfg).unwrap();
    assert!(matches!(
        &cfg.proxies[0].kind,
        ProxyKind::Hysteria2 {
            sni: None,
            skip_cert_verify: false,
            obfs_password: None,
            ..
        }
    ));
    let encoded = serde_json::to_value(&cfg).unwrap();
    assert_eq!(encoded["proxies"][0]["type"], "hysteria2");
    let mut alias = node.clone();
    alias["type"] = "hy2".into();
    assert!(serde_json::from_value::<ProxyConfig>(serde_json::json!({"proxies":[alias]})).is_err());
    for (field, value) in [
        ("password", serde_json::json!("")),
        ("password", serde_json::json!("bad\r\nvalue")),
        ("port", serde_json::json!(0)),
        ("sni", serde_json::json!("bad name")),
        ("obfsPassword", serde_json::json!("abc")),
        ("measurement", serde_json::json!(true)),
        ("port", serde_json::json!("20000-")),
        ("port", serde_json::json!("0,443")),
        ("hopInterval", serde_json::json!(4)),
    ] {
        let mut invalid = node.clone();
        invalid[field] = value;
        assert!(
            !crate::fixtures::parse(serde_json::json!({"proxies":[invalid]}))
                .is_ok_and(|c| c.validate().is_ok()),
            "{field}"
        );
    }
    let mut hopping = node.clone();
    hopping["port"] = "443,20000-20100".into();
    hopping["hopInterval"] = 10.into();
    let cfg = parse(hopping);
    cfg.validate().unwrap();
    Engine::new(&cfg).unwrap();
    let encoded = serde_json::to_value(&cfg).unwrap();
    assert_eq!(encoded["proxies"][0]["port"], "443,20000-20100");
    assert_eq!(encoded["proxies"][0]["hopIntervalSecs"], 10);
    let mut full = node;
    full["sni"] = "localhost".into();
    full["skipCertVerify"] = true.into();
    full["obfsPassword"] = "obfs-secret".into();
    Engine::new(&parse(full)).unwrap();
}

#[test]
fn parses_tuic_with_defaults_and_validates_its_fields() {
    let tuic = |extra: &str| {
        format!(
            r#"{{"proxies":[{{"name":"t","type":"tuic","server":"h.example","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","password":"p"{extra}}}],"rules":["MATCH,t"]}}"#
        )
    };
    let parsed = config(&tuic(""));
    let ProxyKind::Tuic {
        alpn,
        skip_cert_verify,
        congestion_controller,
        zero_rtt,
        sni,
        ..
    } = &parsed.proxies[0].kind
    else {
        panic!("expected tuic");
    };
    assert_eq!(alpn, &["h3"]);
    assert!(!skip_cert_verify && sni.is_none());
    assert!(!zero_rtt);
    assert_eq!(*congestion_controller, CongestionController::quic_default());
    assert!(matches!(
        &parsed.proxies[0].kind,
        ProxyKind::Tuic {
            udp_relay_mode: UdpRelayMode::Native,
            ..
        }
    ));
    assert!(Engine::new(&parsed).is_ok());

    let full = config(&tuic(
        r#","tls":{"sni":"cdn.example","alpn":["h3","h3-29"],"skipCertVerify":true},"congestion":"new-reno","udpRelayMode":"quic","zeroRtt":true"#,
    ));
    let ProxyKind::Tuic {
        skip_cert_verify,
        congestion_controller,
        udp_relay_mode,
        zero_rtt,
        ..
    } = &full.proxies[0].kind
    else {
        panic!("expected tuic");
    };
    assert!(skip_cert_verify);
    assert!(zero_rtt);
    assert_eq!(*udp_relay_mode, UdpRelayMode::Quic);
    assert_eq!(*congestion_controller, CongestionController::NewReno);

    let error = |field: &str, value: serde_json::Value| {
        let mut json: serde_json::Value = serde_json::from_str(&tuic("")).unwrap();
        if ["sni", "alpn"].contains(&field) {
            json["proxies"][0]["tls"][field] = value;
        } else {
            json["proxies"][0][field] = value;
        }
        serde_json::from_value::<ProxyConfig>(json)
            .map_err(|e| e.to_string())
            .and_then(|c| c.validate())
            .unwrap_err()
    };
    assert!(error("uuid", "x".into()).contains("UUID"));
    assert!(error("password", "".into()).contains("password"));
    assert!(error("alpn", serde_json::json!([])).contains("ALPN"));
    assert!(error("sni", "a b".into()).contains("SNI"));
    assert!(!error("port", 0.into()).is_empty());
}

#[test]
fn parses_vless_and_builds_only_valid_transports() {
    let vless = |extra: serde_json::Value| {
        let mut node = serde_json::json!({"name":"v","type":"vless","server":"h.example","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","tls":{}});
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        crate::fixtures::parse(serde_json::json!({"rules":["MATCH,v"],"proxies":[node]}))
    };
    let parsed = vless(serde_json::json!({})).unwrap();
    let ProxyKind::Vless {
        tls,
        network,
        ws_path,
        alpn,
        skip_cert_verify,
        ..
    } = &parsed.proxies[0].kind
    else {
        panic!("expected vless");
    };
    assert!(*tls && !skip_cert_verify && alpn.is_empty());
    assert_eq!((*network, ws_path.as_str()), (Network::Tcp, "/"));
    assert!(parsed.validate().is_ok());

    for flow in [vless::VISION] {
        let config = vless(serde_json::json!({"flow": flow})).unwrap();
        assert!(config.validate().is_ok());
        let serialized = serde_json::to_value(&config).unwrap();
        assert_eq!(serialized["proxies"][0]["flow"], flow);
    }
    for extra in [
        serde_json::json!({"flow": "xtls-rprx-origin"}),
        serde_json::json!({"flow": vless::VISION, "tls": false}),
        serde_json::json!({"flow": vless::VISION, "network": "ws"}),
        serde_json::json!({"flow": vless::VISION, "network": "grpc"}),
    ] {
        assert!(!vless(extra).is_ok_and(|c| c.validate().is_ok()));
    }

    for settings in [
        serde_json::json!({}),
        serde_json::json!({"capacity": 2, "maxIdleMs": 1500, "activeMs": 5000, "connectTimeoutMs": 1000}),
    ] {
        let config = vless(serde_json::json!({"prewarm": settings})).unwrap();
        config.validate().unwrap();
        let value = serde_json::to_value(&config).unwrap();
        assert!(value["proxies"][0]["prewarm"].is_object());
        crate::outbounds::build_proxy_outbound(
            &config.proxies[0],
            None,
            &Tweak::default(),
            None,
            None,
        )
        .unwrap(); // Does not spawn background tasks on an async runtime.
    }
    for extra in [
        serde_json::json!({"prewarm": {}, "tls": false}),
        serde_json::json!({"prewarm": {}, "network": "ws"}),
        serde_json::json!({"prewarm": {}, "network": "grpc"}),
        serde_json::json!({"prewarm": {"capacity": 0}}),
        serde_json::json!({"prewarm": {"capacity": 3}}),
        serde_json::json!({"prewarm": {"maxIdleMs": 0}}),
        serde_json::json!({"prewarm": {"activeMs": 60001}}),
        serde_json::json!({"prewarm": {"connectTimeoutMs": 0}}),
    ] {
        assert!(!vless(extra).is_ok_and(|c| c.validate().is_ok()));
    }

    let ws = vless(
        serde_json::json!({"transport":{"type":"ws","path":"/t","host":"cdn.example"},"tls":false}),
    )
    .unwrap();
    assert!(ws.validate().is_ok());
    for (field, value) in [
        ("uuid", serde_json::json!("nope")),
        ("wsPath", serde_json::json!("no-slash")),
        ("wsHost", serde_json::json!("a b")),
        ("sni", serde_json::json!("")),
        ("port", serde_json::json!(0)),
    ] {
        let error = vless(serde_json::json!({"network": "ws", field: value}))
            .map_err(|e| e.to_string())
            .and_then(|c| c.validate());
        assert!(error.is_err(), "{field} should be rejected");
    }
}
#[test]
fn grpc_config_is_validated_and_round_trips_with_feature_gate() {
    let raw = serde_json::json!({"proxies":[{"name":"v","type":"vless","server":"localhost","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","tls":{},"transport":{"type":"grpc","serviceName":"proxy"}}],"inbounds":[{"name":"v","type":"vless","listen":"127.0.0.1:1080","users":[{"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234"}],"transport":{"type":"grpc","serviceName":"proxy"}}]});
    let config: ProxyConfig = crate::fixtures::parse(raw.clone()).unwrap();
    let enabled = transport::Transport::Grpc {
        service_name: "proxy".into(),
    }
    .validate()
    .is_ok();
    assert_eq!(config.validate().is_ok(), enabled);
    let serialized = serde_json::to_value(&config).unwrap();
    assert_eq!(
        serialized["proxies"][0]["transport"]["serviceName"],
        "proxy"
    );
    assert_eq!(
        serialized["inbounds"][0]["transport"]["serviceName"],
        "proxy"
    );
    for field in ["proxies", "inbounds"] {
        let mut wrong = raw.clone();
        wrong[field][0]["transport"]["serviceName"] = "bad/path".into();
        assert!(
            !serde_json::from_value::<ProxyConfig>(wrong).is_ok_and(|cfg| cfg.validate().is_ok())
        );
        let mut wrong = raw.clone();
        wrong[field][0]["transport"]["type"] = "tcp".into();
        assert!(
            !serde_json::from_value::<ProxyConfig>(wrong).is_ok_and(|cfg| cfg.validate().is_ok())
        );
    }
}

#[test]
fn retired_cage_protocols_cannot_be_activated() {
    let uuid = "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234";
    for kind in ["cage", "cage-duo", "cage-quic"] {
        let proxy = serde_json::json!({
            "name": "retired", "type": kind, "server": "example.com", "port": 443,
            "uuid": uuid, "password": "secret"
        });
        assert!(
            crate::fixtures::parse(serde_json::json!({"proxies": [proxy]})).is_err(),
            "{kind}"
        );

        let inbound = serde_json::json!({
            "name": "retired", "type": kind, "listen": "127.0.0.1:443",
            "users": [{"uuid": uuid, "password": "secret"}],
            "tls": {"certificate": "server.pem", "privateKey": "server.key"}
        });
        assert!(
            crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]})).is_err(),
            "{kind}"
        );
        let shared = serde_json::json!({"inbounds":[{"name":"retired","type":kind,"users":[{"uuid":uuid,"password":"secret"}]}],"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"example.com","type":"connection","target":{"type":"inbound","name":"retired"}}],"h3":{"enabled":true}}]});
        assert!(crate::fixtures::parse(shared).is_err(), "{kind}");
    }
}

#[test]
fn adaptive_inbound_constraints() {
    let uuid = "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234";
    let mut vless = server_inbound("vless");
    vless["fallback"] = serde_json::json!("127.0.0.1:8080");
    assert!(
        serde_json::from_value::<ProxyConfig>(serde_json::json!({"inbounds":[vless]})).is_err()
    );

    let adaptive_base = serde_json::json!({"name":"adaptive","type":"adaptive","listen":"0.0.0.0:443","users":[{"uuid":uuid,"password":"secret"}],"tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"fallback":"https://ip.guide"});
    assert!(
        crate::fixtures::parse(serde_json::json!({"inbounds": [adaptive_base.clone()]}))
            .unwrap()
            .validate()
            .is_ok()
    );

    let default: ProxyConfig =
        crate::fixtures::parse(serde_json::json!({"inbounds": [adaptive_base.clone()]})).unwrap();
    assert_eq!(
        default.inbounds[0].effective_adaptive_protocols(),
        vec![
            AdaptiveProtocol::Vless,
            AdaptiveProtocol::Trojan,
            AdaptiveProtocol::Tuic,
            AdaptiveProtocol::Hysteria2
        ]
    );
    let mut retired = adaptive_base.clone();
    retired["protocols"] = serde_json::json!(["cage", "tuic"]);
    assert!(crate::fixtures::parse(serde_json::json!({"inbounds": [retired]})).is_err());

    let mut adaptive_with_zero_rtt = adaptive_base.clone();
    adaptive_with_zero_rtt["tls"]["zeroRtt"] = serde_json::json!(true);
    assert!(
        crate::fixtures::parse(serde_json::json!({"inbounds": [adaptive_with_zero_rtt]}))
            .unwrap()
            .validate()
            .is_ok()
    );

    let mut adaptive_subset = adaptive_base.clone();
    adaptive_subset["protocols"] = serde_json::json!(["trojan", "hysteria2"]);
    adaptive_subset["users"] = serde_json::json!([{"password": "secret"}]);
    assert!(
        crate::fixtures::parse(serde_json::json!({"inbounds": [adaptive_subset.clone()]}))
            .unwrap()
            .validate()
            .is_ok()
    );
    adaptive_subset["tls"]["zeroRtt"] = serde_json::json!(true);
    assert!(
        crate::fixtures::parse(serde_json::json!({"inbounds": [adaptive_subset]}))
            .unwrap()
            .validate()
            .is_err()
    );

    for patch in [
        serde_json::json!({"protocols": ["vless", "vless"]}),
        serde_json::json!({"obfsPassword": "secret"}),
        serde_json::json!({"users": [{"uuid": uuid, "password": "secret", "flow": "xtls-rprx-vision"}]}),
        serde_json::json!({"users": [{"uuid": uuid}]}),
        serde_json::json!({"tls": null}),
    ] {
        let mut entry = adaptive_base.clone();
        for (k, v) in patch.as_object().unwrap() {
            entry[k] = v.clone();
        }
        assert!(
            !serde_json::from_value::<ProxyConfig>(serde_json::json!({"inbounds":[entry]}))
                .is_ok_and(|c| c.validate().is_ok()),
            "{patch}"
        );
    }
}

#[test]
fn hysteria2_inbound_validates_auth_transport_and_masquerade() {
    let base = serde_json::json!({"name":"hy2","type":"hysteria2","listen":"127.0.0.1:443","users":[{"password":"secret"}],"tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}}});
    let validate = |entry: serde_json::Value| {
        serde_json::from_value::<ProxyConfig>(serde_json::json!({"inbounds":[entry]}))
            .map_err(|e| e.to_string())?
            .validate()
    };
    assert!(validate(base.clone()).is_ok());
    for patch in [
        serde_json::json!({"tls":null}),
        serde_json::json!({"users":[]}),
        serde_json::json!({"users":[{"password":""}]}),
        serde_json::json!({"users":[{"password":"a\nb"}]}),
        serde_json::json!({"users":[{"password":"secret"},{"password":"secret"}]}),
        serde_json::json!({"network":"ws"}),
        serde_json::json!({"network":"grpc"}),
        serde_json::json!({"obfsPassword":"abc"}),
        serde_json::json!({"masquerade":{"body":"site","status":233}}),
        serde_json::json!({"masquerade":{"body":"site","contentType":"text/html\r\nInvalid: true"}}),
        serde_json::json!({"measurement":true}),
        serde_json::json!({"tls":{"certificate":"a","privateKey":"b","alpn":["h2"]}}),
        serde_json::json!({"tls":{"certificate":"a","privateKey":"b","zeroRtt":true}}),
    ] {
        let mut entry = base.clone();
        entry
            .as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        assert!(validate(entry.clone()).is_err(), "accepted {entry}");
    }
    let mut config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"inbounds":[base.clone(),{"name":"mixed","type":"mixed","listen":"127.0.0.1:443"}]})).unwrap();
    assert!(config.validate().is_ok(), "TCP and UDP may share a port");
    let mut duplicate = config.inbounds[0].clone();
    duplicate.name = "other".into();
    config.inbounds.push(duplicate);
    assert!(config.validate().is_err());
}

#[test]
fn bypass_ports_validate_normalize_and_preserve_rule_decisions() {
    for value in [
        serde_json::json!([0]),
        serde_json::json!([-1]),
        serde_json::json!([65536]),
        serde_json::json!([1.5]),
        serde_json::json!(["443"]),
        serde_json::json!(443),
        serde_json::json!(null),
    ] {
        let parsed =
            crate::fixtures::parse(serde_json::json!({"capture":{"bypass":{"ports":value}}}));
        assert!(parsed.is_err() || parsed.unwrap().validate().is_err());
    }
    let cfg =
        config(r#"{"rules":["MATCH,REJECT"],"capture":{"bypass":{"ports":[65535,443,1,443]}}}"#);
    let engine = Engine::new(&cfg).unwrap();
    assert_eq!(engine.bypass_ports(), &[1, 443, 65535]);
    assert_eq!(engine.decide(&flow("example.com")), Route::Block);
    assert_eq!(engine.capture_ports(), vec![(0, 0), (2, 442), (444, 65534)]);
    assert_eq!(
        serde_json::to_value(&cfg).unwrap()["capture"]["bypass"]["ports"],
        serde_json::json!([65535, 443, 1, 443])
    );
    let empty = Engine::new(&config("{}")).unwrap();
    assert!(empty.bypass_ports().is_empty());
    assert_eq!(empty.capture_ports(), vec![(0, 65535)]);
}

#[tokio::test]
async fn target_family_limits_hijacked_answers_and_address_targets() {
    let engine = Engine::new(&config(
        r#"{"dns":{"hijack":["udp:53"],"upstreams":[{"name":"dns","type":"udp","server":"127.0.0.1"}]},"rules":["DOMAIN-SUFFIX,v4.example,v4","DOMAIN-SUFFIX,v6.example,v6","MATCH,DIRECT"],"proxies":[{"name":"v4","type":"socks5","server":"127.0.0.1","port":1,"targetFamily":"ipv4"},{"name":"v6","type":"socks5","server":"127.0.0.1","port":1,"targetFamily":"ipv6"}]}"#,
    ))
    .unwrap();
    let dns = engine.dns().unwrap();
    assert_eq!(dns.families("www.v4.example"), (true, false));
    assert_eq!(dns.families("v6.example."), (false, true));
    assert_eq!(dns.families("other.example"), (true, true));

    for (index, host, refused) in [
        (0, "2001:db8::1", true),
        (0, "127.0.0.1", false),
        (1, "127.0.0.1", true),
    ] {
        let outbound = engine.select(Route::Proxy(index)).unwrap().outbound;
        let target = outbound::Target {
            host: host.into(),
            port: 443,
        };
        let result = outbound
            .connect_tcp(&target, outbound::Exit::default())
            .await;
        assert_eq!(
            matches!(result, Err(outbound::Error::Unsupported)),
            refused,
            "{index} {host}"
        );
    }
}

#[test]
fn disabled_rules_preserve_config_and_skip_matching_without_shifting_identity() {
    let mut config = config(
        r##"{"rules":["# comment","","# disabled: MATCH,REJECT","DOMAIN,example.com,DIRECT","MATCH,REJECT"]}"##,
    );
    let original = config.rules.clone();
    let engine = super::Engine::new(&config).unwrap();
    let descriptor = flow("example.com");
    let (route, text) = engine.decide_with_rule(&descriptor);
    assert_eq!(route, super::Route::Direct);
    assert_eq!(text, Some("DOMAIN,example.com,DIRECT"));
    let identity = engine.rule_identity(text).unwrap();
    assert_eq!(identity.text, "DOMAIN,example.com,DIRECT");
    assert_eq!(engine.decide(&flow("other.example")), super::Route::Block);
    assert_eq!(config.rules, original);
    let loaded: super::ProxyConfig =
        serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
    assert_eq!(loaded.rules, original);
    config.rules[2] = "MATCH,REJECT".into();
    assert_eq!(
        super::Engine::new(&config).unwrap().decide(&descriptor),
        super::Route::Block
    );
    config.rules[2] = "# disabled: MATCH,REJECT".into();
    let restored = super::Engine::new(&config).unwrap();
    assert_eq!(
        restored
            .rule_identity(restored.decide_with_rule(&descriptor).1)
            .unwrap(),
        identity
    );
    config.rules = vec!["# disabled: RULE-SET,missing,missing".into()];
    assert_eq!(
        super::Engine::new(&config)
            .unwrap()
            .decide_with_rule(&descriptor),
        (super::Route::Direct, None)
    );
}

#[test]
fn disabled_rules_bypass_warnings_use_visible_rule_numbers() {
    let cfg = config(
        r##"{"rules":["# comment","","# disabled: IP-CIDR,10.0.0.0/8,REJECT","IP-CIDR,10.1.0.0/16,DIRECT"],"capture":{"bypass":{"cidrs":["10.0.0.0/8"]}}}"##,
    );
    let warnings = cfg.bypass_warnings();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].starts_with("Rule #2 "));
}

#[tokio::test]
async fn fake_ip_flows_decide_by_mapped_domain_and_stay_captured() {
    use outbound::{Exit, Target};
    let mut cfg = config(
        r#"{"dns":{"hijack":["udp:53"],"timeoutMs":200,"fakeIp":{"enabled":true,"mode":"all","ipv4Range":"240.0.6.0/24"},"upstreams":[{"name":"dns","type":"udp","server":"127.0.0.1","port":9}]},"rules":["DOMAIN-SUFFIX,proxied.test,hk","DOMAIN-SUFFIX,passed.test,PASS","MATCH,DIRECT"],"classifiers":[{"when":"DOMAIN-SUFFIX,proxied.test","set":{"proxied":true}},{"when":"TAG,proxied","set":{"tracked":true}}],"capture":{"bypass":{"cidrs":["240.0.0.0/8"]}},"proxies":[{"name":"hk","type":"socks5","server":"proxy.fake-ip.test","port":1080}]}"#,
    );
    let engine = Engine::new(&cfg).unwrap();
    let range: ipnet::IpNet = "240.0.6.0/24".parse().unwrap();
    engine.activate_network_settings();
    assert_eq!(engine.fake_ip_ranges(), [range]);
    assert!(!engine.bypass_cidr().iter().any(|net| net.contains(&range)));
    assert!(
        engine
            .bypass_cidr()
            .iter()
            .any(|net| net.contains(&"240.0.7.1".parse::<std::net::IpAddr>().unwrap()))
    );

    let session = engine
        .dns()
        .unwrap()
        .outbound()
        .udp_session(Exit::default())
        .await
        .unwrap();
    let server = Target {
        host: "127.0.0.1".into(),
        port: 53,
    };
    // For a single A-record answer, the IPv4 address sits at the end of the packet.
    let resolve = async |name: &str| {
        session
            .send_to(&server, &dns::lookup::request(name, None).unwrap())
            .await
            .unwrap();
        let (_, reply) = session.recv_from().await.unwrap();
        let answers = u16::from_be_bytes([reply[6], reply[7]]);
        (answers == 1).then(|| {
            std::net::IpAddr::from(<[u8; 4]>::try_from(&reply[reply.len() - 4..]).unwrap())
        })
    };
    // Proxy server hostnames are not assigned Fake IP addresses.
    assert_eq!(resolve("proxy.fake-ip.test.").await, None);
    let proxied = resolve("www.proxied.test.").await.unwrap();
    let passed = resolve("www.passed.test.").await.unwrap();
    assert!(range.contains(&proxied) && range.contains(&passed));

    let at = |address: std::net::IpAddr| {
        let mut flow = flow("");
        flow.domain = None;
        flow.destination.host = address.to_string();
        flow
    };
    let (hinted, route, rule) = engine.hinted(&at(proxied)).unwrap();
    assert_eq!(hinted.domain.as_deref(), Some("www.proxied.test"));
    assert_eq!(hinted.domain_source, Some(DomainSource::FakeIp));
    assert_eq!(
        hinted.tags.get("tracked"),
        Some(&flow::TagValue::Bool(true))
    );
    assert_eq!(
        (route, rule),
        (Route::Proxy(0), Some("DOMAIN-SUFFIX,proxied.test,hk"))
    );
    // Fake IPs cannot be handed back to the OS, so PASS becomes Direct; unmapped addresses are blocked.
    assert_eq!(engine.decide(&at(passed)), Route::Direct);
    assert_eq!(
        engine.decide_with_rule(&at("240.0.6.250".parse().unwrap())),
        (Route::Block, Some(super::engine::FAKE_IP_RULE))
    );
    for (mode, expected, label) in [
        ("global", Route::Proxy(0), "Global mode"),
        ("direct", Route::Direct, "Direct mode"),
    ] {
        cfg.routing = Some(
            serde_json::from_value(serde_json::json!({"mode":mode,"global":{"outbound":"hk"}}))
                .unwrap(),
        );
        let next = Engine::new(&cfg).unwrap();
        assert_eq!(next.decide_with_rule(&at(proxied)), (expected, Some(label)));
        assert_eq!(
            next.hinted(&at(proxied)).unwrap().0.domain.as_deref(),
            Some("www.proxied.test")
        );
        assert_eq!(
            next.decide_with_rule(&at("240.0.6.250".parse().unwrap())),
            (Route::Block, Some(super::engine::FAKE_IP_RULE))
        );
    }
}

#[test]
fn warp_l4_is_a_proxy_with_groups_rules_and_upstream() {
    let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"rules":["NETWORK,TCP,choice"],"proxies":[{"name":"warp","type":"warp-l4","dialer":"entry","account":{"acceptTerms":true,"storage":"memory","type":"auto"}},{"name":"entry","type":"socks5","server":"127.0.0.1","port":1080}],"groups":[{"name":"choice","type":"select","source":{"type":"all"},"selected":"warp"}]})).unwrap();
    config.validate().unwrap();
    config.outbounds().unwrap();
    let encoded = serde_json::to_value(&config).unwrap();
    let proxy = &encoded["proxies"][0];
    assert_eq!(proxy["type"], "warp-l4");
    assert_eq!(proxy["server"], "162.159.198.1");
    assert_eq!(proxy["port"], 443);
    assert!(
        encoded
            .get("endpoints")
            .is_none_or(|v| v.as_array().unwrap().is_empty())
    );
    let restored: ProxyConfig = crate::fixtures::parse(encoded).unwrap();
    restored.validate().unwrap();
}

#[test]
fn warp_l4_validates_registration_credentials_and_measurement() {
    let valid = serde_json::json!({"name":"warp", "type":"warp-l4", "acceptTerms":true});
    for (key, value) in [
        ("acceptTerms", serde_json::json!(false)),
        ("measurement", serde_json::json!(true)),
        ("server", serde_json::json!("")),
        ("port", serde_json::json!(0)),
        ("license", serde_json::json!("invalid key")),
        ("privateKey", serde_json::json!("bad")),
        ("peerPublicKey", serde_json::json!("bad")),
    ] {
        let mut proxy = valid.clone();
        proxy[key] = value;
        assert!(
            !crate::fixtures::parse(serde_json::json!({"proxies":[proxy]}))
                .is_ok_and(|c| c.validate().is_ok()),
            "{key}"
        );
    }
    // When both keys are provided, their contents are still validated and cannot be mixed with auto-registration options.
    for accept in [false, true] {
        assert!(!serde_json::from_value::<ProxyConfig>(serde_json::json!({"proxies":[{"name":"warp","type":"warp-l4","account":{"privateKey":"bad","peerPublicKey":"bad","type":"manual","acceptTerms":accept}}]})).is_ok_and(|c|c.validate().is_ok()));
    }
}

#[test]
fn cable_ws_carrier_round_trips_through_engine_config() {
    for access in ["direct", "cdn"] {
        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "proxies": [{
                "name": "cable", "type": "cage-cable", "server": "localhost", "port": 443,
                "uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234", "psk": "42".repeat(32),
                "access": access, "carrier": "ws", "h3Datagram": false
            }]
        }))
        .unwrap();
        config.validate().unwrap();
        let saved = serde_json::to_value(&config).unwrap();
        assert_eq!(saved["proxies"][0]["carrier"], "ws");
        assert_eq!(
            saved["proxies"][0]["access"].as_str().unwrap_or("direct"),
            access
        );
        assert_eq!(
            saved["proxies"][0]["h3Datagram"].as_bool().unwrap_or(false),
            false
        );
    }
}

#[test]
#[cfg(feature = "ech")]
fn cable_ech_discovery_requires_an_encrypted_independent_backend() {
    fn config_with_backend(kind: &str, outbound: &str) -> ProxyConfig {
        let mut upstream = serde_json::json!({
            "name": "bootstrap", "type": kind, "bootstrap": ["192.0.2.53"], "outbound": outbound
        });
        if kind == "doh" {
            upstream["url"] = "https://resolver.example.net/dns-query".into();
        } else {
            upstream["server"] = "192.0.2.53".into();
        }
        serde_json::from_value(serde_json::json!({"dns":{"upstreams":[upstream]},"proxies":[{"name":"cable","type":"cage-cable","server":"node.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","psk":"42".repeat(32),"tls":{"ech":{"type":"dns","upstream":"bootstrap"}}}]})).unwrap()
    }
    assert!(config_with_backend("doh", "DIRECT").outbounds().is_ok());
    assert!(
        config_with_backend("udp", "DIRECT")
            .outbounds()
            .err()
            .unwrap()
            .contains("encrypted DNS")
    );
    assert!(
        config_with_backend("doh", "cable")
            .outbounds()
            .err()
            .unwrap()
            .contains("Circular dialer reference")
    );
}

#[test]
#[cfg(feature = "ech")]
fn node_level_ech_supports_all_tls_protocols_and_rejects_incompatible_configs() {
    // 1. Nested ech object (default enabled=true) & tlsVerifyName round-trip cleanly.
    let cable_json = serde_json::json!({"dns":{"upstreams":[{"name":"doh-ech","type":"doh","url":"https://resolver.example.net/dns-query","bootstrap":["192.0.2.53"],"outbound":"DIRECT"}]},"proxies":[{"name":"cable","type":"cage-cable","server":"node.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","psk":"42".repeat(32),"dns":{"dnssec":true},"tls":{"ech":{"type":"dns","upstream":"doh-ech"},"verifyName":"verify.example.com"}}]});
    let cable_cfg: ProxyConfig = crate::fixtures::parse(cable_json).unwrap();
    cable_cfg.validate().unwrap();
    let saved = serde_json::to_value(&cable_cfg).unwrap();
    assert_eq!(saved["proxies"][0]["tls"]["ech"]["enabled"].as_bool().unwrap_or(true), true);
    assert_eq!(saved["proxies"][0]["tls"]["ech"]["upstream"], "doh-ech");
    assert_eq!(saved["proxies"][0]["tls"]["verifyName"], "verify.example.com");
    assert!(cable_cfg.outbounds().is_ok());

    // 2. General TLS & QUIC protocols accept node-level ech + tlsVerifyName with encrypted DNS backend.
    let dns = serde_json::json!({
        "upstreams": [{
            "name": "doh-ech", "type": "doh",
            "url": "https://resolver.example.net/dns-query",
            "bootstrap": ["192.0.2.53"], "outbound": "DIRECT"
        }]
    });
    let ech_dns = serde_json::json!({"type":"dns","enabled":true,"upstream":"doh-ech"});
    let valid_nodes = [
        serde_json::json!({"name":"h1","type":"http","server":"p.example.com","port":443,"protocol":{"type":"h1","tls":{"ech":ech_dns,"verifyName":"v.example.com"}}}),
        serde_json::json!({"name":"h2","type":"http","server":"p.example.com","port":443,"protocol":{"type":"h2","tls":{"ech":ech_dns,"verifyName":"v.example.com"}}}),
        serde_json::json!({"name":"h3","type":"http","server":"p.example.com","port":443,"protocol":{"type":"h3","tls":{"ech":ech_dns,"verifyName":"v.example.com"}}}),
        serde_json::json!({"name":"vless","type":"vless","server":"p.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","tls":{"ech":ech_dns,"verifyName":"v.example.com"}}),
        serde_json::json!({"name":"trojan","type":"trojan","server":"p.example.com","port":443,"password":"secret","tls":{"ech":ech_dns,"verifyName":"v.example.com"}}),
        serde_json::json!({"name":"anytls","type":"anytls","server":"p.example.com","port":443,"password":"secret","tls":{"ech":ech_dns,"verifyName":"v.example.com"}}),
        serde_json::json!({"name":"tuic","type":"tuic","server":"p.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","password":"secret","tls":{"ech":ech_dns,"verifyName":"v.example.com"}}),
        serde_json::json!({"name":"hy2","type":"hysteria2","server":"p.example.com","port":443,"password":"secret","tls":{"ech":ech_dns,"verifyName":"v.example.com"}}),
        // Disabled ECH preserves saved fields without blocking skipCertVerify, Vision, 0-RTT, or missing DNS backend.
        serde_json::json!({"name":"vision-off","type":"vless","flow":"xtls-rprx-vision","server":"p.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","tls":{"skipCertVerify":true,"ech":{"enabled":false,"type":"dns","upstream":"missing-dns"}}}),
        serde_json::json!({"name":"tuic-off","type":"tuic","zeroRtt":true,"server":"p.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","password":"secret","tls":{"ech":{"enabled":false,"configList":"AAAA","type":"config-list"}}}),
    ];
    for node in valid_nodes {
        let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "dns": dns, "proxies": [node]
        }))
        .unwrap();
        cfg.validate().unwrap();
        cfg.outbounds().unwrap();
    }

    // 3. Incompatible combinations are rejected upfront.
    let invalid_nodes = [
        // Non-TLS protocols with ECH
        (
            serde_json::json!({"name":"s5","type":"socks5","server":"p.example.com","port":1080,"ech":ech_dns}),
            "TLS",
        ),
        (
            serde_json::json!({"name":"h1-plain","type":"http","server":"p.example.com","port":8080,"protocol":{"type":"h1"},"ech":ech_dns}),
            "TLS",
        ),
        (
            serde_json::json!({"name":"vless-plain","type":"vless","server":"p.example.com","port":80,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","tls":false,"ech":ech_dns}),
            "TLS",
        ),
        // Non-TLS protocols / empty / invalid tlsVerifyName
        (
            serde_json::json!({"name":"s5-verify","type":"socks5","server":"p.example.com","port":1080,"tlsVerifyName":"v.example.com"}),
            "tlsVerifyName",
        ),
        (
            serde_json::json!({"name":"h1-verify","type":"http","server":"p.example.com","port":8080,"tlsVerifyName":"v.example.com"}),
            "tlsVerifyName",
        ),
        (
            serde_json::json!({"name":"vless-verify-empty","type":"vless","server":"p.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","tls":{"verifyName":"   "}}),
            "cannot be empty",
        ),
        (
            serde_json::json!({"name":"vless-verify-bad","type":"vless","server":"p.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","tls":{"verifyName":"bad name!"}}),
            "invalid",
        ),
        // skipCertVerify with ECH
        (
            serde_json::json!({"name":"trojan-insec","type":"trojan","server":"p.example.com","port":443,"password":"secret","tls":{"skipCertVerify":true,"ech":ech_dns}}),
            "certificate",
        ),
        // VLESS Vision with ECH
        (
            serde_json::json!({"name":"vision","type":"vless","flow":"xtls-rprx-vision","server":"p.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","tls":{"ech":ech_dns}}),
            "Vision",
        ),
        // QUIC 0-RTT with ECH
        (
            serde_json::json!({"name":"tuic-0rtt","type":"tuic","zeroRtt":true,"server":"p.example.com","port":443,"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","password":"secret","tls":{"ech":ech_dns}}),
            "0-RTT",
        ),
        // Both configList and dns, or neither when enabled
        (
            serde_json::json!({"name":"both","type":"trojan","server":"p.example.com","port":443,"password":"secret","tls":{"ech":{"configList":"AAAA","type":"config-list","upstream":"doh-ech"}}}),
            "manual configList or DNS",
        ),
        (
            serde_json::json!({"name":"empty","type":"trojan","server":"p.example.com","port":443,"password":"secret","tls":{"ech":{"enabled":true,"type":"dns"}}}),
            "configList or dns",
        ),
    ];
    for (node, expected) in invalid_nodes {
        if let Ok(cfg)=serde_json::from_value::<ProxyConfig>(serde_json::json!({"dns":dns,"proxies":[node]})){
            let err=cfg.validate().unwrap_err();assert!(err.contains(expected),"expected '{expected}' in '{err}'");
        }
    }

    // 4. Server tls.ech validation across inbound types, enabled=false, Vision, and QUIC 0-RTT.
    let ech_tls = |enabled: bool, zero_rtt: bool| {
        let mut tls=serde_json::json!({
            "cert":{"type":"file","certificate":"/tmp/cert.pem","privateKey":"/tmp/key.pem"},
            "ech": {
                "enabled": enabled,
                "publicCertificate": "/tmp/pub.pem",
                "publicPrivateKey": "/tmp/pub.key",
                "keys": [{"config": "/tmp/ech.bin", "privateKey": "/tmp/ech.key", "retry": true}]
            }
        });if zero_rtt{tls["zeroRtt"]=true.into();}tls
    };
    for (kind, user) in [
        (
            "http",
            serde_json::json!({"uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234", "password": "secret"}),
        ),
        (
            "vless",
            serde_json::json!({"uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234"}),
        ),
        ("trojan", serde_json::json!({"password": "secret"})),
        ("anytls", serde_json::json!({"password": "secret"})),
        (
            "tuic",
            serde_json::json!({"uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234", "password": "secret"}),
        ),
        ("hysteria2", serde_json::json!({"password": "secret"})),
    ] {
        let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "inbounds": [{
                "name": format!("in-{kind}"), "type": kind, "listen": "127.0.0.1:443",
                "users": [user], "tls": ech_tls(true, false)
            }]
        }))
        .unwrap();
        cfg.validate()
            .unwrap_or_else(|e| panic!("inbound {kind} should accept tls.ech: {e}"));
    }
    // Disabled tls.ech allows Vision and QUIC 0-RTT.
    let vision_disabled: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "inbounds": [{
            "name": "in-vision-off", "type": "vless", "listen": "127.0.0.1:443",
            "users": [{"uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234", "flow": "xtls-rprx-vision"}],
            "tls": ech_tls(false, false)
        }]
    }))
    .unwrap();
    vision_disabled.validate().unwrap();

    let zero_rtt_disabled: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "inbounds": [{
            "name": "in-0rtt-off", "type": "tuic", "listen": "127.0.0.1:443",
            "users": [{"uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234", "password": "secret"}],
            "tls": ech_tls(false, true)
        }]
    }))
    .unwrap();
    zero_rtt_disabled.validate().unwrap();

    let vision_inbound: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "inbounds": [{
            "name": "in-vision", "type": "vless", "listen": "127.0.0.1:443",
            "users": [{"uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234", "flow": "xtls-rprx-vision"}],
            "tls": ech_tls(true, false)
        }]
    }))
    .unwrap();
    assert!(vision_inbound.validate().unwrap_err().contains("Vision"));

    let zero_rtt_inbound: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "inbounds": [{
            "name": "in-0rtt", "type": "tuic", "listen": "127.0.0.1:443",
            "users": [{"uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234", "password": "secret"}],
            "tls": ech_tls(true, true)
        }]
    }))
    .unwrap();
    assert!(zero_rtt_inbound.validate().unwrap_err().contains("0-RTT"));
}

#[test]
fn quic_controller_defaults_and_explicit_overrides_round_trip() {
    use config_model::CongestionController;

    assert_eq!(
        cage_cable::Congestion::default(),
        cage_cable::Congestion::Taut
    );

    for (kind, default) in [
        ("cage-cable", CongestionController::Taut),
        ("tuic", CongestionController::quic_default()),
    ] {
        for explicit in [
            None,
            Some(CongestionController::Cubic),
            Some(CongestionController::Bbr2),
        ] {
            let mut proxy = serde_json::json!({
                "name": "proxy", "type": kind, "server": "localhost", "port": 443,
                "uuid": "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234"
            });
            if kind == "cage-cable" {
                proxy["psk"] = "42".repeat(32).into();
            } else {
                proxy["password"] = "secret".into();
            }
            let mut inbound =
                serde_json::json!({"name": "inbound", "type": kind, "listen": "127.0.0.1:8443"});
            if let Some(controller) = explicit {
                let value = serde_json::to_value(controller).unwrap();
                proxy["congestion"] = value.clone();
                inbound["congestion"] = value;
            }
            let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({
                "proxies": [proxy], "inbounds": [inbound]
            }))
            .unwrap();
            let expected = explicit.unwrap_or(default);
            assert_eq!(
                config.inbounds[0].effective_congestion_controller(),
                expected,
                "{kind}"
            );
            let saved = serde_json::to_value(&config).unwrap();
            assert_eq!(
                saved["proxies"][0]
                    .get("congestion")
                    .cloned()
                    .unwrap_or(serde_json::to_value(default).unwrap()),
                serde_json::to_value(expected).unwrap(),
                "{kind}"
            );
            assert_eq!(
                saved["inbounds"][0].get("congestion"),
                explicit.map(|v| serde_json::to_value(v).unwrap()).as_ref(),
                "{kind}"
            );
            let restored: ProxyConfig = crate::fixtures::parse(saved).unwrap();
            assert_eq!(
                restored.inbounds[0].effective_congestion_controller(),
                expected,
                "{kind}"
            );
        }
    }
}

#[test]
fn cable_cleartext_origin_requires_cdn_only_and_inner_encryption() {
    let origin = serde_json::json!({"name":"origin","type":"cage-cable","listen":"127.0.0.1:8443","access":"cdn","serviceId":"edge.example.com","users":[{"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234","psk":"42".repeat(32)}]});
    let validate = |inbound| {
        crate::fixtures::parse(serde_json::json!({"inbounds": [inbound]}))
            .unwrap()
            .validate()
    };
    let mut insecure = origin.clone();
    insecure["requireInnerEncryption"] = serde_json::json!(false);
    assert!(crate::fixtures::parse(serde_json::json!({"inbounds": [insecure]})).is_err());
    validate(origin.clone()).unwrap();
    for patch in [
        serde_json::json!({"access": "direct"}),
        serde_json::json!({"access": ["direct", "cdn"]}),
    ] {
        let mut inbound = origin.clone();
        inbound
            .as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        assert!(validate(inbound).is_err(), "{patch}");
    }
}

#[test]
fn tcp_udp_port_conflicts() {
    let quic = server_inbound("tuic");
    let dual = server_inbound("vless");
    let mixed = serde_json::json!({"name":"mixed","type":"mixed","listen":"0.0.0.0:443"});
    let conflict: ProxyConfig =
        crate::fixtures::parse(serde_json::json!({"inbounds":[dual,mixed.clone()]})).unwrap();
    assert!(conflict.validate().is_err());
    let quic_plus_mixed: ProxyConfig =
        crate::fixtures::parse(serde_json::json!({"inbounds":[quic,mixed]})).unwrap();
    assert!(quic_plus_mixed.validate().is_ok());
}

#[test]
fn user_rates_must_match_across_inbounds() {
    let mut config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"inbounds":[
        {"name":"a","type":"vless","listen":"127.0.0.1:12345","users":[{"id":"same","uuid":"11111111-1111-1111-1111-111111111111","rateLimit":{"upload":100,"download":200}}]},
        {"name":"b","type":"vless","listen":"127.0.0.1:12346","users":[{"id":"same","uuid":"22222222-2222-2222-2222-222222222222","rateLimit":{"upload":"800bps","download":"1.6 kbps"}}]}
    ]})).unwrap();
    config.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&config).unwrap()["inbounds"][1]["users"][0]["rateLimit"],
        serde_json::json!({"upload":"800bps","download":"1.6 kbps"})
    );
    config.inbounds[1].users[0]
        .rate_limit
        .as_mut()
        .unwrap()
        .download = Some(config_model::Rate::Number(300));
    assert!(
        config
            .validate()
            .unwrap_err()
            .contains("conflicting rateLimit")
    );
    config.inbounds[1].users[0]
        .rate_limit
        .as_mut()
        .unwrap()
        .download = Some(config_model::Rate::Text("fast".into()));
    assert!(
        config
            .validate()
            .unwrap_err()
            .contains("Download rate limit")
    );
}

#[test]
fn root_preserves_schema_and_rejects_unknown_fields() {
    let document =
        serde_json::json!({"$schema":"https://example.test/schema.json","rules":["MATCH,DIRECT"]});
    let config: ProxyConfig = crate::fixtures::parse(document.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(config).unwrap()["$schema"],
        document["$schema"]
    );
    assert!(crate::fixtures::parse(serde_json::json!({"unknown": true})).is_err());
    assert!(crate::fixtures::parse(serde_json::json!({"providerResources": {}})).is_err());
}

#[tokio::test]
async fn dns_traffic_rules_route_each_question_and_isolate_cached_answers() {
    use outbound::{Exit, Target, origin::Origin};
    use std::{sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
    };

    fn answer(mut request: Vec<u8>, address: [u8; 4]) -> Vec<u8> {
        request[2..4].copy_from_slice(&[0x81, 0x80]);
        request[6..8].copy_from_slice(&1u16.to_be_bytes());
        request.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        request.extend_from_slice(&address);
        request
    }

    let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = direct.local_addr().unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let direct_task = tokio::spawn(async move {
        let mut buffer = [0; 512];
        loop {
            let (size, peer) = direct.recv_from(&mut buffer).await.unwrap();
            let reply = answer(buffer[..size].to_vec(), [192, 0, 2, 1]);
            direct.send_to(&reply, peer).await.unwrap();
        }
    });
    let proxy_task = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
        }
        assert!(
            String::from_utf8(header)
                .unwrap()
                .starts_with(&format!("CONNECT {upstream} "))
        );
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let wire = dns::read_frame(&mut stream).await.unwrap().unwrap();
        dns::write_frame(&mut stream, &answer(wire, [192, 0, 2, 2]))
            .await
            .unwrap();
    });

    let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({"dns":{"hijack":["tcp:53"],"routing":{"mode":"traffic-rules"},"timeoutMs":1000,"upstreams":[{"name":"local","type":"udp","server":"127.0.0.1","port":upstream.port()}]},"rules":["DOMAIN,blocked.test,REJECT","AND,((DOMAIN,shared.test),(TAG,browser)),test-proxy","MATCH,DIRECT"],"classifiers":[{"when":"PROCESS-NAME,test-browser","set":{"browser":true}}],"proxies":[{"name":"test-proxy","type":"http","server":"127.0.0.1","port":proxy_addr.port()}]})).unwrap();
    let engine = Engine::new(&cfg).unwrap();
    let capture = engine.direct();
    let target = Target {
        host: "198.51.100.53".into(),
        port: 53,
    };
    let mut descriptor = flow("");
    descriptor.destination = Endpoint {
        host: target.host.clone(),
        port: target.port,
    };
    descriptor.application = Some(
        serde_json::from_value(serde_json::json!({
            "executable":"/usr/bin/test-browser"
        }))
        .unwrap(),
    );
    assert_eq!(
        engine.decide_with_rule(&descriptor),
        (Route::Direct, Some("DNS"))
    );

    let mut browser = outbound::origin::scope(
        Arc::new(Origin {
            dns_flow: Some(Box::new(descriptor)),
            ..Origin::default()
        }),
        capture.connect_tcp(&target, Exit::default()),
    )
    .await
    .unwrap();
    let mut unknown = capture.connect_tcp(&target, Exit::default()).await.unwrap();
    async fn query(stream: &mut outbound::BoxStream, name: &str) -> Vec<u8> {
        let request = dns::lookup::request(name, None).unwrap();
        dns::write_frame(stream, &request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), dns::read_frame(stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }

    let proxied = std::net::IpAddr::from([192, 0, 2, 2]);
    let local = std::net::IpAddr::from([192, 0, 2, 1]);
    assert_eq!(
        dns::lookup::addresses(&query(&mut browser, "shared.test").await).unwrap(),
        [proxied]
    );
    assert_eq!(
        dns::lookup::addresses(&query(&mut unknown, "shared.test").await).unwrap(),
        [local]
    );
    assert_eq!(
        dns::lookup::addresses(&query(&mut browser, "direct.test").await).unwrap(),
        [local]
    );
    assert_eq!(query(&mut browser, "blocked.test").await[3] & 0x0f, 5);
    assert_eq!(
        dns::lookup::addresses(&query(&mut browser, "shared.test").await).unwrap(),
        [proxied]
    );
    direct_task.abort();
    proxy_task.await.unwrap();
}

#[test]
fn ingress_config_validation_and_matching() {
    assert_eq!(
        normalize_hostname_pattern("API.Example.COM.").unwrap(),
        "api.example.com"
    );
    assert_eq!(
        normalize_hostname_pattern("*.Example.COM").unwrap(),
        "*.example.com"
    );
    assert!(normalize_hostname_pattern("*.*.example.com").is_err());
    assert!(normalize_hostname_pattern("foo.*.example.com").is_err());
    assert!(matches_hostname("*.example.com", "api.example.com"));
    assert!(!matches_hostname("*.example.com", "a.b.example.com"));
    assert!(!matches_hostname("*.example.com", "example.com"));
    assert!(hostname_patterns_overlap(
        "*.example.com",
        "api.example.com"
    ));
    assert!(!hostname_patterns_overlap(
        "*.example.com",
        "a.b.example.com"
    ));
    assert_eq!(
        normalize_http_host("API.Example.COM:8443").as_deref(),
        Some("api.example.com")
    );
    assert_eq!(normalize_http_host("[::1]:443").as_deref(), Some("::1"));
    assert!(matches_http_path(Some("/api"), None, "/api?x=1"));
    assert!(!matches_http_path(Some("/api"), None, "/api/v1"));
    assert!(matches_http_path(None, Some("/ws"), "/ws/stream?a=b"));

    let uuid = "01234567-89ab-cdef-0123-456789abcdef";
    let valid = serde_json::json!({"inbounds":[{"name":"http-proxy","type":"http","users":[{"uuid":uuid,"password":"secret"}]},{"name":"legacy-adaptive","type":"adaptive","protocols":["vless","trojan"],"users":[{"uuid":uuid,"password":"secret"}]},{"name":"cable","type":"cage-cable","serviceId":"api.example.com","users":[{"uuid":uuid,"psk":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]},{"name":"vless-ws","type":"vless","users":[{"uuid":uuid}],"transport":{"type":"ws","path":"/ws"}}],"ingress":[{"name":"public-443","listen":["0.0.0.0:443","[::]:443"],"tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"proxy.example.com","type":"connection","target":{"type":"inbound","name":"http-proxy"}},{"sni":"legacy.example.com","type":"connection","target":{"type":"inbound","name":"legacy-adaptive"}},{"sni":"tcp.example.com","type":"connection","target":{"type":"upstream","address":"127.0.0.1:9443"}},{"sni":"api.example.com","host":"api.example.com","path":{"type":"exact","value":"/api.v1.SyncService/Stream"},"type":"http","target":{"type":"inbound","name":"cable"}},{"host":"api.example.com","type":"http","target":{"type":"upstream","origin":"http://127.0.0.1:8080"}},{"host":"ws.example.com","type":"http","target":{"type":"inbound","name":"vless-ws"},"path":{"type":"prefix","value":"/ws"}},{"host":"*.blog.example.com","type":"http","target":{"type":"upstream","origin":"https://127.0.0.1:8443"}}],"fallback":"http://127.0.0.1:8081"}]});
    let parsed: ProxyConfig = crate::fixtures::parse(valid).unwrap();
    assert!(parsed.validate().is_ok(), "{:?}", parsed.validate());

    // Referenced inbound must not declare its own tls.
    let bad_inbound_tls = serde_json::json!({"inbounds":[{"name":"trojan-in","type":"trojan","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"users":[{"password":"secret"}]}],"ingress":[{"name":"edge","listen":"0.0.0.0:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"a.example.com","type":"connection","target":{"type":"inbound","name":"trojan-in"}}]}]});
    assert!(
        crate::fixtures::parse(bad_inbound_tls)
            .unwrap()
            .validate()
            .is_err()
    );

    // Adaptive with UDP protocols (tuic/hysteria2) rejected in TCP-only Phase 1.
    let bad_adaptive_udp = serde_json::json!({"inbounds":[{"name":"all-adaptive","type":"adaptive","users":[{"uuid":uuid,"password":"secret"}]}],"ingress":[{"name":"edge","listen":"0.0.0.0:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"a.example.com","type":"connection","target":{"type":"inbound","name":"all-adaptive"}}]}]});
    assert!(
        crate::fixtures::parse(bad_adaptive_udp)
            .unwrap()
            .validate()
            .is_err()
    );

    // Adaptive cannot be used in HTTP request-level routes.
    let bad_adaptive_http = serde_json::json!({"inbounds":[{"name":"tcp-adaptive","type":"adaptive","protocols":["vless","trojan"],"users":[{"uuid":uuid,"password":"secret"}]}],"ingress":[{"name":"edge","listen":"0.0.0.0:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"host":"a.example.com","type":"http","target":{"type":"inbound","name":"tcp-adaptive"}}]}]});
    assert!(
        crate::fixtures::parse(bad_adaptive_http)
            .unwrap()
            .validate()
            .is_err()
    );

    // Connection-level rule overlapping HTTP-level rule SNI is rejected.
    let bad_overlap = serde_json::json!({"inbounds":[{"name":"anytls-in","type":"anytls","users":[{"password":"secret"}]}],"ingress":[{"name":"edge","listen":"0.0.0.0:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"*.example.com","type":"connection","target":{"type":"inbound","name":"anytls-in"}},{"host":"api.example.com","type":"http","target":{"type":"upstream","origin":"http://127.0.0.1:8080"}}]}]});
    assert!(
        crate::fixtures::parse(bad_overlap)
            .unwrap()
            .validate()
            .is_err()
    );

    // Port conflict between ingress and standalone TCP inbound is rejected; UDP-only inbound on same port is allowed.
    let port_conflict = serde_json::json!({"inbounds":[{"name":"mixed","type":"mixed","listen":"127.0.0.1:443"}],"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"fallback":"http://127.0.0.1:8080"}]});
    assert!(
        crate::fixtures::parse(port_conflict)
            .unwrap()
            .validate()
            .is_err()
    );

    let tcp_udp_share = serde_json::json!({"inbounds":[{"name":"hy2","type":"hysteria2","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"users":[{"password":"secret"}]}],"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"fallback":"http://127.0.0.1:8080"}]});
    assert!(
        crate::fixtures::parse(tcp_udp_share)
            .unwrap()
            .validate()
            .is_ok()
    );

    // Vision over non-ECH ingress is allowed; Vision over ECH ingress is rejected.
    let vision_ok = serde_json::json!({"inbounds":[{"name":"vless-vision","type":"vless","users":[{"uuid":uuid,"flow":"xtls-rprx-vision"}]}],"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"v.example.com","type":"connection","target":{"type":"inbound","name":"vless-vision"}}]}]});
    assert!(
        crate::fixtures::parse(vision_ok)
            .unwrap()
            .validate()
            .is_ok()
    );

    // `ech` condition requires `tls.ech`.
    let bad_ech_route = serde_json::json!({"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"v.example.com","ech":true,"type":"connection","target":{"type":"upstream","address":"127.0.0.1:8080"}}]}]});
    assert!(
        crate::fixtures::parse(bad_ech_route)
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn cage_wire_rejects_excessive_carrier_limit_during_config_validation() {
    let mut value = serde_json::json!({"inbounds":[{"name":"wire","type":"cage-wire","listen":"127.0.0.1:8443","serviceId":"wire.example","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"users":[{"uuid":"01234567-89ab-cdef-0123-456789abcdef","psk":"2d".repeat(32)}]}]});
    let valid: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
    valid.validate().unwrap();

    value["inbounds"][0]["limits"] = serde_json::json!({"maxCarriers": usize::MAX});
    let invalid: ProxyConfig = crate::fixtures::parse(value).unwrap();
    let err = invalid.validate().unwrap_err();
    assert!(err.starts_with("Inbound 'wire': "), "{err}");
}

#[test]
fn ingress_rejects_incompatible_alpn_routes() {
    let mut value = serde_json::json!({"inbounds":[{"name":"ws","type":"vless","users":[{"uuid":"01234567-89ab-cdef-0123-456789abcdef"}],"transport":{"type":"ws","path":"/ws"}}],"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"host":"ws.example.test","type":"http","target":{"type":"inbound","name":"ws"}}]}]});
    let validate = |value: &serde_json::Value| {
        serde_json::from_value::<ProxyConfig>(value.clone())
            .map_err(|e| e.to_string())?
            .validate()
    };
    assert!(validate(&value).is_ok());
    value["ingress"][0]["tls"]["alpn"] = serde_json::json!(["h2"]);
    assert!(validate(&value).is_err());
    value["ingress"][0]["tls"]["alpn"] = serde_json::json!(["h2", "http/1.1"]);
    value["ingress"][0]["routes"][0]["alpn"] = "h2".into();
    assert!(validate(&value).is_err());
    value["ingress"][0]["routes"][0]["alpn"] = "http/1.1".into();
    assert!(validate(&value).is_ok());

    value["ingress"][0]["routes"] = serde_json::json!([{
        "type":"http","host": "api.example.test", "alpn": "custom", "target":{"type":"upstream","origin":"http://127.0.0.1:8080"}
    }]);
    value["inbounds"] = serde_json::json!([]);
    value["ingress"][0]["tls"]["alpn"] = serde_json::json!(["h2", "custom"]);
    assert!(validate(&value).is_err());
}

#[test]
fn wire_routes_as_http1_request_and_supports_alpn_by_sni() {
    let mut config = serde_json::json!({"inbounds":[{"name":"wire","type":"cage-wire","serviceId":"wire.test","users":[{"uuid":"01234567-89ab-cdef-0123-456789abcdef","psk":"2d".repeat(32)}]}],"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"alpn":["h2"],"alpnBySni":{"wire.test":["http/1.1"],"*.edge.test":["http/1.1"]},"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"host":"wire.test","type":"http","target":{"type":"inbound","name":"wire"}},{"host":"wire.test","path":{"type":"exact","value":"/"},"type":"http","target":{"type":"upstream","origin":"http://127.0.0.1:8080"}}]}]});
    let validate = |value: &serde_json::Value| {
        serde_json::from_value::<ProxyConfig>(value.clone())
            .map_err(|e| e.to_string())?
            .validate()
    };
    validate(&config).unwrap();
    let parsed = crate::fixtures::parse(config.clone()).unwrap();
    let by_sni = parsed.ingress[0].effective_alpn_by_sni().unwrap();
    // Exact hostname rules are ordered before wildcard rules.
    assert_eq!(by_sni[0].0, "wire.test");
    assert_eq!(by_sni[1].0, "*.edge.test");

    // Connection-level route targeting cage-wire on ingress is rejected.
    config["ingress"][0]["routes"][0] = serde_json::json!({"type":"connection","sni":"wire.test","target":{"type":"inbound","name":"wire"}});
    assert!(validate(&config).is_err());

    // Duplicate normalized SNI patterns in alpnBySni are rejected.
    config["ingress"][0]["routes"][0] = serde_json::json!({"type":"http","host":"wire.test","target":{"type":"inbound","name":"wire"}});
    config["ingress"][0]["tls"]["alpnBySni"] = serde_json::json!({
        "Wire.Test": ["http/1.1"],
        "wire.test.": ["http/1.1"]
    });
    assert!(validate(&config).is_err());
}

#[test]
fn ingress_header_conditions_validate_as_http_routes() {
    let mut value = serde_json::json!({"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"headers":{"X-Api-Version":"2","Accept":"application/json"},"type":"http","target":{"type":"upstream","origin":"http://127.0.0.1:8080"}}]}]});
    let parse = |value: &serde_json::Value| crate::fixtures::parse(value.clone()).unwrap();
    let cfg = parse(&value);
    assert!(cfg.validate().is_ok());
    let entry = &cfg.ingress[0];
    assert!(entry.routes[0].is_http());
    assert!(entry.has_http_layer());
    assert_eq!(
        entry.effective_tcp_alpn(&[]),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );

    for headers in [
        serde_json::json!({}),
        serde_json::json!({"bad name": "value"}),
        serde_json::json!({":authority": "example.test"}),
        serde_json::json!({"X-Api-Version": "2", "x-api-version": "3"}),
        serde_json::json!({"Accept": "one\r\ntwo"}),
    ] {
        value["ingress"][0]["routes"][0]["headers"] = headers;
        assert!(parse(&value).validate().is_err(), "{value}");
    }

    value["ingress"][0]["routes"][0]["headers"] = serde_json::json!({"Accept": "application/json"});
    value["ingress"][0]["routes"][0]["target"]["origin"] = "127.0.0.1:8080".into();
    assert!(parse(&value).validate().is_err());
    value["ingress"][0]["routes"][0]["target"]["origin"] = "http://127.0.0.1:8080".into();
    value["ingress"][0]["routes"][0]["alpn"] = "custom".into();
    assert!(serde_json::from_value::<ProxyConfig>(value.clone()).is_err());
}

#[test]
fn ingress_h3_config_keeps_tcp_and_udp_capabilities_separate() {
    let mut value = serde_json::json!({"inbounds":[{"name":"vless","type":"vless","users":[{"uuid":"01234567-89ab-cdef-0123-456789abcdef"}]}],"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"alpn":["h2","http/1.1","h3"],"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"api.example.test","type":"connection","target":{"type":"inbound","name":"vless"}},{"sni":"api.example.test","alpn":"h3","host":"api.example.test","type":"http","target":{"type":"upstream","origin":"http://127.0.0.1:8080"}}],"h3":{"enabled":true}}]});
    let parse = |value: &serde_json::Value| crate::fixtures::parse(value.clone()).unwrap();
    let cfg = parse(&value);
    assert!(cfg.validate().is_ok(), "{:?}", cfg.validate());
    assert_eq!(
        cfg.ingress[0].effective_tcp_alpn(&cfg.inbounds),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    value["ingress"][0]["h3"] = serde_json::json!({"enabled":false});
    assert!(parse(&value).validate().is_err());
    value["ingress"][0]["h3"] = serde_json::json!({});

    value["ingress"][0]["tls"]["zeroRtt"] = true.into();
    assert!(serde_json::from_value::<ProxyConfig>(value.clone()).is_err());
    value["ingress"][0]["tls"]
        .as_object_mut()
        .unwrap()
        .remove("zeroRtt");

    value["ingress"][0]["routes"][0]["alpn"] = "h3".into();
    assert!(parse(&value).validate().is_err());
    value["ingress"][0]["routes"][0]
        .as_object_mut()
        .unwrap()
        .remove("alpn");

    value["inbounds"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name":"hy2","type":"hysteria2","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"users":[{"password":"secret"}]}));
    assert!(parse(&value).validate().is_err());
}

#[test]
fn ingress_native_quic_targets_require_h3_and_compatible_transport() {
    let parse = |value: &serde_json::Value| crate::fixtures::parse(value.clone()).unwrap();
    for kind in ["tuic", "hysteria2"] {
        let mut value = serde_json::json!({"inbounds":[{"name":"quic","type":kind,"users":[{"uuid":"01234567-89ab-cdef-0123-456789abcdef","password":"secret"}]}],"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"server.pem","privateKey":"server.key"}},"routes":[{"sni":"service.example.test","type":"connection","target":{"type":"inbound","name":"quic"}},{"host":"service.example.test","alpn":"http/1.1","type":"http","target":{"type":"upstream","origin":"http://127.0.0.1:8080"}}],"h3":{"enabled":true}}]});
        if kind == "hysteria2" {
            value["inbounds"][0]["users"][0]
                .as_object_mut()
                .unwrap()
                .remove("uuid");
        }
        assert!(
            parse(&value).validate().is_ok(),
            "{kind}: {:?}",
            parse(&value).validate()
        );
        value["ingress"][0]["h3"] = serde_json::json!({"enabled":false});
        assert!(parse(&value).validate().is_err(), "{kind}");
        value["ingress"][0]["h3"] = serde_json::json!({});
        value["ingress"][0]["routes"][0]["alpn"] = "h2".into();
        assert!(parse(&value).validate().is_err(), "{kind}");
        value["ingress"][0]["routes"][0]["alpn"] = "h3".into();
        assert!(parse(&value).validate().is_ok(), "{kind}");
        value["ingress"][0]["routes"][0]["path"] =
            serde_json::json!({"type":"exact","value":"/api"});
        assert!(
            serde_json::from_value::<ProxyConfig>(value.clone()).is_err(),
            "{kind}"
        );
        value["ingress"][0]["routes"][0]
            .as_object_mut()
            .unwrap()
            .remove("path");
        if kind == "hysteria2" {
            value["inbounds"][0]["obfsPassword"] = "secret-salamander".into();
            assert!(parse(&value).validate().is_err());
        }
    }
}

#[test]
fn default_dns_activation_respects_backend_mode_and_explicit_override() {
    let parse = |value: serde_json::Value| crate::fixtures::parse(value).unwrap();
    for mode in ["global", "rule", "direct"] {
        let cfg = parse(serde_json::json!({
            "proxies": [{"name":"p","type":"socks5","server":"127.0.0.1","port":1080}],
            "routing": {"mode": mode, "global": {"outbound": "p"}}
        }));
        // Server / listen-only configs do not inject default DNS.
        assert!(Engine::new(&cfg).unwrap().dns().is_none(), "{mode}");
        assert!(
            Engine::new_with_default_dns(&cfg, crate::DefaultDns::None)
                .unwrap()
                .dns()
                .is_none(),
            "{mode}"
        );
        // Packet Tunnel injects default DNS and hijacks port 53 across all three modes, passing Packet Tunnel validation.
        let packet = Engine::new_with_default_dns(&cfg, crate::DefaultDns::Packet).unwrap();
        packet.validate_packet_tunnel().unwrap();
        let dns = packet.dns().unwrap();
        assert!(dns.is_default(), "{mode}");
        assert!(dns.hijacks(Transport::Udp, 53), "{mode}");
        assert!(dns.hijacks(Transport::Tcp, 53), "{mode}");
        assert_eq!(dns.config().upstream[0].kind, dns::Protocol::System);
        assert_eq!(dns.config().upstream[1].kind, dns::Protocol::Doh);
        assert_eq!(
            dns.config().upstream[1].url.as_deref(),
            Some(dns::DEFAULT_DOH_URL)
        );
        // Transparent mode injects default DNS only in global/rule modes; direct keeps native system DNS.
        let transparent =
            Engine::new_with_default_dns(&cfg, crate::DefaultDns::Transparent).unwrap();
        if mode == "direct" {
            assert!(transparent.dns().is_none());
        } else {
            let dns = transparent.dns().unwrap();
            assert!(dns.is_default());
            assert!(dns.hijacks(Transport::Udp, 53));
            assert!(dns.hijacks(Transport::Tcp, 53));
        }
    }

    // Explicit DNS configuration always takes precedence over defaults.
    let explicit = parse(serde_json::json!({
        "dns": {
            "upstreams": [{"name":"custom","type":"udp","server":"9.9.9.9"}]
        },
        "proxies": [{"name":"p","type":"socks5","server":"127.0.0.1","port":1080}],
        "routing": {"mode": "global", "global": {"outbound": "p"}}
    }));
    for policy in [crate::DefaultDns::Packet, crate::DefaultDns::Transparent] {
        let engine = Engine::new_with_default_dns(&explicit, policy).unwrap();
        let dns = engine.dns().unwrap();
        assert!(!dns.is_default());
        assert_eq!(dns.config().upstream.len(), 1);
        assert_eq!(dns.config().upstream[0].name, "custom");
        assert!(!dns.hijacks(Transport::Udp, 53));
    }
}

#[tokio::test]
async fn default_client_dns_follows_modes_exempts_direct_server_hosts_and_fails_closed() {
    use outbound::{Exit, Target};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_answer(request: Vec<u8>, ip: [u8; 4]) -> Vec<u8> {
        let mut reply = request;
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[6] = 0;
        reply[7] = 1;
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend_from_slice(&ip);
        reply
    }

    let system_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let system_addr = system_udp.local_addr().unwrap();
    let system_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (size, peer) = system_udp.recv_from(&mut buf).await.unwrap();
            let reply = make_answer(buf[..size].to_vec(), [192, 0, 2, 10]);
            system_udp.send_to(&reply, peer).await.unwrap();
        }
    });

    // HTTP CONNECT proxy accepts proxy-side DNS TCP connections and returns a fixed answer.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = proxy_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    if let Ok(byte) = stream.read_u8().await {
                        header.push(byte);
                    } else {
                        return;
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                while let Ok(Some(wire)) = dns::read_frame(&mut stream).await {
                    let reply = make_answer(wire, [192, 0, 2, 20]);
                    if dns::write_frame(&mut stream, &reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let override_dns = || {
        let mut cfg = dns::default_client_config(
            vec![dns::Hijack::Udp53, dns::Hijack::Tcp53],
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        );
        cfg.timeout_ms = 500;
        cfg.upstream[1] = dns::Upstream {
            name: "proxy-tcp".into(),
            kind: dns::Protocol::Tcp,
            server: Some("198.51.100.53".into()),
            port: Some(53),
            url: None,
            server_name: None,
            bootstrap: Vec::new(),
            outbound: None,
            zero_rtt: None,
        };
        cfg
    };

    async fn query_tcp(engine: &Engine, domain: &str) -> Vec<u8> {
        let capture = engine.direct();
        let target = Target {
            host: "198.18.0.1".into(),
            port: 53,
        };
        let mut stream = capture.connect_tcp(&target, Exit::default()).await.unwrap();
        let req = dns::lookup::request(domain, None).unwrap();
        dns::write_frame(&mut stream, &req).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), dns::read_frame(&mut stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }

    let system_ip = std::net::IpAddr::from([192, 0, 2, 10]);
    let proxy_ip = std::net::IpAddr::from([192, 0, 2, 20]);
    let resolvers = dns::SystemResolvers::new([system_addr]);

    // 1. Global mode: regular domains resolve via proxy; direct proxy server hostnames use system DNS to avoid deadlock; chained inner hops are not exempted.
    let global_cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "proxies": [
            {"name":"edge","type":"http","server":"127.0.0.1","port":proxy_addr.port()},
            {"name":"domain-node","type":"http","server":"node-bootstrap.test","port":443},
            {"name":"chained-node","type":"http","server":"inner-chain.test","port":443,"dialer":"edge"}
        ],
        "routing": {"mode":"global","global":{"outbound":"edge"}}
    }))
    .unwrap();
    let global = Engine::new_with_default_dns_override(
        &global_cfg,
        crate::DefaultDns::Packet,
        override_dns(),
    )
    .unwrap();
    global.attach_system_resolvers(resolvers.clone());
    assert_eq!(
        dns::lookup::addresses(&query_tcp(&global, "public.test").await).unwrap(),
        [proxy_ip]
    );
    assert_eq!(
        dns::lookup::addresses(&query_tcp(&global, "node-bootstrap.test").await).unwrap(),
        [system_ip]
    );
    assert_eq!(
        dns::lookup::addresses(&query_tcp(&global, "inner-chain.test").await).unwrap(),
        [proxy_ip]
    );

    // 2. Rule mode: DIRECT uses system DNS, proxy rules resolve via proxy, and REJECT returns REFUSED.
    let rule_cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "proxies": [
            {"name":"edge","type":"http","server":"127.0.0.1","port":proxy_addr.port()}
        ],
        "rules": [
            "DOMAIN,blocked.test,REJECT",
            "DOMAIN,direct.test,DIRECT",
            "DOMAIN,proxied.test,edge",
            "MATCH,DIRECT"
        ],
        "routing": {"mode":"rule"}
    }))
    .unwrap();
    let rule = Engine::new_with_default_dns_override(
        &rule_cfg,
        crate::DefaultDns::Packet,
        override_dns(),
    )
    .unwrap();
    rule.attach_system_resolvers(resolvers.clone());
    assert_eq!(
        dns::lookup::addresses(&query_tcp(&rule, "direct.test").await).unwrap(),
        [system_ip]
    );
    assert_eq!(
        dns::lookup::addresses(&query_tcp(&rule, "proxied.test").await).unwrap(),
        [proxy_ip]
    );
    let refused = query_tcp(&rule, "blocked.test").await;
    assert_eq!(refused[3] & 0x0f, 5); // REFUSED

    // 3. Direct mode: all queries use system DNS.
    let direct_cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "proxies": [
            {"name":"edge","type":"http","server":"127.0.0.1","port":proxy_addr.port()}
        ],
        "routing": {"mode":"direct"}
    }))
    .unwrap();
    let direct_engine = Engine::new_with_default_dns_override(
        &direct_cfg,
        crate::DefaultDns::Packet,
        override_dns(),
    )
    .unwrap();
    direct_engine.attach_system_resolvers(resolvers.clone());
    assert_eq!(
        dns::lookup::addresses(&query_tcp(&direct_engine, "anything.test").await).unwrap(),
        [system_ip]
    );

    // 4. Return SERVFAIL when proxy-side DNS is unreachable; never fall back to local system DNS.
    let dead_cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "proxies": [{"name":"dead","type":"http","server":"127.0.0.1","port":1}],
        "routing": {"mode":"global","global":{"outbound":"dead"}}
    }))
    .unwrap();
    let dead = Engine::new_with_default_dns_override(
        &dead_cfg,
        crate::DefaultDns::Packet,
        override_dns(),
    )
    .unwrap();
    dead.attach_system_resolvers(resolvers);
    let failed = query_tcp(&dead, "no-leak.test").await;
    assert_eq!(failed[3] & 0x0f, 2); // SERVFAIL

    system_task.abort();
    proxy_task.abort();
}

#[test]
fn cage_wire_and_cable_config_validation_guards_alpn_paths_service_id_and_fingerprints() {
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let psk = "42".repeat(32);
    let old_psk = "24".repeat(32);

    // 1. Client serviceId defaults to tls.sni before server (e.g. IP server + tls.sni).
    assert_eq!(
        crate::config::effective_client_service_id(None, Some("edge.example.com"), "198.51.100.1"),
        "edge.example.com"
    );
    assert_eq!(
        crate::config::effective_client_service_id(None, Some(""), "198.51.100.1"),
        "198.51.100.1"
    );
    assert_eq!(
        crate::config::effective_client_service_id(None, None, "198.51.100.1"),
        "198.51.100.1"
    );
    assert_eq!(
        crate::config::effective_client_service_id(
            Some("custom.service"),
            Some("edge.example.com"),
            "198.51.100.1"
        ),
        "custom.service"
    );

    // 2. CageWire client ALPN allows only [] or ["http/1.1"].
    for (alpn, ok) in [
        (serde_json::json!([]), true),
        (serde_json::json!(["http/1.1"]), true),
        (serde_json::json!(["h2"]), false),
        (serde_json::json!(["h2", "http/1.1"]), false),
        (serde_json::json!(["http/1.1", "http/1.1"]), false),
    ] {
        let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "proxies": [{
                "name": "wire",
                "type": "cage-wire",
                "server": "198.51.100.1",
                "port": 443,
                "uuid": uuid,
                "psk": psk,
                "path": "/sync?a=%2F&b=1",
                "tls": { "sni": "wire.example.com", "alpn": alpn }
            }]
        }))
        .unwrap();
        assert_eq!(cfg.validate().is_ok(), ok, "wire alpn {alpn}");
    }

    // 3. CageCable client ALPN rejects values conflicting with carrier, and path rejects `#`.
    for (carrier, alpn, ok) in [
        ("h2", serde_json::json!(["h2"]), true),
        ("h3", serde_json::json!(["h3"]), true),
        ("ws", serde_json::json!(["http/1.1"]), true),
        ("h2", serde_json::json!(["http/1.1"]), false),
        ("h2", serde_json::json!(["h2", "http/1.1"]), false),
        ("ws", serde_json::json!(["h2"]), false),
        ("h3", serde_json::json!(["h2"]), false),
    ] {
        let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "proxies": [{
                "name": "cable",
                "type": "cage-cable",
                "server": "198.51.100.1",
                "port": 443,
                "uuid": uuid,
                "psk": psk,
                "carrier": carrier,
                "path": "/sync?a=%2F&b=1",
                "tls": { "sni": "cable.example.com", "alpn": alpn }
            }]
        }))
        .unwrap();
        assert_eq!(cfg.validate().is_ok(), ok, "{carrier} {alpn}");
    }
    for bad_path in ["/sync#frag", "/sync space", "sync"] {
        let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "proxies": [{
                "name": "cable",
                "type": "cage-cable",
                "server": "cable.example.com",
                "port": 443,
                "uuid": uuid,
                "psk": psk,
                "path": bad_path
            }]
        }))
        .unwrap();
        assert!(cfg.validate().is_err(), "{bad_path}");
    }

    // 4. Unknown/typo tls.fingerprint profile names fail validation even when ECH is off.
    for (fp, ok) in [
        ("chrome", true),
        ("firefox_135", true),
        ("safari_ios_26.2", true),
        ("chorme", false),
        ("Chrome", false),
        ("chrome-131", false),
        ("unknown_profile", false),
    ] {
        let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "proxies": [{
                "name": "node",
                "type": "trojan",
                "server": "example.com",
                "port": 443,
                "password": "secret",
                "tls": { "fingerprint": fp }
            }]
        }))
        .unwrap();
        assert_eq!(cfg.validate().is_ok(), ok, "fingerprint {fp}");
    }

    // 5. CableUser.previousPsk, CageCable tls.zeroRtt, and non-ACME serviceId validation.
    let file_tls = serde_json::json!({
        "cert": { "type": "file", "certificate": "cert.pem", "privateKey": "key.pem" }
    });
    let valid_cable_in: ProxyConfig = crate::fixtures::parse(serde_json::json!({
        "inbounds": [{
            "name": "cable-in",
            "type": "cage-cable",
            "listen": "127.0.0.1:8443",
            "serviceId": "edge.example.com",
            "path": "/sync?a=%2F&b=1",
            "tls": file_tls,
            "users": [{ "uuid": uuid, "psk": psk, "previousPsk": old_psk }]
        }]
    }))
    .unwrap();
    assert!(valid_cable_in.validate().is_ok(), "{:?}", valid_cable_in.validate());

    // Duplicate rotation PSK or invalid previousPsk rejected on CageCable.
    for bad_prev in [psk.as_str(), "too-short"] {
        let mut bad = valid_cable_in.clone();
        bad.inbounds[0].users[0].previous_psk = Some(bad_prev.to_owned());
        assert!(bad.validate().is_err(), "{bad_prev}");
    }
    // 0-RTT rejected on CageCable inbound.
    let mut zero_rtt_cable = valid_cable_in.clone();
    zero_rtt_cable.inbounds[0].tls.as_mut().unwrap().zero_rtt = true;
    assert!(zero_rtt_cable.validate().is_err());
    // Missing serviceId without single-domain ACME rejected on CageCable inbound.
    let mut missing_sid = valid_cable_in.clone();
    missing_sid.inbounds[0].service_id = None;
    assert!(missing_sid.validate().is_err());

    if crate::ACME_SUPPORTED {
        let single_acme: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "inbounds": [{
                "name": "cable-acme",
                "type": "cage-cable",
                "listen": "127.0.0.1:8443",
                "tls": { "cert": { "type": "acme", "hosts": ["*.example.com", "edge.example.com"] } },
                "users": [{ "uuid": uuid, "psk": psk }]
            }],
            "acme": { "challenge": { "type": "dns-persist-01" } }
        }))
        .unwrap();
        assert!(single_acme.validate().is_ok(), "{:?}", single_acme.validate());

        let multi_acme: ProxyConfig = crate::fixtures::parse(serde_json::json!({
            "inbounds": [{
                "name": "cable-acme",
                "type": "cage-cable",
                "listen": "127.0.0.1:8443",
                "tls": { "cert": { "type": "acme", "hosts": ["a.example.com", "b.example.com"] } },
                "users": [{ "uuid": uuid, "psk": psk }]
            }]
        }))
        .unwrap();
        assert!(multi_acme.validate().is_err());
    }

    // 6. IngressRoute.path allows valid `?query` and rejects Wire/Cable path mismatches.
    assert!(matches_http_path(
        Some("/sync?a=%2F&b=1"),
        None,
        "/sync?a=%2F&b=1"
    ));
    assert!(!matches_http_path(
        Some("/sync?a=%2F&b=1"),
        None,
        "/sync?a=2"
    ));
    let mut ingress_cfg = serde_json::json!({
        "inbounds": [
            {
                "name": "cable",
                "type": "cage-cable",
                "serviceId": "edge.example.com",
                "path": "/sync?a=%2F&b=1",
                "users": [{ "uuid": uuid, "psk": psk }]
            },
            {
                "name": "wire",
                "type": "cage-wire",
                "serviceId": "wire.example.com",
                "users": [{ "uuid": uuid, "psk": psk }]
            }
        ],
        "ingress": [{
            "name": "edge",
            "listen": "127.0.0.1:443",
            "tls": file_tls,
            "routes": [
                {
                    "type": "http",
                    "host": "edge.example.com",
                    "path": { "type": "exact", "value": "/sync?a=%2F&b=1" },
                    "target": { "type": "inbound", "name": "cable" }
                },
                {
                    "type": "http",
                    "host": "wire.example.com",
                    "path": { "type": "exact", "value": "/" },
                    "target": { "type": "inbound", "name": "wire" }
                }
            ]
        }]
    });
    assert!(
        crate::fixtures::parse(ingress_cfg.clone())
            .unwrap()
            .validate()
            .is_ok()
    );
    // Mismatched Cable route path fails config check.
    ingress_cfg["ingress"][0]["routes"][0]["path"]["value"] = "/wrong".into();
    assert!(
        crate::fixtures::parse(ingress_cfg.clone())
            .unwrap()
            .validate()
            .is_err()
    );
    // Mismatched Wire route path fails config check.
    ingress_cfg["ingress"][0]["routes"][0]["path"]["value"] = "/sync?a=%2F&b=1".into();
    ingress_cfg["ingress"][0]["routes"][1]["path"]["value"] = "/wrong".into();
    assert!(
        crate::fixtures::parse(ingress_cfg)
            .unwrap()
            .validate()
            .is_err()
    );
}
