use engine::ProxyConfig;
use serde_json::{Value, json};

#[test]
fn frozen_examples_enter_engine_and_save_as_v1() {
    for text in [
        include_str!("../../config/config-model/tests/fixtures/client-example.json"),
        include_str!("../../config/config-model/tests/fixtures/server-example.json"),
    ] {
        let config: ProxyConfig = serde_json::from_str(text).unwrap();
        let saved = serde_json::to_value(&config).unwrap();
        let _: config_model::v1::Config = serde_json::from_value(saved.clone()).unwrap();
        let reparsed: ProxyConfig = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(serde_json::to_value(reparsed).unwrap(), saved);
        let needs_acme = saved.get("acme").is_some();
        let needs_client_features = saved.get("proxies").is_some();
        let needs_geo = saved.get("proxies").is_some();
        if (!needs_acme || engine::ACME_SUPPORTED)
            && (!needs_client_features || (engine::ECH_SUPPORTED && engine::SCRIPT_SUPPORTED))
            && (!needs_geo || geo::DataFile::Site.local_path().is_ok())
        {
            config.validate().unwrap();
        }
    }
}

#[test]
fn structured_rules_are_retained_and_compiled_in_order() {
    let config: ProxyConfig = serde_json::from_value(json!({
        "rules": [
            {"id":"first","name":"reject disabled","enabled":false,"when":{"type":"match"},"action":{"type":"route","target":"REJECT"}},
            {"id":"active","when":{"type":"dst.port","value":[80,443]},"action":{"type":"route","target":"PASS"}},
            "MATCH,DIRECT"
        ]
    })).unwrap();
    let policy = config.policy().unwrap();
    assert_eq!(policy.rules.len(), 2);
    assert_eq!(policy.rules[0].action, policy::Decision::Pass);
    let saved: Value = serde_json::to_value(config).unwrap();
    assert_eq!(saved["rules"][0]["id"], "first");
    assert_eq!(saved["rules"][0]["enabled"], false);
}

#[test]
fn old_public_keys_fail_at_the_document_boundary() {
    for input in [
        json!({"proxyGroups":[]}),
        json!({"proxies":[{"type":"socks5","name":"n","server":"host","port":1080,"tls":true}]}),
        json!({"dns":{"upstream":[]}}),
        json!({"backend":"listeners"}),
        json!({"classifier":[]}),
        json!({"version":2}),
        json!({"version":0}),
        json!({"version":"1"}),
        json!({"version":null}),
    ] {
        assert!(serde_json::from_value::<ProxyConfig>(input).is_err());
    }
    let with_version: ProxyConfig = serde_json::from_value(json!({"version":1})).unwrap();
    assert_eq!(serde_json::to_value(&with_version).unwrap(), json!({"version":1}));
    let omitted: ProxyConfig = serde_json::from_value(json!({})).unwrap();
    assert_eq!(serde_json::to_value(&omitted).unwrap(), json!({}));
}

#[test]
fn wire_optional_opening_limit_is_preserved_at_runtime_and_when_saved() {
    for (limits, expected_carriers, expected_opening) in [
        (None, 128, None),
        (Some(json!({})), 128, None),
        (Some(json!({"maxCarriersPerUser": 192})), 192, None),
        (
            Some(json!({"maxCarriersPerUser": 192, "maxOpeningPerUser": 16})),
            192,
            Some(16),
        ),
        (Some(json!({"maxOpeningPerUser": 0})), 128, Some(0)),
    ] {
        let mut inbound = json!({
            "type": "cage-wire",
            "name": "wire",
            "listen": "127.0.0.1:443",
            "serviceId": "wire.example",
            "users": [{
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "psk": "0909090909090909090909090909090909090909090909090909090909090909"
            }],
            "tls": {"cert": {"type": "file", "certificate": "cert.pem", "privateKey": "key.pem"}}
        });
        if let Some(limits) = limits {
            inbound["limits"] = limits;
        }
        let config: ProxyConfig = serde_json::from_value(json!({"inbounds": [inbound]})).unwrap();
        let wire = config.inbounds[0].cage_wire_server_config().unwrap();
        assert_eq!(wire.limits.carriers_per_user, expected_carriers);
        assert_eq!(wire.limits.opening_per_user, expected_opening);
        assert_eq!(wire.validate().is_ok(), expected_opening != Some(0));
        let saved = serde_json::to_value(&config).unwrap();
        assert_eq!(
            saved["inbounds"][0]["limits"].get("maxOpeningPerUser"),
            expected_opening.map(|n| json!(n)).as_ref()
        );
        let reparsed: ProxyConfig = serde_json::from_value(saved).unwrap();
        assert_eq!(
            reparsed.inbounds[0]
                .cage_wire_server_config()
                .unwrap()
                .limits
                .opening_per_user,
            expected_opening
        );
    }
}

#[test]
fn enabled_drivers_and_platform_overrides_are_portable() {
    let document = json!({
        "capture":{"ebpf":{"enabled":false,"inbound":"lan","destinations":["10.0.0.0/8"]}},
        "platforms":{"linux":{"capture":{"ebpf":{"enabled":true}}},"windows":{"capture":{"netfilter":{}}}},
        "inbounds":[{"name":"lan","type":"transparent","listen":"127.0.0.1:12345","bypassMark":255}]
    });
    let config: ProxyConfig = serde_json::from_value(document).unwrap();
    assert_eq!(config.capture_enabled, Some(false));
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(saved["capture"]["ebpf"]["enabled"], false);
    assert_eq!(
        saved["capture"]["ebpf"]["destinations"],
        json!(["10.0.0.0/8"])
    );
    assert_eq!(
        config
            .effective_for_platform("linux")
            .unwrap()
            .backend
            .as_deref(),
        Some("linux")
    );
    assert_eq!(
        config
            .effective_for_platform("windows")
            .unwrap()
            .backend
            .as_deref(),
        Some("netfilter")
    );
    assert!(
        config
            .effective_for_platform("macos")
            .unwrap()
            .backend
            .is_none()
    );
}

#[test]
fn platform_app_lists_inherit_an_explicit_default_mode() {
    let document = json!({
        "capture":{"apps":{"mode":"all"}},
        "platforms":{"linux":{"capture":{"apps":{"include":["curl"]}}}}
    });
    let source: config_model::v1::Config = serde_json::from_value(document.clone()).unwrap();
    let config: ProxyConfig = serde_json::from_value(document).unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(saved["capture"]["apps"]["mode"], "all");
    let effective = config.effective_for_platform("linux").unwrap();
    let expected = source.effective_for_platform("linux").unwrap();
    let expected: ProxyConfig =
        serde_json::from_value(serde_json::to_value(expected).unwrap()).unwrap();
    assert_eq!(effective.application_filter, expected.application_filter);
    assert_eq!(effective.application_filter.include, ["curl"]);
    assert!(effective.application_filter.is_all());

    let omitted: ProxyConfig = serde_json::from_value(json!({})).unwrap();
    assert!(
        serde_json::to_value(omitted)
            .unwrap()
            .get("capture")
            .is_none()
    );
}

#[test]
fn explicit_empty_mode_dns_rules_survive_save_and_platform_merge() {
    let document = json!({
        "dns":{
            "upstreams":[{"name":"base","type":"system"}],
            "routing":{"mode":"dns-rules","rules":[
                {"match":{"type":"domain.name","value":"example.test"},"upstreams":"base"}
            ],"fallback":"base"}
        },
        "routing":{"mode":"direct","direct":{"dns":{"routing":{
            "mode":"dns-rules","rules":[],"fallback":"base"
        }}}},
        "platforms":{"linux":{}}
    });
    let config: ProxyConfig = serde_json::from_value(document).unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(
        saved["routing"]["direct"]["dns"]["routing"]["rules"],
        json!([])
    );
    for config in [config, serde_json::from_value(saved).unwrap()] {
        for platform in ["linux", "macos"] {
            let effective = config.effective_for_platform(platform).unwrap();
            assert!(
                effective
                    .dns
                    .as_ref()
                    .unwrap()
                    .routing
                    .as_ref()
                    .unwrap()
                    .rules
                    .is_empty()
            );
        }
    }
}

#[test]
fn platform_can_replace_a_base_dns_routing_with_empty_fallback() {
    let config: ProxyConfig = serde_json::from_value(json!({
        "dns":{"upstreams":[{"name":"base","type":"system"}],
            "routing":{"mode":"dns-rules","fallback":[]}},
        "platforms":{"linux":{"dns":{"routing":{"mode":"dns-rules","fallback":"base"}}}}
    }))
    .unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(saved["dns"]["routing"]["fallback"], json!([]));
    config
        .effective_for_platform("linux")
        .unwrap()
        .validate()
        .unwrap();
    assert!(
        config
            .effective_for_platform("macos")
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn changing_dns_routing_variant_does_not_inherit_its_old_fields() {
    let config: ProxyConfig = serde_json::from_value(json!({
        "dns":{"upstreams":[{"name":"base","type":"system"}],
            "routing":{"mode":"dns-rules","rules":[
                {"match":{"type":"domain.name","value":"example.test"},"upstreams":"base"}
            ],"fallback":"base"}},
        "routing":{"mode":"direct","direct":{"dns":{"routing":{"mode":"traffic-rules"}}}}
    }))
    .unwrap();
    let effective = config.effective().unwrap();
    let routing = effective.dns.as_ref().unwrap().routing.as_ref().unwrap();
    assert_eq!(routing.mode, dns::RoutingMode::TrafficRules);
    assert!(routing.rules.is_empty());
    assert!(routing.fallback.is_empty());
}

#[test]
fn group_selection_is_resolved_after_platform_proxy_replacement() {
    let proxy = |name: &str| json!({"type":"socks5","name":name,"server":"127.0.0.1","port":1080});
    let config: ProxyConfig = serde_json::from_value(json!({
        "proxies":[proxy("base")],
        "groups":[{"name":"choice","type":"select","source":{"type":"all"},"selected":"preferred"}],
        "platforms":{"linux":{"proxies":[proxy("base"),proxy("preferred")]}}
    }))
    .unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(saved["groups"][0]["selected"], "preferred");
    let linux = config.effective_for_platform("linux").unwrap();
    assert_eq!(
        linux.proxy_groups[0]
            .selected_proxy(&linux.proxies)
            .unwrap()
            .name,
        "preferred"
    );
    let macos = config.effective_for_platform("macos").unwrap();
    assert_eq!(
        macos.proxy_groups[0]
            .selected_proxy(&macos.proxies)
            .unwrap()
            .name,
        "base"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn configured_global_source_address_is_used_for_direct_tcp_and_udp() {
    use outbound::{Exit, Target};
    use std::net::{IpAddr, Ipv4Addr};
    let config: ProxyConfig = serde_json::from_value(
        json!({"egress":{"sourceIpv4":"127.0.0.2","targetFamily":"ipv4"},"rules":["MATCH,DIRECT"]}),
    )
    .unwrap();
    assert_eq!(
        config.egress_exit().unwrap().source_ipv4,
        Some(Ipv4Addr::new(127, 0, 0, 2))
    );
    assert_eq!(
        config.dns_exit().unwrap().target_family,
        Some(engine::TargetFamily::Ipv4)
    );
    let direct = engine::Engine::new(&config).unwrap().direct();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
    };
    let (connected, accepted) = tokio::join!(
        direct.connect_tcp(&target, Exit::default()),
        listener.accept()
    );
    assert!(connected.is_ok());
    assert_eq!(
        accepted.unwrap().1.ip(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
    );
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let session = direct.udp_session(Exit::default()).await.unwrap();
    session
        .send_to(
            &Target {
                host: "127.0.0.1".into(),
                port: socket.local_addr().unwrap().port(),
            },
            b"source-test",
        )
        .await
        .unwrap();
    let mut buf = [0; 32];
    let (_, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(peer.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
}

#[test]
fn global_family_and_an_explicit_node_override_reach_dns_policy() {
    let config: ProxyConfig = serde_json::from_value(json!({
        "egress":{"targetFamily":"ipv4"},
        "dns":{"hijack":["udp:53"],"upstreams":[{"name":"dns","type":"udp","server":"127.0.0.1"}]},
        "proxies":[
            {"name":"inherited","type":"socks5","server":"127.0.0.1","port":1080},
            {"name":"dual","type":"socks5","server":"127.0.0.1","port":1080,"targetFamily":"dual"},
            {"name":"ipv6","type":"socks5","server":"127.0.0.1","port":1080,"targetFamily":"ipv6"}
        ],
        "rules":["DOMAIN,inherited.example,inherited","DOMAIN,dual.example,dual","DOMAIN,ipv6.example,ipv6","MATCH,DIRECT"]
    })).unwrap();
    let engine = engine::Engine::new(&config).unwrap();
    let dns = engine.dns().unwrap();
    assert_eq!(dns.families("inherited.example"), (true, false));
    assert_eq!(dns.families("dual.example"), (true, true));
    assert_eq!(dns.families("ipv6.example"), (false, true));
    assert_eq!(dns.families("direct.example"), (true, false));
}

#[test]
fn paused_h3_is_not_accidentally_enabled_by_platform_parameters() {
    let config:ProxyConfig=serde_json::from_value(json!({
        "ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"file","certificate":"edge.pem","privateKey":"edge.key"}},"routes":[],"h3":{"enabled":false}}]
    })).unwrap();
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(saved["ingress"][0]["h3"]["enabled"], false);
    assert!(
        !serde_json::from_value::<ProxyConfig>(saved)
            .unwrap()
            .ingress[0]
            .h3
    );
}
