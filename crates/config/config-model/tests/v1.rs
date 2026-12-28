use config_model::v1::{self, Config, RawEscalationBytes};
use serde_json::{Value, json};

fn accepts(document: Value) {
    let parsed: Config = serde_json::from_value(document.clone())
        .unwrap_or_else(|error| panic!("{document:#}: {error}"));
    let encoded = serde_json::to_value(parsed).unwrap();
    assert_eq!(
        encoded, document,
        "saving must preserve the explicit fields"
    );
}

fn rejects(document: Value) {
    assert!(
        serde_json::from_value::<Config>(document.clone()).is_err(),
        "accepted invalid document: {document:#}",
    );
}

#[test]
fn schema_matches_the_checked_in_artifact() {
    assert_eq!(
        v1::schema_json(),
        include_str!("../../../../config.schema.json"),
        "regenerate: cargo run -p config-model --bin config-schema > config.schema.json"
    );
}

#[test]
fn both_frozen_spec_examples_decode_and_round_trip() {
    for example in [
        include_str!("fixtures/client-example.json"),
        include_str!("fixtures/server-example.json"),
    ] {
        accepts(serde_json::from_str(example).unwrap());
    }
}

#[test]
fn published_configuration_examples_follow_the_document_contract() {
    accepts(
        serde_json::from_str(include_str!(
            "../../../../packaging/openwrt/config.example.json"
        ))
        .unwrap(),
    );
}

#[test]
fn all_proxy_variants_accept_only_their_fields() {
    let proxies = [
        json!({"type":"socks5","server":"host","port":1080,"tls":{},"udp":false}),
        json!({"type":"http","server":"host","port":443,"protocol":{"type":"h3","quicVersion":"v2"}}),
        json!({"type":"vless","server":"host","port":443,"uuid":"id","tls":false}),
        json!({"type":"trojan","server":"host","port":443,"password":"test","transport":{"type":"ws","path":"/"}}),
        json!({"type":"anytls","server":"host","port":443,"password":"test"}),
        json!({"type":"tuic","server":"host","port":443,"uuid":"id","password":"test","congestion":"bbr-quiche"}),
        json!({"type":"hysteria2","server":"host","port":"10000-10004","password":"test","hopIntervalSecs":5}),
        json!({"type":"cage-cable","server":"host","port":443,"uuid":"id","psk":"test","innerCipher":"aes-256-gcm","h2":{"maxFrameSizeKiB":72}}),
        json!({"type":"cage-wire","server":"host","port":443,"uuid":"id","psk":"test","tls":{"fingerprint":"chrome","sessionResumption":false},"tcp":{"rawEscalationBytes":null},"ktls":{"enabled":false}}),
        json!({"type":"warp-l4","account":{"type":"manual","privateKey":"test","peerPublicKey":"test"}}),
    ];
    for mut proxy in proxies {
        proxy["name"] = json!("node");
        proxy["rateLimit"] = json!({"upload":"10mbps","download":1234});
        proxy["targetFamily"] = json!("ipv6");
        accepts(json!({"proxies":[proxy.clone()]}));
        proxy["unknown"] = json!(true);
        rejects(json!({"proxies":[proxy]}));
    }

    for proxy in [
        json!({"type":"vless","server":"host","port":443,"uuid":"id"}),
        json!({"type":"vless","server":"host","port":443,"uuid":"id","tls":true}),
        json!({"type":"vless","server":"host","port":443,"uuid":"id","tls":null}),
        json!({"type":"socks5","server":"host","port":1080,"quicVersion":"v2"}),
        json!({"type":"socks5","server":"host","port":1080,"tls":{"ech":{"type":"dns","upstream":"resolver","configList":"invalid"}}}),
        json!({"type":"http","server":"host","port":443,"protocol":{"type":"h2","quicVersion":"v2"}}),
        json!({"type":"http","server":"host","port":443,"protocol":{"type":"h1","measurement":true}}),
        json!({"type":"socks5","server":"host","port":1080,"measurement":true}),
        json!({"type":"vless","server":"host","port":443,"uuid":"id","tls":false,"measurement":true}),
        json!({"type":"trojan","server":"host","port":443,"password":"test","measurement":true}),
        json!({"type":"anytls","server":"host","port":443,"password":"test","measurement":true}),
        json!({"type":"tuic","server":"host","port":443,"uuid":"id","password":"test","measurement":true}),
        json!({"type":"tuic","server":"host","port":443,"uuid":"id","password":"test","congestion":"new_reno"}),
        json!({"type":"hy2","server":"host","port":443,"password":"test"}),
        json!({"type":"cage-cable","server":"host","port":443,"uuid":"id","psk":"test","mode":"cdn"}),
        json!({"type":"cage-cable","server":"host","port":443,"uuid":"id","psk":"test","flowReuse":{"wssEnabled":true}}),
        json!({"type":"cage-cable","server":"host","port":443,"uuid":"id","psk":"test","recordSizeKib":64}),
        json!({"type":"cage-cable","server":"host","port":443,"uuid":"id","psk":"test","innerCipher":"aes256gcm"}),
        json!({"type":"cage-wire","server":"host","port":443,"uuid":"id","psk":"test","tcp":{"allowFlowTrailer":true}}),
        json!({"type":"cage-wire","server":"host","port":443,"uuid":"id","psk":"test","reuse":{"enabled":false}}),
        json!({"type":"cage-wire","server":"host","port":443,"uuid":"id","psk":"test","prewarm":{"standbyAuth":true}}),
        json!({"type":"cage-wire","server":"host","port":443,"uuid":"id","psk":"test","ktls":{"mode":"auto"}}),
        json!({"type":"warp-l4","account":{"type":"auto","acceptTerms":false}}),
        json!({"type":"warp-l4","account":{"type":"manual","privateKey":"test","peerPublicKey":"test","license":"test"}}),
    ] {
        let mut proxy = proxy;
        proxy["name"] = json!("node");
        rejects(json!({"proxies":[proxy]}));
    }
}

#[test]
fn all_inbound_variants_and_user_shapes() {
    let listen = json!(["127.0.0.1:1080", "[::1]:1080"]);
    let tls = json!({"cert":{"type":"file","certificate":"cert.pem","privateKey":"key.pem"}});
    let variants = [
        json!({"type":"mixed","listen":listen}),
        json!({"type":"mixed","listen":"127.0.0.1:1080","optimisticConnect":true}),
        json!({"type":"mixed","listen":"127.0.0.1:1080","optimisticConnect":false}),
        json!({"type":"transparent","listen":listen,"bypassMark":1}),
        json!({"type":"tun","interfaceName":"test","bypass":{"type":"mark","mark":1}}),
        json!({"type":"socks5","listen":"127.0.0.1:1080","users":[{"username":"user","password":"test"}],"optimisticConnect":true}),
        json!({"type":"http","users":[{"uuid":"id","password":"test"}],"tls":tls,"optimisticConnect":true}),
        json!({"type":"vless","users":[{"uuid":"id","flow":"xtls-rprx-vision"}],"tls":tls}),
        json!({"type":"trojan","users":[{"password":"test"}],"tls":tls}),
        json!({"type":"anytls","users":[{"password":"test"}],"tls":tls}),
        json!({"type":"tuic","users":[{"uuid":"id","password":"test"}],"tls":{"cert":"edge","zeroRtt":true}}),
        json!({"type":"hysteria2","users":[{"password":"test"}],"tls":tls,"congestion":"bbr-quiche"}),
        json!({"type":"cage-cable","users":[{"uuid":"id","psk":"test","previousPsk":"old","rateLimit":{"download":"1.5 Gbps"}}],"access":["direct","cdn"],"capabilities":{"innerAesGcm":false}}),
        json!({"type":"cage-wire","users":[{"uuid":"id","psk":"test","previousPsk":"old"}],"serviceId":"service","tcp":{"allowFlowTrailer":false},"reuse":{"enabled":false}}),
        json!({"type":"adaptive","users":[{"uuid":"id","password":"test"}],"protocols":["http"]}),
    ];
    for mut inbound in variants {
        inbound["name"] = json!("entry");
        accepts(json!({"inbounds":[inbound.clone()]}));
        inbound["unknown"] = json!(true);
        rejects(json!({"inbounds":[inbound]}));
    }

    for mut inbound in [
        json!({"type":"mixed","listen":"127.0.0.1:1080","users":[]}),
        json!({"type":"mixed","listen":"127.0.0.1:1080","measurement":true}),
        json!({"type":"socks5","listen":"127.0.0.1:1080","measurement":true}),
        json!({"type":"vless","users":[{"uuid":"id"}],"measurement":true}),
        json!({"type":"trojan","users":[{"password":"test"}],"measurement":true}),
        json!({"type":"tuic","users":[{"uuid":"id","password":"test"}],"measurement":true}),
        json!({"type":"tun","interfaceName":"test","bypass":{"type":"interface","interface":"eth0","mark":1}}),
        json!({"type":"trojan","users":[{"uuid":"id","password":"test"}]}),
        json!({"type":"vless","users":[{"uuid":"id","password":"test"}]}),
        json!({"type":"hysteria2","users":[{"password":"test"}],"congestion":"taut"}),
        json!({"type":"cage-wire","users":[{"uuid":"id","psk":"test"}]}),
        json!({"type":"cage-wire","serviceId":"service","users":[{"uuid":"id","password":"test"}]}),
        json!({"type":"cage-cable","users":[{"uuid":"id","psk":"test"}],"allowInnerAesGcm":true}),
        json!({"type":"cage-cable","users":[{"uuid":"id","psk":"test"}],"flowReuse":{"wss":{"enabled":true}}}),
        json!({"type":"cage-wire","serviceId":"service","users":[{"uuid":"id","psk":"test"}],"optimisticConnect":true}),
        json!({"type":"cage-cable","users":[{"uuid":"id","psk":"test"}],"optimisticConnect":true}),
        json!({"type":"transparent","listen":"127.0.0.1:1080","bypassMark":1,"optimisticConnect":true}),
        json!({"type":"tun","interfaceName":"test","bypass":{"type":"mark","mark":1},"optimisticConnect":true}),
        json!({"type":"http","users":[{"uuid":"id","password":"test"}],"tls":{"cert":"edge","zeroRtt":true}}),
    ] {
        inbound["name"] = json!("entry");
        rejects(json!({"inbounds":[inbound]}));
    }
}

#[test]
fn endpoints_groups_and_rules_preserve_variant_boundaries() {
    accepts(json!({
        "endpoints": [
            {"type":"interface","name":"lan","interface":"eth0"},
            {"type":"wireguard","name":"wg","privateKey":"test","ipv4":"10.2.0.1","peers":[{"server":"host","publicKey":"test","reserved":[0,1,255]}]},
            {"type":"warp","name":"warp","account":{"type":"auto","acceptTerms":true,"storage":"memory"}}
        ],
        "groups":[
            {"type":"select","name":"manual","source":{"type":"manual","members":["wg","lan"]},"selected":"wg"},
            {"type":"fallback","name":"auto","source":{"type":"all"},"check":{"intervalSecs":30}},
            {"type":"latency","name":"filtered","source":{"type":"filter","name":"node","providers":["test"]}},
            {"type":"load-balance","name":"lb","source":{"type":"all"},"strategy":"least-load"}
        ],
        "classifiers":[{"when":{"type":"and","conditions":[{"type":"app.bundle-id","value":"com.example.app"},{"type":"tag","key":"test","value":[true,"other"]}]},"set":{"test":true},"enabled":false}],
        "rules":["MATCH,DIRECT",{"id":"rule","when":{"type":"or","conditions":[{"type":"script.ref","value":"test"},{"type":"dst.port","value":[80,443]}]},"action":{"type":"route","target":"DIRECT"}}],
        "ruleSets":[{"name":"test","rules":["DOMAIN,example.com"]}],
        "scripts":[{"name":"test","code":"true"}]
    }));

    for document in [
        json!({"endpoints":[{"type":"interface","name":"lan","interface":"eth0","dialer":"DIRECT"}]}),
        json!({"endpoints":[{"type":"wireguard","name":"wg","privateKey":"test","peers":[]}]}),
        json!({"groups":[{"type":"select","name":"test","source":"all"}]}),
        json!({"groups":[{"type":"select","name":"test","source":{"type":"all"},"check":{}}]}),
        json!({"groups":[{"type":"latency","name":"test","source":{"type":"all"},"selected":"node"}]}),
        json!({"groups":[{"type":"select","name":"test","source":{"type":"filter","members":[]}}]}),
        json!({"classifiers":[{"when":{"type":"script.ref","value":"test"},"set":{"x":true}}]}),
        json!({"classifiers":[{"when":{"type":"and","conditions":[{"type":"script.inline","value":"true"}]},"set":{"x":true}}]}),
        json!({"classifiers":[{"when":{"type":"app.bundle_id","value":"test"},"set":{"x":true}}]}),
        json!({"rules":[{"when":{"type":"dst.port","value":"80"},"action":{"type":"route","target":"DIRECT"}}]}),
        json!({"rules":[{"when":{"type":"match","value":true},"action":{"type":"route","target":"DIRECT"}}]}),
        json!({"rules":[{"when":{"type":"match"},"action":{"type":"break"}}]}),
        json!({"ruleSets":[{"type":"rules","name":"test","rules":[]}]}),
    ] {
        rejects(document);
    }
}

#[test]
fn dns_ingress_certificate_and_acme_discriminators() {
    accepts(json!({
        "dns":{
            "upstreams":[
                {"type":"system","name":"system"},
                {"type":"udp","name":"udp","server":"192.0.2.1"},
                {"type":"tcp","name":"tcp","server":"192.0.2.1"},
                {"type":"dot","name":"dot","server":"example.test","sni":"example.test"},
                {"type":"doq","name":"doq","server":"example.test","zeroRtt":false},
                {"type":"doh","name":"doh","url":"https://example.test/dns-query"}
            ],
            "routing":{"mode":"dns-rules","rules":[{"match":{"type":"script.inline","value":"true","geosite":["cn"]},"upstreams":["dot","system"]}],"fallback":"doh"},
            "listen":["127.0.0.1:5353",{"type":"doh","address":"127.0.0.1:8443","cert":"edge"}],
            "fakeIp":{"enabled":false,"domains":["example.test"],"ipv4Range":"198.18.0.0/15","ttlSecs":1}
        },
        "acme":{"account":"default","accounts":{"default":{"directory":"letsencrypt"}},"challenge":{"type":"http-01","mode":{"type":"persistent","listen":["127.0.0.1:80"],"redirectToHttps":true}}},
        "certs":{"edge":{"type":"acme","hosts":["example.test"],"account":{"email":"test@example.test"}}},
        "ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":"edge","alpnBySni":{"example.test":["h2"]}},"h3":{"enabled":false,"congestion":"taut"},"routes":[
            {"type":"connection","sni":"example.test","target":{"type":"upstream","address":"127.0.0.1:444"}},
            {"type":"http","alpn":"h2","path":{"type":"prefix","value":"/test"},"target":{"type":"upstream","origin":"https://example.test"}},
            {"type":"http","target":{"type":"doh"}}
        ]}]
    }));
    for document in [
        json!({"dns":{"upstreams":[{"type":"system","name":"system","server":"1.1.1.1"}]}}),
        json!({"dns":{"upstreams":[{"type":"doh","name":"doh","server":"1.1.1.1"}]}}),
        json!({"dns":{"upstreams":[],"routing":{"mode":"traffic-rules","fallback":"system"}}}),
        json!({"dns":{"upstreams":[],"listen":{"type":"dot","address":"127.0.0.1:853","cert":"edge","path":"/dns-query"}}}),
        json!({"dns":{"upstream":[]}}),
        json!({"certs":{"edge":{"file":{"certificate":"file","privateKey":"key"}}}}),
        json!({"acme":{"challenge":{"type":"tls-alpn-01"}}}),
        json!({"acme":{"challenge":{"type":"http-01","mode":{"type":"webroot","path":"/test","listen":"127.0.0.1:80"}}}}),
        json!({"acme":{"defaultAccountRef":"test"}}),
        json!({"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":"edge"},"routes":[{"type":"connection","host":"example.test","target":{"type":"inbound","name":"entry"}}]}]}),
        json!({"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"certRef":"edge"},"routes":[]}]}),
    ] {
        rejects(document);
    }
}

#[test]
fn root_and_platform_shapes_and_limits() {
    accepts(json!({
        "$schema":"https://cage.rs/schemas/config.v1.schema.json",
        "version":1,
        "capture":{"apps":{"mode":"exclude","include":["test"],"exclude":["agent"]},"bypass":{"cidrs":["10.0.0.0/8"],"ports":[1,65535]},"ebpf":{"inbound":"local","destinations":["0.0.0.0/0"]}},
        "egress":{"dscp":63,"mark":8,"interface":"eth0","sourceIpv4":"192.0.2.1","sourceIpv6":"2001:db8::1","targetFamily":"ipv6"},
        "observability":{"connectionRateHistory":true},
        "provider":{"update":{"mode":"direct-first","outbound":"group"},"sources":[{"id":"test","name":"test","url":"https://example.test","update":{"mode":"direct"}}]},
        "controller":{"listen":"127.0.0.1:9080","virtualIp":"198.19.255.254"},
        "tweak":{"inbound":{"maxFlows":1024},"tcp":{"notSentLowatBytes":0}},
        "platforms":{"linux":{"capture":{"ebpf":{"enabled":false}}},"macos":{"controller":{"webui":false}},"windows":{"capture":{"netfilter":{}}},"ios":{"dns":{"maxInflight":128}},"android":{"observability":{"connectionRateHistory":false}}}
    }));
    for document in [
        json!({"backend":"listeners"}),
        json!({"capture":{"apps":{"mode":"include","processNames":[]}}}),
        json!({"capture":{"bypass":{"cidrs":["not-cidr"]}}}),
        json!({"capture":{"bypass":{"ports":[0]}}}),
        json!({"capture":{"ebpf":{"destinations":[]}}}),
        json!({"egress":{"mark":0}}),
        json!({"egress":{"dscp":64}}),
        json!({"controller":{"address":"198.19.255.254"}}),
        json!({"tweak":{"dns":{"cacheCapacity":0}}}),
        json!({"tweak":{"inbound":{"maxFlows":0}}}),
        json!({"provider":{"sources":[{"id":"x","name":"x","url":"https://example.test","updateIntervalHours":8761}]}}),
        json!({"platforms":{"freebsd":{}}}),
        json!({"platforms":{"linux":{"platforms":{}}}}),
        json!({"platforms":{"linux":{"$schema":"schema"}}}),
        json!({"platforms":{"linux":{"version":1}}}),
        json!({"version":0}),
        json!({"version":2}),
        json!({"version":"1"}),
        json!({"version":null}),
        json!({"platforms":{"linux":{"capture":{"ebpf":{"unknown":true}}}}}),
        json!({"rules":null}),
    ] {
        rejects(document);
    }
}

#[test]
fn omission_and_explicit_null_are_distinct() {
    accepts(json!({}));
    accepts(
        json!({"proxies":[{"type":"cage-wire","name":"wire","server":"host","port":443,"uuid":"id","psk":"test","tls":{},"tcp":{},"ktls":{}}]}),
    );
    let tcp: v1::WireClientTcp =
        serde_json::from_value(json!({"rawEscalationBytes":null})).unwrap();
    assert_eq!(
        tcp.raw_escalation_bytes,
        Some(RawEscalationBytes::Disabled(()))
    );
    assert_eq!(
        serde_json::to_value(tcp).unwrap(),
        json!({"rawEscalationBytes":null})
    );
    assert!(serde_json::from_value::<v1::WireClientTcp>(json!({"flowTrailer":null})).is_err());
}

#[test]
fn platform_override_merges_sections_and_replaces_tagged_variants() {
    let base = json!({
        "capture":{"apps":{"mode":"include","include":["first"],"exclude":["other"]},"ebpf":{"inbound":"local","destinations":["0.0.0.0/0"]}},
        "routing":{"mode":"rule","global":{"outbound":"group"},"direct":{"outbound":"DIRECT"}},
        "dns":{"upstreams":[{"type":"system","name":"local"}],"routing":{"mode":"dns-rules","fallback":"local"},"fakeIp":{"domains":["example.test"],"enabled":true}},
        "provider":{"update":{"mode":"outbound","outbound":"group"}},
        "acme":{"accounts":{"default":{"directory":"letsencrypt","email":"old@example.test"}}},
        "certs":{"edge":{"type":"acme","hosts":["edge.example.test"]}},
        "ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":"edge"},"routes":[]}],
        "observability":{"connectionRateHistory":true},
        "platforms":{
            "linux":{"capture":{"apps":{"mode":"exclude"},"ebpf":{"enabled":false}},"routing":{"mode":"global"},
                     "provider":{"update":{"mode":"direct"}},"dns":{"routing":{"mode":"traffic-rules"},"fakeIp":{"enabled":false}},
                     "acme":{"accounts":{"default":{"email":"new@example.test"}}},
                     "certs":{"edge":{"type":"file","certificate":"cert.pem","privateKey":"key.pem"}},
                     "ingress":[],"observability":{"connectionRateHistory":false}},
            "windows":{"capture":{"apps":{"include":[]},"netfilter":{}}}
        }
    });
    let config: Config = serde_json::from_value(base.clone()).unwrap();
    let linux = serde_json::to_value(config.effective_for_platform("linux").unwrap()).unwrap();
    assert_eq!(
        linux["capture"]["apps"],
        json!({"mode":"exclude","include":["first"],"exclude":["other"]})
    );
    assert_eq!(
        linux["capture"]["ebpf"],
        json!({"inbound":"local","destinations":["0.0.0.0/0"],"enabled":false})
    );
    assert_eq!(
        linux["routing"],
        json!({"mode":"global","global":{"outbound":"group"},"direct":{"outbound":"DIRECT"}})
    );
    assert_eq!(linux["provider"]["update"], json!({"mode":"direct"}));
    assert_eq!(linux["dns"]["routing"], json!({"mode":"traffic-rules"}));
    assert_eq!(
        linux["dns"]["fakeIp"],
        json!({"domains":["example.test"],"enabled":false})
    );
    assert_eq!(linux["dns"]["upstreams"], base["dns"]["upstreams"]);
    assert_eq!(
        linux["acme"]["accounts"]["default"],
        json!({"directory":"letsencrypt","email":"new@example.test"})
    );
    assert_eq!(
        linux["certs"]["edge"],
        json!({"type":"file","certificate":"cert.pem","privateKey":"key.pem"})
    );
    assert_eq!(linux["ingress"], json!([]));
    assert_eq!(
        linux["observability"]["connectionRateHistory"],
        json!(false)
    );
    assert!(linux.get("platforms").is_none());

    let windows = serde_json::to_value(config.effective_for_platform("windows").unwrap()).unwrap();
    assert_eq!(windows["capture"]["apps"]["include"], json!([]));
    assert_eq!(windows["capture"]["apps"]["exclude"], json!(["other"]));
    assert_eq!(windows["capture"]["netfilter"], json!({}));
    assert_eq!(
        serde_json::to_value(config).unwrap(),
        base,
        "merging must not mutate the source"
    );
}

#[test]
fn platform_override_requires_a_valid_effective_shape() {
    let config: Config = serde_json::from_value(json!({
        "platforms":{"linux":{"capture":{"ebpf":{"enabled":false}}}}
    }))
    .unwrap();
    assert!(config.effective_for_platform("macos").is_ok());
    assert!(config.effective_for_platform("linux").is_err());
}

#[test]
fn generated_property_names_obey_the_frozen_naming_rule() {
    fn visit(value: &Value) {
        if let Some(properties) = value.get("properties").and_then(Value::as_object) {
            for key in properties.keys() {
                assert!(!key.contains('_'), "noncanonical object key: {key}");
                assert!(
                    key == "$schema" || key.chars().next().unwrap().is_ascii_lowercase(),
                    "noncanonical object key: {key}"
                );
            }
        }
        match value {
            Value::Object(fields) => fields.values().for_each(visit),
            Value::Array(items) => items.iter().for_each(visit),
            _ => {}
        }
    }
    visit(&serde_json::to_value(v1::schema()).unwrap());

    rejects(
        json!({"proxies":[{"type":"socks5","name":"node","server":"host","port":1080,"multiplier":-1.0}]}),
    );
    rejects(json!({"proxies":[{"type":"socks5","name":"node","server":"host","port":65536}]}));
}

#[test]
fn document_and_named_sections_require_objects_not_positional_arrays() {
    for value in [
        json!([]),
        json!({"capture":[]}),
        json!({"platforms":{"linux":[]}}),
        json!({"acme":[]}),
        json!({"proxies":[{"name":"a","type":"socks5","server":"host","port":1080,"tls":[]}]}),
    ] {
        rejects(value);
    }
    assert!(serde_json::from_str::<v1::Config>(r#"{"rules":[],"rules":[]}"#).is_err());
}

#[test]
fn anytls_multiplex_is_opt_in_and_bounded() {
    let base =
        json!({"name":"example","type":"anytls","server":"host","port":443,"password":"test"});
    accepts(json!({"proxies":[base]}));
    let mut node = base;
    for limit in [1, 2, 4, 8, 16, 0, 17] {
        node["multiplex"] = json!({"enabled":true,"maxStreams":limit});
        let document = json!({"proxies":[node]});
        if (1..=16).contains(&limit) {
            accepts(document);
        } else {
            rejects(document);
        }
    }
    let options: v1::AnyTlsMultiplex = serde_json::from_value(json!({"maxStreams":8})).unwrap();
    assert!(!options.enabled);
}
