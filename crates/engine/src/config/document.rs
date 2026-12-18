//! Strict document boundary. Runtime structs retain their normalized fields;
//! only config_model::v1 can be decoded or written as a configuration document.
use config_model::v1::{self, convert::*};
use serde_json::{Value, json};

fn array(o: &mut Object, name: &str, f: impl Fn(&mut Object)) {
    if let Some(items) = o.get_mut(name).and_then(Value::as_array_mut) {
        for item in items {
            if let Some(o) = item.as_object_mut() {
                f(o);
            }
        }
    }
}
fn edit(o: &mut Object, name: &str, f: impl Fn(&mut Object)) {
    if let Some(item) = o.get_mut(name).and_then(Value::as_object_mut) {
        f(item);
    }
}
fn set_default(o: &mut Object, key: &str, value: Value) {
    if !o.contains_key(key) {
        o.insert(key.into(), value);
    }
}
fn prune_empty(o: &mut Object, key: &str) {
    if o.get(key)
        .is_some_and(|v| v == &json!({}) || v == &json!([]))
    {
        o.remove(key);
    }
}
fn bool_value(value: Option<Value>, fallback: bool) -> bool {
    value.and_then(|v| v.as_bool()).unwrap_or(fallback)
}
fn array_value(value: Value) -> Value {
    match value {
        Value::Array(_) => value,
        value => json!([value]),
    }
}
fn one_or_array(value: Value) -> Value {
    match value {
        Value::Array(mut arr) if arr.len() == 1 => arr.pop().unwrap(),
        value => value,
    }
}
fn dns_route_decode(o: &mut Object) {
    enum_name(o, "mode", "dns-rules", "dnsRules");
    enum_name(o, "mode", "traffic-rules", "trafficRules");
    if let Some(value) = o.remove("fallback") {
        o.insert("fallback".into(), array_value(value));
    }
    array(o, "rules", |rule| {
        rename(rule, "upstreams", "upstream");
        if let Some(value) = rule.remove("upstream") {
            rule.insert("upstream".into(), array_value(value));
        }
        let mut condition = nested(rule, "match");
        if let Some(kind) = condition
            .remove("type")
            .and_then(|v| v.as_str().map(str::to_owned))
        {
            let mut m = Object::new();
            if kind == "script.inline" {
                put(rule, "geosite", take(&mut condition, "geosite"));
                put(&mut m, "inline_script", take(&mut condition, "value"));
            } else if let Some(value) = take(&mut condition, "value") {
                m.insert(kind, array_value(value));
            }
            rule.insert("match".into(), Value::Object(m));
        }
    });
}
pub fn validate_dns_rule(rule: v1::DnsRule) -> Result<(), String> {
    let mut route = object(json!({"mode":"dns-rules","rules":[rule],"fallback":[]}));
    dns_route_decode(&mut route);
    let rule: dns::RoutingRule =
        serde_json::from_value(route["rules"][0].clone()).map_err(|e| e.to_string())?;
    rule.validate_inline_script()
}

fn dns_route_encode(o: &mut Object) {
    set_default(o, "mode", json!("dnsRules"));
    enum_name(o, "mode", "dnsRules", "dns-rules");
    enum_name(o, "mode", "trafficRules", "traffic-rules");
    if o.get("mode") == Some(&json!("traffic-rules")) {
        o.remove("rules");
        o.remove("fallback");
        return;
    }
    if let Some(v) = o.remove("fallback") {
        o.insert("fallback".into(), one_or_array(v));
    }
    array(o, "rules", |rule| {
        rename(rule, "upstream", "upstreams");
        if let Some(v) = rule.remove("upstreams") {
            rule.insert("upstreams".into(), one_or_array(v));
        }
        let old = nested(rule, "match");
        if let Some((kind, value)) = old.into_iter().next() {
            let mut m = Object::new();
            if kind == "inline_script" {
                m.insert("type".into(), json!("script.inline"));
                m.insert("value".into(), value);
                put(&mut m, "geosite", take(rule, "geosite"));
            } else {
                m.insert("type".into(), json!(kind));
                m.insert("value".into(), one_or_array(value));
                rule.remove("geosite");
            }
            rule.insert("match".into(), Value::Object(m));
        }
    });
}
fn listen_transform(o: &mut Object, key: &str, f: impl Fn(&mut Object)) {
    if let Some(listen) = o.get_mut(key) {
        match listen {
            Value::Array(items) => {
                for item in items {
                    if let Some(o) = item.as_object_mut() {
                        f(o)
                    }
                }
            }
            Value::Object(o) => f(o),
            _ => {}
        }
    }
}
fn dns_decode(o: &mut Object) {
    rename(o, "upstreams", "upstream");
    array(o, "upstream", |u| rename(u, "sni", "serverName"));
    edit(o, "routing", dns_route_decode);
    edit(o, "fakeIp", |f| {
        set_default(f, "enabled", json!(true));
        for (a, b) in [
            ("domains", "domain"),
            ("domainSuffixes", "domainSuffix"),
            ("ipv4Range", "inet4Range"),
            ("ipv6Range", "inet6Range"),
            ("ttlSecs", "ttl"),
        ] {
            rename(f, a, b);
        }
    });
    listen_transform(o, "listen", |l| {
        if let Some(cert) = take(l, "cert") {
            l.insert("tls".into(), json!({"certRef":cert}));
        }
    });
}
fn dns_encode(o: &mut Object) {
    rename(o, "upstream", "upstreams");
    array(o, "upstreams", |u| {
        rename(u, "serverName", "sni");
        clean_nulls(u);
        prune_empty(u, "bootstrap");
    });
    edit(o, "routing", |routing| {
        dns_route_encode(routing);
        if routing.get("mode") == Some(&json!("dns-rules")) {
            // The normalized DNS serializer omits an empty fallback, but the
            // document requires it. A platform or mode may supply a valid one.
            set_default(routing, "fallback", json!([]));
            prune_empty(routing, "rules");
        }
    });
    edit(o, "fakeIp", |f| {
        default(f, "enabled", json!(true));
        default(f, "mode", json!("exclude"));
        default(f, "inet4Range", json!("198.18.0.0/15"));
        default(f, "ttl", json!(1));
        for (a, b) in [
            ("domain", "domains"),
            ("domainSuffix", "domainSuffixes"),
            ("inet4Range", "ipv4Range"),
            ("inet6Range", "ipv6Range"),
            ("ttl", "ttlSecs"),
        ] {
            rename(f, a, b);
        }
    });
    listen_transform(o, "listen", |l| {
        let mut tls = nested(l, "tls");
        put(l, "cert", take(&mut tls, "certRef"));
        default(l, "allowPublic", json!(false));
    });
    default(o, "timeoutMs", json!(5000));
    default(o, "maxInflight", json!(256));
    prune_empty(o, "listen");
    prune_empty(o, "hijack");
}

fn account_decode(o: &mut Object, reference: &str) {
    match take(o, "account") {
        Some(Value::String(name)) => {
            o.insert(reference.into(), json!(name));
        }
        Some(Value::Object(inline)) => o.extend(inline),
        _ => {}
    }
}
fn account_encode(o: &mut Object, reference: &str) {
    let account = if let Some(reference) = take(o, reference) {
        Some(reference)
    } else {
        let fields = extract(o, &["directory", "email", "eab"]);
        (!fields.is_empty()).then_some(Value::Object(fields))
    };
    put(o, "account", account);
}
fn challenge_decode(o: &mut Object) {
    match o.get("type").and_then(Value::as_str) {
        Some("http-01") => {
            let mut mode = nested(o, "mode");
            let kind = take(&mut mode, "type").unwrap_or(json!("on-demand"));
            if kind == json!("webroot") {
                rename(&mut mode, "path", "webroot");
            } else {
                o.insert("mode".into(), kind);
            }
            o.extend(mode);
        }
        Some("dns-01") => rename(o, "provider", "providerRef"),
        _ => {}
    }
}
fn challenge_encode(o: &mut Object) {
    match o.get("type").and_then(Value::as_str) {
        Some("http-01") => {
            let mut mode = extract(o, &["mode", "listen", "redirectToHttps", "webroot"]);
            let kind = if mode.contains_key("webroot") {
                rename(&mut mode, "webroot", "path");
                "webroot".to_owned()
            } else {
                take(&mut mode, "mode")
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "on-demand".into())
            };
            mode.remove("mode");
            default(&mut mode, "redirectToHttps", json!(false));
            if mode.len() > 0 || kind != "on-demand" {
                mode.insert("type".into(), json!(kind));
                o.insert("mode".into(), Value::Object(mode));
            }
        }
        Some("dns-01") => rename(o, "providerRef", "provider"),
        _ => {}
    }
}
fn acme_decode(o: &mut Object, reference: &str) {
    account_decode(o, reference);
    edit(o, "challenge", challenge_decode);
}
fn acme_encode(o: &mut Object, reference: &str) {
    clean_nulls(o);
    account_encode(o, reference);
    edit(o, "challenge", challenge_encode);
}
fn cert_decode(cert: Value) -> Value {
    let mut cert = object(cert);
    let kind = take(&mut cert, "type").unwrap_or(json!("file"));
    if kind == json!("acme") {
        acme_decode(&mut cert, "accountRef");
        json!({"acme":cert})
    } else {
        json!({"file":cert})
    }
}
fn cert_encode(cert: Value) -> Value {
    let mut cert = object(cert);
    if let Some(acme) = take(&mut cert, "acme") {
        let mut acme = object(acme);
        acme_encode(&mut acme, "accountRef");
        acme.insert("type".into(), json!("acme"));
        Value::Object(acme)
    } else {
        let mut file = take(&mut cert, "file")
            .map(object)
            .unwrap_or_else(|| extract(&mut cert, &["certificate", "privateKey"]));
        file.insert("type".into(), json!("file"));
        Value::Object(file)
    }
}
fn server_tls_decode(o: &mut Object) {
    if let Some(cert) = take(o, "cert") {
        match cert {
            Value::String(name) => {
                o.insert("certRef".into(), json!(name));
            }
            value => o.extend(object(cert_decode(value))),
        }
    }
}
fn server_tls_encode(o: &mut Object, quic: bool, ingress: bool) {
    clean_nulls(o);
    let cert = if let Some(reference) = take(o, "certRef") {
        reference
    } else {
        cert_encode(Value::Object(extract(
            o,
            &["file", "acme", "certificate", "privateKey"],
        )))
    };
    o.insert("cert".into(), cert);
    default(o, "alpn", json!([]));
    default(o, "zeroRtt", json!(false));
    if !quic {
        o.remove("zeroRtt");
    }
    if !ingress {
        o.remove("alpnBySni");
    }
    edit(o, "ech", |e| default(e, "enabled", json!(true)));
}
fn congestion_decode(o: &mut Object) {
    rename(o, "congestion", "congestionController");
    enum_name(o, "congestionController", "bbr-quiche", "bbr_quiche");
    enum_name(o, "congestionController", "new-reno", "new_reno");
}
fn congestion_encode(o: &mut Object) {
    rename(o, "congestionController", "congestion");
    enum_name(o, "congestion", "bbr_quiche", "bbr-quiche");
    enum_name(o, "congestion", "new_reno", "new-reno");
}
pub(crate) fn inbound_decode(o: &mut Object) {
    let kind = o
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    edit(o, "tls", server_tls_decode);
    if kind == "tun" {
        let mut bypass = nested(o, "bypass");
        rename(&mut bypass, "mark", "bypassMark");
        rename(&mut bypass, "interface", "bypassInterface");
        bypass.remove("type");
        o.extend(bypass);
    }
    if matches!(kind.as_str(), "vless" | "trojan") {
        let mut tr = nested(o, "transport");
        rename(&mut tr, "type", "network");
        rename(&mut tr, "path", "wsPath");
        rename(&mut tr, "serviceName", "grpcServiceName");
        o.extend(tr);
    }
    if matches!(kind.as_str(), "cage-cable" | "cage-wire") {
        array(o, "users", |u| rename(u, "psk", "password"));
    }
    if kind == "cage-cable" {
        let mut capabilities = nested(o, "capabilities");
        for (from, to) in [
            ("innerAesGcm", "allowInnerAesGcm"),
            ("udpMultiTarget", "allowUdpMultiTarget"),
        ] {
            rename(&mut capabilities, from, to);
        }
        o.extend(capabilities);
    }
    if kind == "cage-wire" {
        edit(o, "ktls", |k| set_default(k, "enabled", json!(true)));
    }
    congestion_decode(o);
}
pub(crate) fn inbound_encode(o: &mut Object) {
    clean_nulls(o);
    let kind = o
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if !matches!(kind.as_str(), "mixed" | "transparent" | "tun" | "socks5") {
        set_default(o, "users", json!([]));
    }
    edit(o, "tls", |t| {
        server_tls_encode(t, matches!(kind.as_str(), "tuic" | "adaptive"), false)
    });
    if kind == "tun" {
        let mut bypass = extract(o, &["bypassMark", "bypassInterface"]);
        let tp = if bypass.contains_key("bypassMark") {
            rename(&mut bypass, "bypassMark", "mark");
            "mark"
        } else {
            rename(&mut bypass, "bypassInterface", "interface");
            "interface"
        };
        bypass.insert("type".into(), json!(tp));
        o.insert("bypass".into(), Value::Object(bypass));
    }
    if matches!(kind.as_str(), "vless" | "trojan") {
        let mut tr = extract(o, &["network", "wsPath", "grpcServiceName"]);
        let tp = tr.remove("network").unwrap_or(json!("tcp"));
        if tp == json!("ws") {
            rename(&mut tr, "wsPath", "path");
            tr.remove("grpcServiceName");
            default(&mut tr, "path", json!("/"));
        } else if tp == json!("grpc") {
            rename(&mut tr, "grpcServiceName", "serviceName");
            tr.remove("wsPath");
        }
        if tp != json!("tcp") {
            tr.insert("type".into(), tp);
            o.insert("transport".into(), Value::Object(tr));
        }
    }
    if matches!(kind.as_str(), "cage-cable" | "cage-wire") {
        array(o, "users", |u| rename(u, "password", "psk"));
    }
    if kind == "cage-cable" {
        let mut cap = extract(
            o,
            &["allowInnerAesGcm", "allowUdpMultiTarget", "h3Datagram"],
        );
        for (from, to) in [
            ("allowInnerAesGcm", "innerAesGcm"),
            ("allowUdpMultiTarget", "udpMultiTarget"),
        ] {
            rename(&mut cap, from, to);
        }
        insert_object(o, "capabilities", cap);
    }
    if kind == "cage-wire" {
        o.remove("standby");
        o.remove("allowInnerTlsShaping");
        edit(o, "tcp", |t| {
            t.remove("mode");
            t.remove("flowTrailer");
            t.remove("initialPadding");
            default(t, "rawEscalationBytes", json!(1048576));
            default(t, "allowFlowTrailer", json!(true));
        });
        prune_empty(o, "tcp");
        edit(o, "ktls", |k| {
            k.remove("mode");
            default(k, "enabled", json!(true));
            default(k, "pipeSizeKiB", json!(256));
        });
    }
    congestion_encode(o);
}
pub(crate) fn ingress_decode(o: &mut Object) {
    edit(o, "tls", server_tls_decode);
    let h3 = take(o, "h3").map(object);
    if let Some(mut h3) = h3 {
        o.insert("h3Configured".into(), json!(true));
        let enabled = bool_value(take(&mut h3, "enabled"), true);
        o.insert("h3".into(), json!(enabled));
        o.extend(h3);
        congestion_decode(o);
    }
    array(o, "routes", |r| {
        rename(r, "type", "level");
        let mut target = nested(r, "target");
        match target
            .remove("type")
            .and_then(|v| v.as_str().map(str::to_owned))
            .as_deref()
        {
            Some("inbound") => rename(&mut target, "name", "inbound"),
            Some("upstream") => {
                rename(&mut target, "origin", "upstream");
                rename(&mut target, "address", "upstream");
            }
            Some("doh") => {
                r.insert("doh".into(), Value::Object(target));
                target = Object::new();
            }
            _ => {}
        }
        r.extend(target);
        let mut path = nested(r, "path");
        if let Some(kind) = take(&mut path, "type") {
            put(
                r,
                if kind == json!("prefix") {
                    "pathPrefix"
                } else {
                    "path"
                },
                take(&mut path, "value"),
            );
        }
    });
}
pub(crate) fn ingress_encode(o: &mut Object) {
    set_default(o, "routes", json!([]));
    edit(o, "tls", |t| server_tls_encode(t, false, true));
    let enabled = bool_value(take(o, "h3"), false);
    let configured = bool_value(take(o, "h3Configured"), false);
    congestion_encode(o);
    let mut h3 = extract(o, &["congestion"]);
    if configured || enabled || !h3.is_empty() {
        if !enabled {
            h3.insert("enabled".into(), json!(false));
        }
        o.insert("h3".into(), Value::Object(h3));
    }
    array(o, "routes", |r| {
        clean_nulls(r);
        let level = take(r, "level").unwrap_or_else(|| {
            json!(if ["host", "path", "pathPrefix", "headers", "doh"]
                .iter()
                .any(|k| r.contains_key(*k))
            {
                "http"
            } else {
                "connection"
            })
        });
        let target = if let Some(name) = take(r, "inbound") {
            json!({"type":"inbound","name":name})
        } else if let Some(upstream) = take(r, "upstream") {
            if level == json!("http") {
                json!({"type":"upstream","origin":upstream})
            } else {
                json!({"type":"upstream","address":upstream})
            }
        } else {
            let mut doh = nested(r, "doh");
            doh.insert("type".into(), json!("doh"));
            Value::Object(doh)
        };
        r.insert("type".into(), level);
        r.insert("target".into(), target);
        if let Some(path) = take(r, "path") {
            r.insert("path".into(), json!({"type":"exact","value":path}));
        } else if let Some(path) = take(r, "pathPrefix") {
            r.insert("path".into(), json!({"type":"prefix","value":path}));
        }
    });
}
fn routing_edit(o: &mut Object, f: fn(&mut Object)) {
    for mode in ["rule", "global", "direct"] {
        edit(o, mode, |slot| edit(slot, "dns", f));
    }
}
fn map_certs(o: &mut Object, f: fn(Value) -> Value) {
    if let Some(certs) = o.get_mut("certs").and_then(Value::as_object_mut) {
        for (_, cert) in certs {
            *cert = f(std::mem::take(cert));
        }
    }
}

pub(super) fn decode(document: v1::Config) -> Value {
    let mut o = object(serde_json::to_value(document).expect("v1 document"));
    let mut provider = nested(&mut o, "provider");
    rename(&mut provider, "sources", "providers");
    rename(&mut provider, "update", "providerUpdate");
    o.extend(provider);
    rename(&mut o, "groups", "proxyGroups");

    rename(&mut o, "classifiers", "classifier");

    edit(&mut o, "dns", dns_decode);
    edit(&mut o, "routing", |r| routing_edit(r, dns_decode));
    edit(&mut o, "acme", |a| acme_decode(a, "defaultAccountRef"));
    map_certs(&mut o, cert_decode);
    edit(&mut o, "controller", |c| rename(c, "virtualIp", "address"));
    let mut obs = nested(&mut o, "observability");
    put(
        &mut o,
        "connectionRateHistory",
        take(&mut obs, "connectionRateHistory"),
    );
    let mut capture = nested(&mut o, "capture");
    if capture.contains_key("apps") {
        o.insert("applicationFilterConfigured".into(), json!(true));
    }
    rename(&mut capture, "apps", "applicationFilter");
    let mut bypass = nested(&mut capture, "bypass");
    rename(&mut bypass, "cidrs", "bypassCidr");
    rename(&mut bypass, "ports", "bypassPorts");
    o.extend(bypass);
    let ebpf = take(&mut capture, "ebpf").map(object);
    let netfilter = take(&mut capture, "netfilter").map(object);
    if let Some(mut ebpf) = ebpf {
        let enabled = bool_value(take(&mut ebpf, "enabled"), true);
        o.insert("capture".into(), Value::Object(ebpf));
        o.insert("captureEnabled".into(), json!(enabled));
    }
    if let Some(mut netfilter) = netfilter {
        o.insert(
            "netfilterEnabled".into(),
            json!(bool_value(take(&mut netfilter, "enabled"), true)),
        );
    }
    o.extend(capture);
    if let Some(egress) = o.get_mut("egress").and_then(Value::as_object_mut) {
        if let Some(value) = take(egress, "dscp") {
            o.insert("bypassDscp".into(), value);
        }
    }
    if let Some(tweak) = o.get_mut("tweak").and_then(Value::as_object_mut) {
        let mut inbound = nested(tweak, "inbound");
        put(&mut o, "maxInboundFlows", take(&mut inbound, "maxFlows"));
    }
    Value::Object(o)
}

pub(super) fn encode(value: Value) -> Result<v1::Config, serde_json::Error> {
    let mut o = object(value);
    clean_nulls(&mut o);
    let mut provider = extract(&mut o, &["providers", "providerUpdate"]);
    rename(&mut provider, "providers", "sources");
    rename(&mut provider, "providerUpdate", "update");
    array(&mut provider, "sources", |p| {
        default(p, "format", json!("auto"));
        default(p, "updateIntervalHours", json!(24));
    });
    insert_object(&mut o, "provider", provider);
    rename(&mut o, "proxyGroups", "groups");

    rename(&mut o, "classifier", "classifiers");

    edit(&mut o, "dns", dns_encode);
    edit(&mut o, "routing", |r| {
        routing_edit(r, |d| {
            rename(d, "upstream", "upstreams");
            array(d, "upstreams", |u| {
                rename(u, "serverName", "sni");
                clean_nulls(u);
                prune_empty(u, "bootstrap");
            });
            edit(d, "routing", dns_route_encode);
        })
    });
    edit(&mut o, "acme", |a| acme_encode(a, "defaultAccountRef"));
    map_certs(&mut o, cert_encode);
    edit(&mut o, "controller", |c| {
        rename(c, "address", "virtualIp");
        default(c, "virtualIp", json!("198.19.255.254"));
        default(c, "webui", json!(true));
    });
    let mut obs = extract(&mut o, &["connectionRateHistory"]);
    default(&mut obs, "connectionRateHistory", json!(false));
    insert_object(&mut o, "observability", obs);
    edit(&mut o, "privacy", |p| default(p, "blockStun", json!(false)));
    let mut capture = extract(&mut o, &["applicationFilter", "sourceMacInterfaces"]);
    let apps_configured = bool_value(take(&mut o, "applicationFilterConfigured"), false);
    rename(&mut capture, "applicationFilter", "apps");
    if let Some(apps) = capture.get_mut("apps").and_then(Value::as_object_mut) {
        default(apps, "include", json!([]));
        default(apps, "exclude", json!([]));
    }
    if !apps_configured && capture.get("apps") == Some(&json!({"mode":"all"})) {
        capture.remove("apps");
    }
    let mut bypass = extract(&mut o, &["bypassCidr", "bypassPorts"]);
    rename(&mut bypass, "bypassCidr", "cidrs");
    rename(&mut bypass, "bypassPorts", "ports");
    insert_object(&mut capture, "bypass", bypass);
    let enabled = bool_value(take(&mut o, "captureEnabled"), true);
    if let Some(mut ebpf) = take(&mut o, "capture").map(object) {
        if !enabled {
            ebpf.insert("enabled".into(), json!(false));
        }
        capture.insert("ebpf".into(), Value::Object(ebpf));
    }
    if let Some(enabled) = take(&mut o, "netfilterEnabled") {
        capture.insert(
            "netfilter".into(),
            if enabled == json!(true) {
                json!({})
            } else {
                json!({"enabled":false})
            },
        );
    }
    o.remove("backend");
    insert_object(&mut o, "capture", capture);
    let mut egress = nested(&mut o, "egress");
    put(&mut egress, "dscp", take(&mut o, "bypassDscp"));
    default(&mut egress, "dscp", json!(0));
    insert_object(&mut o, "egress", egress);
    if let Some(max) = take(&mut o, "maxInboundFlows") {
        let mut tweak = nested(&mut o, "tweak");
        tweak.insert("inbound".into(), json!({"maxFlows":max}));
        o.insert("tweak".into(), Value::Object(tweak));
    }
    edit(&mut o, "tweak", |t| {
        t.remove("dns");
    });
    for key in [
        "privacy",
        "proxies",
        "rules",
        "groups",
        "classifiers",
        "ruleSets",
        "inbounds",
        "ingress",
        "endpoints",
        "scripts",
        "provider",
        "certs",
        "platforms",
        "tweak",
    ] {
        prune_empty(&mut o, key);
    }
    serde_json::from_value(Value::Object(o))
}

/// Internal editor view-model boundary. This is never used to parse a configuration file.
pub fn editor_resource_to_document(kind: &str, value: Value) -> Result<Value, String> {
    let mut value = object(value);
    match kind {
        "proxy" => {
            return serde_json::to_value(
                config_model::v1::convert::encode_proxy(Value::Object(value))
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string());
        }
        "group" => group_encode(&mut value),
        "endpoint" => endpoint_encode(&mut value),
        "provider" => rename(&mut value, "providerUpdate", "update"),
        "rule-set" => {
            value.remove("type");
        }
        _ => return Err("Unknown editor resource type".into()),
    }
    Ok(Value::Object(value))
}

/// Decode a validated document resource into the mobile editor's form fields.
pub fn editor_resource_from_document(kind: &str, value: Value) -> Result<Value, String> {
    if kind == "proxy" {
        let proxy = serde_json::from_value::<v1::ProxyNode>(value).map_err(|e| e.to_string())?;
        return Ok(config_model::v1::convert::decode_proxy(proxy));
    }
    let mut value = object(value);
    match kind {
        "group" => group_decode(&mut value),
        "endpoint" => endpoint_decode(&mut value),
        "provider" => rename(&mut value, "update", "providerUpdate"),
        "rule-set" => {}
        _ => return Err("Unknown editor resource type".into()),
    }
    Ok(Value::Object(value))
}

/// Normalize fixture-builder values for tests which still construct runtime
/// records programmatically. This module is not built into production entry
/// points. Public configuration decoding always uses v1::Config.
#[cfg(test)]
pub mod fixtures {
    use super::*;
    use serde_json::Value;

    fn drop_nulls(o: &mut Object) {
        o.retain(|k, v| !v.is_null() || k == "rawEscalationBytes");
        for value in o.values_mut() {
            if let Some(o) = value.as_object_mut() {
                drop_nulls(o);
            }
        }
    }
    pub fn proxy(value: Value) -> Value {
        if serde_json::from_value::<v1::ProxyNode>(value.clone()).is_ok() {
            return value;
        }
        let mut o = object(value);
        if o.get("type") == Some(&json!("hy2")) {
            o.insert("type".into(), json!("hysteria2"));
        }
        if o.get("type") == Some(&json!("vless")) && !o.contains_key("tls") {
            o.insert("tls".into(), json!(true));
        }
        if o.get("type") == Some(&json!("cage-wire"))
            && o.get("reuse").is_some_and(Value::is_boolean)
        {
            return Value::Object(o);
        }
        if let Some(tls) = o.get("tls").and_then(Value::as_object) {
            // Already document TLS; only normalize remaining legacy fields.
            if o.get("type").and_then(Value::as_str) != Some("cage-wire")
                && tls.contains_key("cert")
            {
                return Value::Object(o);
            }
        }
        config_model::v1::convert::proxy_document_value(Value::Object(o))
    }
    pub fn inbound(mut value: Value) -> Value {
        if serde_json::from_value::<v1::InboundConfig>(value.clone()).is_ok() {
            return value;
        }
        let Some(o) = value.as_object_mut() else {
            return value;
        };
        drop_nulls(o);
        if o.get("tls")
            .and_then(Value::as_object)
            .is_some_and(|tls| tls.contains_key("cert"))
        {
            // Convert only transport/user fields while retaining the already-tagged TLS.
            let tls = o.remove("tls");
            inbound_encode(o);
            put(o, "tls", tls);
        } else {
            inbound_encode(o);
        }
        value
    }
    fn ingress(mut value: Value) -> Value {
        if serde_json::from_value::<v1::IngressConfig>(value.clone()).is_ok() {
            return value;
        }
        let Some(o) = value.as_object_mut() else {
            return value;
        };
        drop_nulls(o);
        set_default(o, "routes", json!([]));
        let tls = o.get("tls").filter(|v| v.get("cert").is_some()).cloned();
        if tls.is_some() {
            o.remove("tls");
        }
        let routes = o
            .get("routes")
            .filter(|routes| {
                routes
                    .as_array()
                    .is_some_and(|r| r.iter().all(|r| r.get("type").is_some()))
            })
            .cloned();
        if routes.is_some() {
            o.remove("routes");
        }
        ingress_encode(o);
        put(o, "tls", tls);
        put(o, "routes", routes);
        value
    }
    fn group(mut value: Value) -> Value {
        if serde_json::from_value::<v1::Group>(value.clone()).is_ok() {
            return value;
        }
        if let Some(o) = value.as_object_mut() {
            set_default(o, "type", json!("select"));
            if o.get("source").is_some_and(Value::is_string) {
                group_encode(o);
            }
        }
        value
    }
    fn endpoint(mut value: Value) -> Value {
        if serde_json::from_value::<v1::EndpointNode>(value.clone()).is_ok() {
            return value;
        }
        if let Some(o) = value.as_object_mut() {
            endpoint_encode(o);
        }
        value
    }
    pub fn document(value: Value) -> Value {
        if serde_json::from_value::<v1::Config>(value.clone()).is_ok() {
            return value;
        }
        let mut o = object(value);
        for (field, transform) in [
            ("proxies", proxy as fn(Value) -> Value),
            ("inbounds", inbound),
            ("ingress", ingress),
            ("endpoints", endpoint),
            ("groups", group),
            ("proxyGroups", group),
        ] {
            if let Some(values) = o.get_mut(field).and_then(Value::as_array_mut) {
                for value in values {
                    *value = transform(std::mem::take(value));
                }
            }
        }
        if let Some(layers) = o.get_mut("platforms").and_then(Value::as_object_mut) {
            for layer in layers.values_mut() {
                *layer = document(std::mem::take(layer));
            }
        }
        rename(&mut o, "proxyGroups", "groups");
        rename(&mut o, "classifier", "classifiers");
        if let Some(values) = o.get_mut("classifiers").and_then(Value::as_array_mut) {
            for value in values {
                if let Some(v) = value.as_object_mut() {
                    if let Some(disabled) = take(v, "disabled").and_then(|v| v.as_bool()) {
                        v.insert("enabled".into(), json!(!disabled));
                    }
                }
            }
        }
        let mut provider = extract(&mut o, &["providers", "providerUpdate"]);
        rename(&mut provider, "providers", "sources");
        rename(&mut provider, "providerUpdate", "update");
        array(&mut provider, "sources", |source| {
            rename(source, "providerUpdate", "update")
        });
        if !provider.is_empty() {
            o.insert("provider".into(), Value::Object(provider));
        }
        let mut capture = extract(&mut o, &["applicationFilter", "sourceMacInterfaces"]);
        rename(&mut capture, "applicationFilter", "apps");
        if let Some(apps) = capture.get_mut("apps").and_then(Value::as_object_mut) {
            if let Some(names) = take(apps, "processNames") {
                let key = if apps.get("mode") == Some(&json!("exclude")) {
                    "exclude"
                } else {
                    "include"
                };
                apps.insert(key.into(), names);
            }
        }
        let mut bypass = extract(&mut o, &["bypassCidr", "bypassPorts"]);
        rename(&mut bypass, "bypassCidr", "cidrs");
        rename(&mut bypass, "bypassPorts", "ports");
        insert_object(&mut capture, "bypass", bypass);
        let backend = take(&mut o, "backend");
        if let Some(mut ebpf) = take(&mut o, "capture").map(object) {
            if ["apps", "bypass", "sourceMacInterfaces", "ebpf", "netfilter"]
                .iter()
                .any(|k| ebpf.contains_key(*k))
            {
                capture.extend(ebpf);
            } else {
                set_default(&mut ebpf, "destinations", json!([]));
                if backend == Some(json!("listeners")) {
                    ebpf.insert("enabled".into(), json!(false));
                }
                capture.insert("ebpf".into(), Value::Object(ebpf));
            }
        }
        if backend == Some(json!("netfilter")) {
            capture.insert("netfilter".into(), json!({}));
        }
        insert_object(&mut o, "capture", capture);
        if let Some(dscp) = take(&mut o, "bypassDscp") {
            o.entry("egress").or_insert(json!({}))["dscp"] = dscp;
        }
        if let Some(history) = take(&mut o, "connectionRateHistory") {
            o.entry("observability").or_insert(json!({}))["connectionRateHistory"] = history;
        }
        if let Some(max) = take(&mut o, "maxInboundFlows") {
            o.entry("tweak").or_insert(json!({}))["inbound"] = json!({"maxFlows":max});
        }
        edit(&mut o, "dns", |d| {
            if d.contains_key("upstream") {
                dns_encode(d)
            }
        });
        edit(&mut o, "routing", |r| {
            routing_edit(r, |d| {
                if d.contains_key("upstream") {
                    dns_encode(d)
                }
            })
        });
        edit(&mut o, "controller", |c| rename(c, "address", "virtualIp"));
        edit(&mut o, "acme", |a| {
            if a.contains_key("defaultAccountRef") || a.contains_key("directory") {
                acme_encode(a, "defaultAccountRef")
            }
        });
        array(&mut o, "ruleSets", |set| {
            set.remove("type");
        });
        Value::Object(o)
    }
    pub fn parse(value: Value) -> Result<crate::ProxyConfig, serde_json::Error> {
        serde_json::from_value(document(value))
    }
}
