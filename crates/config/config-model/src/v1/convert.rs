//! Translation between the v1 document and normalized engine data.
//! Only the tagged document types are accepted at the public serde boundary.
//! Runtime fields are not alternative public configuration keys.

use super::ProxyNode as DocumentProxy;
use serde_json::{Map, Value, json};

pub type Object = Map<String, Value>;

pub fn object(value: Value) -> Object {
    match value {
        Value::Object(value) => value,
        _ => Object::new(),
    }
}
pub fn take(o: &mut Object, key: &str) -> Option<Value> {
    o.remove(key).filter(|value| !value.is_null())
}
pub fn put(o: &mut Object, key: &str, value: Option<Value>) {
    if let Some(value) = value {
        o.insert(key.into(), value);
    }
}
pub fn rename(o: &mut Object, from: &str, to: &str) {
    let value = take(o, from);
    put(o, to, value);
}
pub fn extract(o: &mut Object, keys: &[&str]) -> Object {
    keys.iter()
        .filter_map(|key| take(o, key).map(|value| ((*key).into(), value)))
        .collect()
}
pub fn nested(o: &mut Object, key: &str) -> Object {
    take(o, key).map(object).unwrap_or_default()
}
pub fn insert_object(o: &mut Object, key: &str, value: Object) {
    if !value.is_empty() {
        o.insert(key.into(), Value::Object(value));
    }
}
pub fn default(o: &mut Object, key: &str, default: Value) {
    if o.get(key) == Some(&default) {
        o.remove(key);
    }
}
pub fn enum_name(o: &mut Object, key: &str, from: &str, to: &str) {
    if o.get(key).and_then(Value::as_str) == Some(from) {
        o.insert(key.into(), json!(to));
    }
}
pub fn clean_nulls(o: &mut Object) {
    o.retain(|key, value| !value.is_null() || key == "rawEscalationBytes");
}

fn decode_stream(o: &mut Object) {
    let mut transport = nested(o, "transport");
    rename(&mut transport, "type", "network");
    rename(&mut transport, "path", "wsPath");
    rename(&mut transport, "host", "wsHost");
    rename(&mut transport, "serviceName", "grpcServiceName");
    o.extend(transport);
}
fn encode_stream(o: &mut Object) {
    let mut transport = extract(o, &["network", "wsPath", "wsHost", "grpcServiceName"]);
    match transport
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
    {
        "ws" => {
            transport.remove("grpcServiceName");
            rename(&mut transport, "wsPath", "path");
            rename(&mut transport, "wsHost", "host");
            default(&mut transport, "path", json!("/"));
        }
        "grpc" => {
            transport.remove("wsPath");
            transport.remove("wsHost");
            rename(&mut transport, "grpcServiceName", "serviceName");
            default(&mut transport, "serviceName", json!("GunService"));
        }
        _ => {
            return;
        }
    }
    rename(&mut transport, "network", "type");
    insert_object(o, "transport", transport);
}

fn decode_ech(mut ech: Object) -> Object {
    ech.remove("type");
    rename(&mut ech, "upstream", "dns");
    ech
}
fn encode_ech(mut ech: Object) -> Object {
    clean_nulls(&mut ech);
    let kind = if ech.contains_key("configList") {
        "config-list"
    } else {
        "dns"
    };
    rename(&mut ech, "dns", "upstream");
    default(&mut ech, "enabled", json!(true));
    ech.insert("type".into(), json!(kind));
    ech
}

fn decode_tls(o: &mut Object, kind: &str) {
    let tls = take(o, "tls");
    if matches!(kind, "socks5" | "http" | "vless") {
        o.insert(
            "tls".into(),
            json!(tls.as_ref().is_some_and(Value::is_object)),
        );
    }
    let Some(tls) = tls.filter(Value::is_object) else {
        return;
    };
    let mut tls = object(tls);
    let shared = extract(&mut tls, &["fingerprint", "verifyName", "ech"]);
    o.extend(shared);
    rename(o, "verifyName", "tlsVerifyName");
    if let Some(ech) = take(o, "ech") {
        o.insert("ech".into(), Value::Object(decode_ech(object(ech))));
    }
    if kind == "cage-wire" {
        o.insert("tls".into(), Value::Object(tls));
    } else {
        if matches!(kind, "socks5" | "http" | "hysteria2" | "cage-cable") {
            rename(&mut tls, "alpn", "tlsAlpn");
        }
        o.extend(tls);
    }
}

fn encode_tls(o: &mut Object, kind: &str, forced: bool) {
    let old_tls = take(o, "tls");
    if kind == "vless" && old_tls == Some(json!(false)) {
        extract(
            o,
            &[
                "sni",
                "alpn",
                "skipCertVerify",
                "tlsAlpn",
                "fingerprint",
                "tlsVerifyName",
                "ech",
            ],
        );
        o.insert("tls".into(), json!(false));
        return;
    }
    let enabled = forced || old_tls == Some(json!(true)) || kind == "cage-wire";
    let mut tls = if kind == "cage-wire" {
        old_tls.map(object).unwrap_or_default()
    } else {
        extract(o, &["sni", "alpn", "skipCertVerify", "tlsAlpn"])
    };
    rename(&mut tls, "tlsAlpn", "alpn");
    tls.extend(extract(o, &["fingerprint", "tlsVerifyName", "ech"]));
    rename(&mut tls, "tlsVerifyName", "verifyName");
    if let Some(ech) = take(&mut tls, "ech") {
        tls.insert("ech".into(), Value::Object(encode_ech(object(ech))));
    }
    clean_nulls(&mut tls);
    default(&mut tls, "skipCertVerify", json!(false));
    default(&mut tls, "sessionResumption", json!(true));
    let default_alpn = match kind {
        "cage-wire" => json!(["http/1.1"]),
        "tuic" => json!(["h3"]),
        _ => json!([]),
    };
    default(&mut tls, "alpn", default_alpn);
    if enabled && (!tls.is_empty() || !forced || kind == "vless") {
        o.insert("tls".into(), Value::Object(tls));
    }
}

fn decode_congestion(o: &mut Object) {
    rename(o, "congestion", "congestionController");
    enum_name(o, "congestionController", "bbr-quiche", "bbr_quiche");
    enum_name(o, "congestionController", "new-reno", "new_reno");
}
fn encode_congestion(o: &mut Object) {
    rename(o, "congestionController", "congestion");
    enum_name(o, "congestion", "bbr_quiche", "bbr-quiche");
    enum_name(o, "congestion", "new_reno", "new-reno");
}
fn decode_account(o: &mut Object) {
    let mut account = nested(o, "account");
    account.remove("type");
    o.extend(account);
}
fn encode_account(o: &mut Object, endpoint: bool) {
    let mut account = extract(
        o,
        &[
            "privateKey",
            "peerPublicKey",
            "ipv4",
            "ipv6",
            "acceptTerms",
            "storage",
            "license",
        ],
    );
    if endpoint {
        rename(o, "server", "accountServer");
        put(&mut account, "server", take(o, "accountServer"));
    }
    let manual = account.contains_key("privateKey") || account.contains_key("peerPublicKey");
    account.insert("type".into(), json!(if manual { "manual" } else { "auto" }));
    if manual {
        account.remove("acceptTerms");
        account.remove("storage");
        account.remove("license");
    }
    o.insert("account".into(), Value::Object(account));
}

fn defaults(o: &mut Object, values: &[(&str, Value)]) {
    for (key, value) in values {
        default(o, key, value.clone());
    }
}
fn decode_wire(o: &mut Object) {
    if let Some(reuse) = take(o, "reuse") {
        o.insert("reuse".into(), json!({"enabled":reuse}));
    }
    if let Some(mut warm) = take(o, "prewarm").map(object) {
        rename(&mut warm, "idleTimeoutSecs", "idleTtlSecs");
        o.insert("prewarm".into(), Value::Object(warm));
    }
    if let Some(mut ktls) = take(o, "ktls").map(object) {
        ktls.entry("enabled").or_insert(json!(true));
        o.insert("ktls".into(), Value::Object(ktls));
    }
}
fn encode_wire(o: &mut Object) {
    if let Some(reuse) = take(o, "reuse").map(object) {
        if reuse.get("enabled") == Some(&json!(false)) {
            o.insert("reuse".into(), json!(false));
        }
    }
    if let Some(mut tcp) = take(o, "tcp").map(object) {
        tcp.remove("allowFlowTrailer");
        defaults(
            &mut tcp,
            &[
                ("mode", json!("chunked")),
                ("flowTrailer", json!(true)),
                ("initialPadding", json!("auto")),
                ("rawEscalationBytes", json!(1048576)),
            ],
        );
        insert_object(o, "tcp", tcp);
    }
    if let Some(mut warm) = take(o, "prewarm").map(object) {
        warm.remove("standbyAuth");
        rename(&mut warm, "idleTtlSecs", "idleTimeoutSecs");
        defaults(
            &mut warm,
            &[
                ("enabled", json!(true)),
                ("minIdle", json!(2)),
                ("maxIdle", json!(4)),
                ("idleTimeoutSecs", json!(45)),
                ("deactivateAfterSecs", json!(120)),
            ],
        );
        insert_object(o, "prewarm", warm);
    }
    if let Some(mut ktls) = take(o, "ktls").map(object) {
        ktls.remove("mode");
        defaults(
            &mut ktls,
            &[("pipeSizeKiB", json!(256)), ("enabled", json!(true))],
        );
        o.insert("ktls".into(), Value::Object(ktls));
    }
    defaults(
        o,
        &[
            ("openTimeoutSecs", json!(10)),
            ("recycleConfirmTimeoutSecs", json!(5)),
        ],
    );
}
fn decode_cable(o: &mut Object) {
    enum_name(o, "innerCipher", "aes-256-gcm", "aes256gcm");
}
fn encode_cable(o: &mut Object) {
    enum_name(o, "innerCipher", "aes256gcm", "aes-256-gcm");
    defaults(
        o,
        &[
            ("access", json!("direct")),
            ("carrier", json!("auto")),
            ("innerCipher", json!("auto")),
            ("udpMultiTarget", json!(false)),
            ("recordSizeKiB", json!(64)),
            ("h3Datagram", json!(true)),
        ],
    );
    if let Some(mut h2) = take(o, "h2").map(object) {
        defaults(
            &mut h2,
            &[
                ("maxFrameSizeKiB", json!(72)),
                ("softStreamLimit", json!(2)),
                ("interactiveSendBufferKiB", json!(64)),
                ("bulkSendBufferKiB", json!(256)),
            ],
        );
        insert_object(o, "h2", h2);
    }
}

/// Called only after successfully deserializing the strict tagged document.
pub fn decode_proxy(proxy: DocumentProxy) -> Value {
    let mut o = object(serde_json::to_value(proxy).expect("document proxy"));
    let kind = o["type"].as_str().unwrap().to_owned();
    if kind == "http" {
        let mut protocol = nested(&mut o, "protocol");
        let carrier = protocol.remove("type").unwrap_or(json!("h1"));
        let tls = protocol.get("tls").cloned();
        o.insert("carrier".into(), carrier.clone());
        o.extend(protocol);
        if carrier != json!("h1") && tls.is_none() {
            o.insert("tls".into(), json!({}));
        }
    }
    if kind != "warp-l4" {
        decode_tls(&mut o, &kind);
    }
    match kind.as_str() {
        "vless" | "trojan" => decode_stream(&mut o),
        "hysteria2" => rename(&mut o, "hopIntervalSecs", "hopInterval"),
        "cage-cable" => decode_cable(&mut o),
        "cage-wire" => decode_wire(&mut o),
        "warp-l4" => decode_account(&mut o),
        _ => {}
    }
    decode_congestion(&mut o);
    Value::Object(o)
}

/// Encode normalized proxy data as the sole public document representation.
pub fn encode_proxy(value: Value) -> Result<DocumentProxy, serde_json::Error> {
    serde_json::from_value(proxy_document_value(value))
}

pub fn proxy_document_value(value: Value) -> Value {
    let mut o = object(value);
    clean_nulls(&mut o);
    let kind = o
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if kind != "warp-l4" {
        let forced = !matches!(kind.as_str(), "socks5" | "http" | "vless")
            || (kind == "http" && o.get("carrier").is_some_and(|c| c != "h1"));
        encode_tls(&mut o, &kind, forced);
    }
    match kind.as_str() {
        "http" => {
            let mut protocol = extract(&mut o, &["carrier", "tls", "quicVersion"]);
            if protocol.get("carrier").is_none() {
                protocol.insert("carrier".into(), json!("h1"));
            }
            let h1 = protocol.get("carrier") == Some(&json!("h1"));
            if protocol.len() > 1 || !h1 {
                rename(&mut protocol, "carrier", "type");
                insert_object(&mut o, "protocol", protocol);
            }
        }
        "vless" | "trojan" => encode_stream(&mut o),
        "hysteria2" => {
            rename(&mut o, "hopInterval", "hopIntervalSecs");
            default(&mut o, "hopIntervalSecs", json!(30));
        }
        "cage-cable" => encode_cable(&mut o),
        "cage-wire" => encode_wire(&mut o),
        "warp-l4" => encode_account(&mut o, false),
        _ => {}
    }
    encode_congestion(&mut o);
    default(&mut o, "congestion", json!("taut"));
    defaults(
        &mut o,
        &[
            ("tags", json!([])),
            ("zeroRtt", json!(false)),
            ("udpRelayMode", json!("native")),
        ],
    );
    if let Some(mut warm) = take(&mut o, "prewarm").map(object) {
        defaults(
            &mut warm,
            &[
                ("enabled", json!(true)),
                ("capacity", json!(1)),
                ("maxIdleMs", json!(2000)),
                ("activeMs", json!(3000)),
                ("connectTimeoutMs", json!(3000)),
            ],
        );
        o.insert("prewarm".into(), Value::Object(warm));
    }
    Value::Object(o)
}

fn edit_object(o: &mut Object, key: &str, f: impl Fn(&mut Object)) {
    if let Some(v) = o.get_mut(key).and_then(Value::as_object_mut) {
        f(v)
    }
}
fn prune_empty_object(o: &mut Object, key: &str) {
    if o.get(key)
        .is_some_and(|v| *v == json!({}) || *v == json!([]))
    {
        o.remove(key);
    }
}
pub fn endpoint_decode(o: &mut Object) {
    match o.get("type").and_then(Value::as_str) {
        Some("wireguard") => {
            let peer = o
                .remove("peers")
                .and_then(|v| v.as_array().and_then(|v| v.first().cloned()));
            if let Some(peer) = peer {
                let mut peer = object(peer);
                rename(&mut peer, "publicKey", "peerPublicKey");
                rename(&mut peer, "keepaliveSecs", "keepalive");
                o.extend(peer);
            }
        }
        Some("warp") => {
            let mut account = nested(o, "account");
            account.remove("type");
            o.extend(account);
        }
        _ => {}
    }
}
pub fn endpoint_encode(o: &mut Object) {
    clean_nulls(o);
    match o.get("type").and_then(Value::as_str) {
        Some("wireguard") => {
            let mut peer = extract(
                o,
                &[
                    "server",
                    "port",
                    "peerPublicKey",
                    "preSharedKey",
                    "keepalive",
                    "reserved",
                ],
            );
            rename(&mut peer, "peerPublicKey", "publicKey");
            rename(&mut peer, "keepalive", "keepaliveSecs");
            default(&mut peer, "port", json!(51820));
            default(&mut peer, "keepaliveSecs", json!(25));
            default(o, "mtu", json!(1420));
            default(o, "dns", json!([]));
            o.insert("peers".into(), json!([peer]));
        }
        Some("warp") => {
            let mut account = extract(
                o,
                &[
                    "server",
                    "privateKey",
                    "peerPublicKey",
                    "ipv4",
                    "ipv6",
                    "storage",
                    "acceptTerms",
                    "license",
                ],
            );
            let manual =
                account.contains_key("privateKey") || account.contains_key("peerPublicKey");
            account.insert("type".into(), json!(if manual { "manual" } else { "auto" }));
            if manual {
                account.remove("acceptTerms");
                account.remove("storage");
                account.remove("license");
            }
            o.insert("account".into(), Value::Object(account));
            default(o, "mtu", json!(1280));
            default(o, "transport", json!("auto"));
        }
        _ => {}
    }
}
pub fn group_decode(o: &mut Object) {
    let mut source = nested(o, "source");
    let kind = source.remove("type").unwrap_or(json!("all"));
    if kind == json!("filter") {
        o.insert("filter".into(), Value::Object(source));
    } else {
        o.extend(source);
    }
    o.insert("source".into(), kind);
    edit_object(o, "check", |c| rename(c, "intervalSecs", "intervalSeconds"));
}
pub fn group_encode(o: &mut Object) {
    clean_nulls(o);
    let kind = take(o, "source").unwrap_or(json!("all"));
    let mut source = if kind == json!("filter") {
        nested(o, "filter")
    } else {
        extract(o, &["members"])
    };
    source.insert("type".into(), kind);
    o.insert("source".into(), Value::Object(source));
    edit_object(o, "check", |c| {
        rename(c, "intervalSeconds", "intervalSecs");
        default(c, "intervalSecs", json!(300));
        default(c, "expectedStatus", json!(204));
        default(c, "url", json!("https://www.gstatic.com/generate_204"));
    });
    prune_empty_object(o, "check");
    default(o, "strategy", json!("consistent-hash"));
}
