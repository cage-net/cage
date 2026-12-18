#![cfg(feature = "quickjs")]
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use flow::{AppProtocol, ApplicationIdentity, Endpoint, FlowDescriptor, NetworkContext, Transport};
use geo::GeoData;
use script::{Error, Limits, Script, Source};

fn flow(domain: &str, bundle_id: Option<&str>) -> FlowDescriptor {
    FlowDescriptor {
        source_mac: None,
        route_trace: None,
        id: 1,
        transport: Transport::Tcp,
        source: None,
        destination: Endpoint {
            host: "8.8.8.8".into(),
            port: 443,
        },
        domain: Some(domain.into()),
        domain_source: None,
        query_domain: None,
        tags: Default::default(),
        protocol: Some(AppProtocol::Tls),
        application: bundle_id.map(|id| ApplicationIdentity {
            bundle_id: Some(id.into()),
            executable: None,
            signing_id: None,
            pid: None,
            uid: None,
            ancestors: Vec::new(),
            owner_bundle_id: None,
        }),
        network: NetworkContext {
            interface: None,
            interface_type: None,
            service: None,
            is_bound: None,
        },
        inbound: None,
    }
}

fn source(code: &str) -> Source {
    Source {
        code: code.into(),
        geoip: false,
        geosite: Vec::new(),
    }
}

fn script(code: &str, limits: Limits) -> Script {
    Script::with_limits("test", source(code), limits)
}

#[test]
fn matches_by_flow_fields() {
    let script = script(
        r#"
        const blocked = new Set(["ads.example"]);
        function match(flow) {
            if (blocked.has(flow.domain)) return true;
            return flow.app?.bundleId === "com.google.Chrome" && flow.domain.endsWith(".google.com")
                && flow.protocol === "tls" && flow.destination.port === 443;
        }
        "#,
        Limits::default(),
    );
    assert_eq!(script.evaluate(&flow("ads.example", None), None), Ok(true));
    assert_eq!(
        script.evaluate(&flow("www.google.com", Some("com.google.Chrome")), None),
        Ok(true)
    );
    assert_eq!(
        script.evaluate(&flow("www.google.com", Some("com.apple.Safari")), None),
        Ok(false)
    );
}

#[test]
fn classification_values_are_read_only() {
    use flow::{TagValue, Tags};
    let tags = Tags::from([("browser".into(), TagValue::Bool(true))]);
    assert_eq!(
        script("function match(flow) { return flow.tags.browser === true && flow.tags.missing === undefined; }", Limits::default())
            .evaluate_with_tags(&flow("a", None), None, &tags),
        Ok(true)
    );
    for action in [
        "flow.tags.extra = true",
        "flow.tags.browser = false",
        "delete flow.tags.browser",
        "flow.tags = {}",
        "Object.defineProperty(flow.tags, 'browser', {value: false})",
    ] {
        let source = format!("function match(flow) {{ {action}; return true; }}");
        assert!(script(&source, Limits::default()).evaluate_with_tags(&flow("a", None), None, &tags).is_err(), "{action}");
    }
}

#[test]
fn runaway_scripts_are_stopped_and_runtime_recovers() {
    let script = script(
        r#"
        function match(flow) {
            if (flow.domain === "loop") { try { for (;;) {} } catch { return true; } }
            if (flow.domain === "grow") { const a = []; for (;;) a.push(new Array(65536).fill(1)); }
            if (flow.domain === "throw") throw new TypeError("bad flow");
            if (flow.domain === "string") return "yes";
            return true;
        }
        "#,
        Limits {
            call_timeout: Duration::from_millis(20),
            load_timeout: Duration::from_secs(1),
            ..Limits::default()
        },
    );

    let started = Instant::now();
    assert_eq!(
        script.evaluate(&flow("loop", None), None),
        Err(Error::Timeout)
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(
        script.evaluate(&flow("grow", None), None),
        Err(Error::OutOfMemory)
    );
    assert_eq!(
        script.evaluate(&flow("throw", None), None),
        Err(Error::Script("line 5: bad flow".into()))
    );
    assert_eq!(
        script.evaluate(&flow("string", None), None),
        Err(Error::InvalidResult("string".into()))
    );
    assert_eq!(script.evaluate(&flow("fine", None), None), Ok(true));
    // Errors are treated as non-matches.
    assert!(!script.matches(&flow("throw", None), None));
}

#[test]
fn rejects_invalid_scripts() {
    assert_eq!(
        script::check(&source("const x = 1;")),
        Err(Error::MissingMatch)
    );
    assert!(matches!(
        script::check(&source("function match( {")),
        Err(Error::Script(_))
    ));
    assert_eq!(script::check(&source("for (;;) {}")), Err(Error::Timeout));
}

#[test]
fn geo_queries_are_limited_to_declared_data() {
    let Some(dir) = std::env::var_os("CAGE_GEO_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    else {
        return;
    };
    if !dir.join("geosite.dat").is_file() {
        return;
    }
    let geo = GeoData::from_dir(
        &dir,
        &HashSet::from(["US".into()]),
        &HashSet::from(["GOOGLE".into()]),
    )
    .unwrap();
    let code = r#"function match(flow) { return geoip(flow.destination.host) === "US" && geosite(flow.domain, "google"); }"#;

    let declared = Script::with_limits(
        "geo",
        Source {
            code: code.into(),
            geoip: true,
            geosite: vec!["GOOGLE".into()],
        },
        Limits::default(),
    );
    assert_eq!(
        declared.evaluate(&flow("www.google.com", None), Some(&geo)),
        Ok(true)
    );
    assert_eq!(
        declared.evaluate(&flow("example.org", None), Some(&geo)),
        Ok(false)
    );

    let undeclared = script(code, Limits::default());
    assert!(matches!(
        undeclared.evaluate(&flow("www.google.com", None), Some(&geo)),
        Err(Error::Script(message)) if message.contains("geoip")
    ));
}

/// Fields declared in `cage-script.d.ts` must match the fields passed to scripts.
#[test]
fn type_declarations_match_flow_fields() {
    let declarations = include_str!("../cage-script.d.ts");
    let fields = |interface: &str| -> Vec<String> {
        let start = declarations
            .find(&format!("interface {interface} {{"))
            .expect(interface);
        let body = &declarations[start..start + declarations[start..].find("\n}").unwrap()];
        body.lines()
            .filter_map(|line| line.trim().strip_prefix("readonly "))
            .map(|line| line.split([':', '?']).next().unwrap().to_owned())
            .collect()
    };
    let declared = |interface| format!("{:?}", fields(interface));
    let code = format!(
        r#"
        function same(path, object, keys) {{
            const actual = Object.keys(object).sort().join();
            const expected = [...keys].sort().join();
            if (actual !== expected) throw new Error(`${{path}}: actual ${{actual}}, declared ${{expected}}`);
        }}
        function match(flow) {{
            same("flow", flow, {flow});
            same("destination", flow.destination, {endpoint});
            same("source", flow.source, {endpoint});
            same("app", flow.app, {app});
            same("network", flow.network, {network});
            same("inbound", flow.inbound, {inbound});
            return true;
        }}
        "#,
        flow = declared("CageFlow"),
        endpoint = declared("CageEndpoint"),
        app = declared("CageApp"),
        network = declared("CageNetwork"),
        inbound = declared("CageInbound"),
    );
    let mut full = flow("www.example.com", Some("com.example"));
    full.source = Some(Endpoint {
        host: "192.168.1.2".into(),
        port: 50000,
    });
    full.inbound = Some(flow::InboundContext {
        user_id: None,
        name: "mixed".into(),
        proto: flow::InboundProtocol::Socks5,
        port: 1080,
    });
    assert_eq!(
        script(&code, Limits::default()).evaluate(&full, None),
        Ok(true)
    );
}
