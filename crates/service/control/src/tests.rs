use super::*;
use engine::BackendKind;
use std::io::{Read, Write};

fn raw_request(address: SocketAddr, head: &str, body: &str) -> (u16, String, String) {
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    write!(
        stream,
        "{head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (headers, body) = reply.split_once("\r\n\r\n").unwrap();
    let code = headers[9..12].parse().unwrap();
    (code, headers.to_owned(), body.to_owned())
}

const PASSWORD: &str = "management-test-password";

fn set_password(controller: &Controller, password: &str) {
    let response = controller.handle(runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: session::instance_id(),
        action: Action::SetManagementPassword {
            password: password.into(),
        },
    });
    assert!(response.error.is_none(), "{:?}", response.error);
}

fn login_request(
    address: SocketAddr,
    host: &str,
    origin: &str,
    password: &str,
) -> (u16, String, String) {
    raw_request(
        address,
        &format!("POST /api/v1/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}"),
        &serde_json::json!({ "password": password }).to_string(),
    )
}

fn login(address: SocketAddr, host: &str, origin: &str, password: &str) -> String {
    let (code, headers, body) = login_request(address, host, origin, password);
    assert_eq!(code, 204, "{body}");
    let cookie = headers
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: "))
        .unwrap();
    assert!(cookie.contains("; Secure; HttpOnly; SameSite=Strict"));
    cookie.split(';').next().unwrap().to_owned()
}

fn authenticated_request(
    address: SocketAddr,
    head: &str,
    body: &str,
    cookie: &str,
) -> (u16, String, String) {
    let origin = if head.starts_with("GET ") || head.contains("\r\nOrigin:") {
        ""
    } else {
        "\r\nOrigin: http://127.0.0.1"
    };
    raw_request(
        address,
        &format!("{head}{origin}\r\nCookie: {cookie}"),
        body,
    )
}

fn device_grant(address: SocketAddr, host: &str, password: &str) -> String {
    let request = format!(
        "POST /api/v1/auth/device HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json"
    );
    let (status, headers, body) = raw_request(
        address,
        &request,
        &serde_json::json!({ "password": password }).to_string(),
    );
    assert_eq!(status, 200, "{body}");
    assert!(!headers.contains("set-cookie"));
    serde_json::from_str::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn device_request(
    address: SocketAddr,
    head: &str,
    token: &str,
    body: &str,
) -> (u16, String, String) {
    raw_request(
        address,
        &format!("{head}\r\nAuthorization: Bearer {token}"),
        body,
    )
}

fn free_port() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn config(listen: SocketAddr, domain: &str) -> String {
    serde_json::json!({"dns":{"upstreams":[{"name":"d","type":"udp","server":"192.0.2.53"}]},"controller":{"listen":listen,"webui":false,"domain":domain,"httpsHost":"management.example.com"},"rules":["MATCH,DIRECT"]})
    .to_string()
}

#[test]
fn outbound_edit_returns_a_draft_without_applying_it() {
    let directory = std::env::temp_dir().join(format!("cage-edit-{}", session::instance_id()));
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let endpoint = Endpoint::attach(&controller).unwrap();
    let address = free_port();
    let settings: engine::ProxyConfig =
        serde_json::from_str(&config(address, "cage.internal")).unwrap();
    set_password(&controller, PASSWORD);
    endpoint.reconcile(settings.controller.as_ref()).unwrap();
    let cookie = login(address, "127.0.0.1", "http://127.0.0.1", PASSWORD);
    let head = "POST /api/v1/config/outbound-edit HTTP/1.1\r\nHost: 127.0.0.1";
    let mut edit = serde_json::json!({
        "config":{"proxies":[{"name":"home"}],"rules":["IP-CIDR,10.0.0.0/8,home,no-resolve"]},
        "resource":"proxy","original":"home"
    });
    let (code, _, body) = authenticated_request(address, head, &edit.to_string(), &cookie);
    assert_eq!(code, 200, "{body}");
    let preview: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(preview["references"]["rules"], 1);
    assert!(preview.get("config").is_none());
    edit["replacement"] = serde_json::json!({"name":"work"});
    let (code, _, body) = authenticated_request(address, head, &edit.to_string(), &cookie);
    assert_eq!(code, 200, "{body}");
    let preview: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        preview["config"]["rules"][0],
        "IP-CIDR,10.0.0.0/8,work,no-resolve"
    );
    let state = controller.handle(runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: session::instance_id(),
        action: Action::Config,
    });
    assert!(state.config.is_none());
    controller.shutdown().unwrap();
    drop(endpoint);
    drop(controller);
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
#[test]
fn memory_usage_requires_auth_and_reports_process_memory() {
    let directory =
        std::env::temp_dir().join(format!("cage-http-memory-{}", session::instance_id()));
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let endpoint = Endpoint::attach(&controller).unwrap();
    let address = free_port();
    let reply = controller.handle(runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: session::instance_id(),
        action: Action::Apply {
            config: serde_json::from_str(&config(address, "cage.internal")).unwrap(),
            expected_revision: 0,
        },
    });
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert!(
        reply
            .status
            .capabilities
            .iter()
            .any(|capability| capability == "memoryUsage")
    );
    set_password(&controller, PASSWORD);

    let head = "GET /api/v1/memory-usage HTTP/1.1\r\nHost: 127.0.0.1";
    assert_eq!(raw_request(address, head, "").0, 401);
    let cookie = login(address, "127.0.0.1", "http://127.0.0.1", PASSWORD);
    let (status, headers, body) = authenticated_request(address, head, "", &cookie);
    assert_eq!(status, 200, "{body}");
    assert!(headers.contains("cache-control: no-store"));
    let sample: runtime::memory::Snapshot = serde_json::from_str(&body).unwrap();
    assert!(sample.total_bytes > 0);
    assert!(
        sample
            .segments
            .iter()
            .any(|part| part.kind == runtime::memory::Kind::RoutingRules && part.bytes > 0)
    );
    assert!(
        sample
            .segments
            .iter()
            .any(|part| part.kind == runtime::memory::Kind::Connections && part.bytes > 0)
    );
    assert_eq!(
        sample.segments.iter().map(|part| part.bytes).sum::<u64>(),
        sample.total_bytes
    );

    drop(endpoint);
    drop(controller);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn api_maps_revisions_follows_configured_listener_and_rejects_foreign_hosts() {
    let directory = std::env::temp_dir().join(format!("cage-http-{}", session::instance_id()));
    let controller = Controller::new_with_backend(
        runtime::Storage::in_directory(&directory),
        Arc::new(|_, _, stop, ready| {
            ready.send(()).unwrap();
            while !runtime::stopped(&stop) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        }),
        BackendKind::Listeners,
    )
    .unwrap();
    let _endpoint = Endpoint::attach(&controller).unwrap();
    // Start listening once the initial configuration is written via the local control channel.
    let address = free_port();
    let reply = controller.handle(runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: "first".into(),
        action: Action::Apply {
            config: serde_json::from_str(&config(address, "cage.internal")).unwrap(),
            expected_revision: 0,
        },
    });
    assert!(reply.error.is_none(), "{:?}", reply.error);
    let local = "Host: 127.0.0.1";
    let status = format!("GET /api/v1/status HTTP/1.1\r\n{local}");
    let session = format!("GET /api/v1/auth/session HTTP/1.1\r\n{local}");
    let origin = "http://127.0.0.1";
    assert_eq!(raw_request(address, &status, "").0, 401);
    assert_eq!(
        raw_request(
            address,
            &format!("GET /api/v1/events HTTP/1.1\r\n{local}"),
            ""
        )
        .0,
        401
    );
    assert!(
        raw_request(address, &session, "")
            .2
            .contains(r#""configured":false"#)
    );
    assert_eq!(login_request(address, "127.0.0.1", origin, PASSWORD).0, 403);
    set_password(&controller, PASSWORD);
    let hash = std::fs::read_to_string(directory.join("management-password.phc")).unwrap();
    assert!(hash.starts_with("$argon2id$") && !hash.contains(PASSWORD));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(directory.join("management-password.phc"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(
        !std::fs::read_to_string(directory.join("config.json"))
            .unwrap()
            .contains(PASSWORD)
    );
    assert_eq!(
        login_request(address, "127.0.0.1", "http://evil.test", PASSWORD).0,
        403
    );
    assert_eq!(
        login_request(address, "cage.internal", "http://cage.internal", PASSWORD).0,
        403
    );
    let cookie = login(address, "127.0.0.1", origin, PASSWORD);
    assert_eq!(
        raw_request(
            address,
            &format!("POST /api/v1/auth/logout HTTP/1.1\r\n{local}\r\nCookie: {cookie}"),
            ""
        )
        .0,
        403
    );
    let request =
        |address, head: &str, body: &str| authenticated_request(address, head, body, &cookie);

    let connections = format!("GET /api/v1/connections HTTP/1.1\r\n{local}");
    let (code, _, body) = request(address, &connections, "");
    assert_eq!(code, 200);
    let snapshot: session::ConnectionSnapshot = serde_json::from_str(&body).unwrap();
    assert!(snapshot.rate_history.is_some());
    let rates = format!(
        "GET /api/v1/connections/{}/1/rates HTTP/1.1\r\n{local}",
        snapshot.instance_id
    );
    assert_eq!(raw_request(address, &rates, "").0, 401);
    let (code, _, body) = request(address, &rates, "");
    assert_eq!(code, 200);
    assert_eq!(body, "null");

    // Validate QuickJS syntax while editing a single DNS rule without applying the configuration.
    let validate_dns = format!("POST /api/v1/dns/rules/validate HTTP/1.1\r\n{local}");
    let before_validation = request(
        address,
        &format!("GET /api/v1/config HTTP/1.1\r\n{local}"),
        "",
    )
    .2;
    let invalid_rule =
        r#"{"match":{"type":"script.inline","value":"query.domain &&"},"upstreams":["d"]}"#;
    if engine::SCRIPT_SUPPORTED {
        for expression in [
            "query.type === 'AAAA'",
            "(() => { throw new Error('only at query time') })()",
        ] {
            let rule = serde_json::json!({"match":{"type":"script.inline","value":expression},"upstreams":["d"]});
            assert_eq!(request(address, &validate_dns, &rule.to_string()).0, 204);
        }
        let (code, _, message) = request(address, &validate_dns, invalid_rule);
        assert_eq!(code, 400);
        assert!(message.contains("inline script"), "{message}");
        assert!(message.contains("line "), "{message}");
    } else {
        let rule = r#"{"match":{"type":"script.inline","value":"query.type === 'AAAA'"},"upstreams":["d"]}"#;
        let (code, _, message) = request(address, &validate_dns, rule);
        assert_eq!(code, 400);
        assert!(
            message.contains(&engine::feature_disabled("script")),
            "{message}"
        );
    }
    assert_eq!(
        request(
            address,
            &format!("{validate_dns}\r\nOrigin: http://evil.test"),
            invalid_rule
        )
        .0,
        403
    );
    assert_eq!(
        request(
            address,
            &format!("GET /api/v1/config HTTP/1.1\r\n{local}"),
            ""
        )
        .2,
        before_validation
    );

    let rule_test = format!("POST /api/v1/rule-test HTTP/1.1\r\n{local}");
    let (code, _, body) = request(address, &rule_test, r#"{"host":"example.com"}"#);
    assert_eq!(code, 200, "{body}");
    let report: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(report["results"][0]["matches"][0]["target"], "DIRECT");
    assert_eq!(request(address, &rule_test, r#"{"host":""}"#).0, 409);
    assert_eq!(
        request(
            address,
            &format!("{rule_test}\r\nOrigin: http://evil.test"),
            r#"{"host":"example.com"}"#
        )
        .0,
        403
    );

    #[cfg(feature = "mitm")]
    {
        let endpoint = format!("POST /api/v1/tls-capture HTTP/1.1\r\n{local}");
        let (code, _, body) = request(address, &endpoint, r#"{"operation":"status"}"#);
        assert_eq!(code, 200);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["settings"]["enabled"], false);
        assert!(value["certificate"].is_null());
        assert_eq!(
            request(
                address,
                &format!("{endpoint}\r\nOrigin: http://evil.test"),
                r#"{"operation":"generate","expectedVersion":0}"#
            )
            .0,
            403
        );
        let (code, _, body) = request(
            address,
            &endpoint,
            r#"{"operation":"generate","expectedVersion":0}"#,
        );
        assert_eq!(code, 200, "{body}");
        assert_eq!(
            request(
                address,
                &endpoint,
                r#"{"operation":"rebuild","expectedVersion":0}"#
            )
            .0,
            409
        );
        let (code, _, body) = request(
            address,
            &endpoint,
            r#"{"operation":"exportCertificate","der":false}"#,
        );
        assert_eq!(code, 200);
        assert!(body.contains("BEGIN CERTIFICATE"));
        assert!(!body.contains("PRIVATE KEY"));
        assert_eq!(request(address, &endpoint, r#"{"operation":"configure","expectedVersion":1,"settings":{"enabled":true,"mode":"include","include":["example.com"],"exclude":["private.example.com"]}}"#).0, 200);
        assert_eq!(
            request(
                address,
                &endpoint,
                r#"{"operation":"removeCertificate","expectedVersion":2}"#
            )
            .0,
            409
        );
        assert_eq!(request(address, &endpoint, r#"{"operation":"configure","expectedVersion":2,"settings":{"enabled":false,"mode":"include","include":["example.com"],"exclude":["private.example.com"]}}"#).0, 200);
        assert_eq!(
            request(
                address,
                &endpoint,
                r#"{"operation":"rebuild","expectedVersion":3}"#
            )
            .0,
            200
        );
        assert_eq!(
            request(address, &endpoint, r#"{"operation":"list"}"#).0,
            200
        );
        assert_eq!(
            request(
                address,
                &endpoint,
                r#"{"operation":"status","unknown":true}"#
            )
            .0,
            400
        );
    }

    #[cfg(feature = "acme")]
    {
        let acme_ep = format!("POST /api/v1/acme HTTP/1.1\r\n{local}");
        let (code, _, body) = request(address, &acme_ep, r#"{"operation":"status"}"#);
        assert_eq!(code, 200);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["configured"], false);
        assert_eq!(value["certs"], serde_json::json!([]));

        let (renew_code, _, renew_body) = request(address, &acme_ep, r#"{"operation":"renew"}"#);
        assert_ne!(renew_code, 200);
        assert!(renew_body.contains("ACME"), "{renew_body}");
    }

    let rule_usage = format!("POST /api/v1/rule-usage HTTP/1.1\r\n{local}");
    let (code, _, body) = request(address, &rule_usage, r#"{"operation":"read"}"#);
    assert_eq!(code, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["enabled"],
        false
    );
    assert_eq!(request(address, &rule_usage, "invalid").0, 400);
    assert_eq!(
        request(
            address,
            &rule_usage,
            r#"{"operation":"read","query":{"application":"forbidden"}}"#
        )
        .0,
        400
    );
    assert_eq!(
        request(
            address,
            &format!("{rule_usage}\r\nOrigin: http://evil.test"),
            r#"{"operation":"configure","enabled":true}"#
        )
        .0,
        403
    );
    assert_eq!(
        request(
            address,
            &rule_usage,
            r#"{"operation":"configure","enabled":true}"#
        )
        .0,
        200
    );
    assert_eq!(
        request(address, &rule_usage, r#"{"operation":"clear"}"#).0,
        200
    );
    assert_eq!(
        request(
            address,
            &rule_usage,
            r#"{"operation":"configure","enabled":false}"#
        )
        .0,
        200
    );

    let usage = format!("POST /api/v1/application-usage HTTP/1.1\r\n{local}");
    let (code, _, body) = request(address, &usage, r#"{"operation":"read"}"#);
    assert_eq!(code, 200);
    let snapshot: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(snapshot["enabled"], false);
    assert!(snapshot["rows"].is_array());
    assert_eq!(request(address, &usage, "invalid").0, 400);
    assert_eq!(
        request(
            address,
            &usage,
            r#"{"operation":"read","query":{"domain":"forbidden"}}"#
        )
        .0,
        400
    );
    assert_eq!(
        request(
            address,
            &format!("{usage}\r\nOrigin: http://evil.test"),
            r#"{"operation":"configure","enabled":true}"#
        )
        .0,
        403
    );
    assert_eq!(
        request(
            address,
            &usage,
            r#"{"operation":"configure","enabled":true}"#
        )
        .0,
        200
    );
    assert_eq!(request(address, &usage, r#"{"operation":"clear"}"#).0, 200);
    assert_eq!(
        request(
            address,
            &usage,
            r#"{"operation":"configure","enabled":false}"#
        )
        .0,
        200
    );

    let events = format!("POST /api/v1/runtime-events HTTP/1.1\r\n{local}");
    let (code, _, body) = request(
        address,
        &events,
        r#"{"operation":"read","query":{"limit":2}}"#,
    );
    assert_eq!(code, 200);
    assert!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["items"].is_array());
    assert_eq!(request(address, &events, "invalid").0, 400);
    assert_eq!(
        request(
            address,
            &events,
            r#"{"operation":"read","query":{"kind":"unknown"}}"#
        )
        .0,
        400
    );
    assert_eq!(
        request(
            address,
            &format!("{events}\r\nOrigin: http://evil.test"),
            r#"{"operation":"clear"}"#
        )
        .0,
        403
    );
    assert_eq!(request(address, &events, r#"{"operation":"clear"}"#).0, 200);

    let diagnostic = format!("POST /api/v1/network-diagnostics HTTP/1.1\r\n{local}");
    assert_eq!(request(address, &diagnostic, "invalid").0, 400);
    assert_eq!(
        request(
            address,
            &format!("{diagnostic}\r\nOrigin: http://evil.test"),
            r#"{"operation":"list"}"#
        )
        .0,
        403
    );
    let (code, _, body) = request(address, &diagnostic, r#"{"operation":"list"}"#);
    #[cfg(feature = "network-diagnostics")]
    {
        assert_eq!(code, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!([])
        );
    }
    #[cfg(not(feature = "network-diagnostics"))]
    {
        assert_eq!(code, 409, "{body}");
    }

    let checks = format!("POST /api/v1/link-checks HTTP/1.1\r\n{local}");
    let (code, _, body) = request(address, &checks, r#"{"operation":"read"}"#);
    assert_eq!(code, 200);
    let checks_snapshot: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(checks_snapshot["settings"]["enabled"], false);
    assert!(checks_snapshot["paths"].is_array());
    assert_eq!(request(address, &checks, "invalid").0, 400);
    assert_eq!(
        request(
            address,
            &format!("{checks}\r\nOrigin: http://evil.test"),
            r#"{"operation":"clear"}"#
        )
        .0,
        403
    );
    assert_eq!(request(address, &checks, r#"{"operation":"clear"}"#).0, 200);

    let quality = format!("POST /api/v1/quality HTTP/1.1\r\n{local}");
    let (code, _, body) = request(address, &quality, r#"{"hours":24}"#);
    assert_eq!(code, 200);
    assert!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["rows"].is_array());
    assert_eq!(request(address, &quality, "invalid").0, 400);
    let reset = format!("POST /api/v1/quality/reset HTTP/1.1\r\n{local}");
    assert_eq!(request(address, &reset, "").0, 204);
    assert_eq!(
        request(address, &format!("{reset}\r\nOrigin: http://evil.test"), "").0,
        403
    );
    assert_eq!(
        request(
            address,
            &format!("{quality}\r\nOrigin: http://evil.test"),
            "{}"
        )
        .0,
        403
    );

    let dns_quality = format!("POST /api/v1/dns/quality HTTP/1.1\r\n{local}");
    let (code, _, body) = request(address, &dns_quality, r#"{"hours":24}"#);
    assert_eq!(code, 200);
    let snapshot: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(snapshot["rows"].is_array());
    assert_eq!(request(address, &dns_quality, "invalid").0, 400);
    assert_eq!(
        request(
            address,
            &dns_quality,
            r#"{"domain":"must-not-be-accepted"}"#
        )
        .0,
        400
    );
    assert_eq!(
        request(
            address,
            &format!("{dns_quality}\r\nOrigin: http://evil.test"),
            "{}"
        )
        .0,
        403
    );
    let dns_reset = format!("POST /api/v1/dns/quality/reset HTTP/1.1\r\n{local}");
    assert_eq!(request(address, &dns_reset, "").0, 204);
    assert_eq!(
        request(
            address,
            &format!("{dns_reset}\r\nOrigin: http://evil.test"),
            ""
        )
        .0,
        403
    );

    let history = format!("POST /api/v1/history HTTP/1.1\r\n{local}");
    assert_eq!(request(address, &history, "invalid").0, 400);
    assert_eq!(request(address, &history, r#"{"kind":"unknown"}"#).0, 400);
    assert_eq!(
        request(
            address,
            &format!("{history}\r\nOrigin: http://evil.test"),
            r#"{"kind":"clear"}"#
        )
        .0,
        403
    );
    if reply
        .status
        .capabilities
        .iter()
        .any(|name| name == "connectionHistory")
    {
        let (code, _, body) = request(address, &history, r#"{"kind":"list"}"#);
        assert_eq!(code, 200);
        assert!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["items"].is_array());
    }

    let latency = format!("POST /api/v1/proxies/latency HTTP/1.1\r\n{local}");
    assert_eq!(request(address, &latency, "{}").0, 200);
    assert_eq!(request(address, &latency, "{}").2, "[]");
    assert_eq!(request(address, &latency, "invalid").0, 400);
    assert_eq!(
        request(
            address,
            &format!("{latency}\r\nOrigin: http://evil.test"),
            "{}"
        )
        .0,
        403
    );
    assert_eq!(request(address, &latency, r#"{"proxies":[{"name":"a","type":"socks5","server":"localhost","port":1080,"dialer":"missing"}]}"#).0, 422);

    let uri_parse = format!("POST /api/v1/proxies/uri/parse HTTP/1.1\r\n{local}");
    let (code, _, body) = request(
        address,
        &uri_parse,
        r#"{"text":"socks5://127.0.0.1:1080#local-socks\nbad-uri"}"#,
    );
    assert_eq!(code, 200, "{body}");
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0]["proxy"]["name"], "local-socks");
    assert!(parsed[1]["error"].is_string());
    assert_eq!(
        request(
            address,
            &format!("{uri_parse}\r\nOrigin: http://evil.test"),
            r#"{"text":"socks5://127.0.0.1:1080"}"#
        )
        .0,
        403
    );

    let uri_share = format!("POST /api/v1/proxies/uri/share HTTP/1.1\r\n{local}");
    let (code, _, body) = request(
        address,
        &uri_share,
        r#"{"name":"s","type":"tuic","server":"example.com","port":443,"uuid":"11111111-1111-4111-8111-111111111111","password":"pw"}"#,
    );
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("tuic://"));

    let speedtest = format!("POST /api/v1/proxies/speedtest HTTP/1.1\r\n{local}");
    assert_eq!(request(address, &speedtest, "invalid").0, 400);
    assert_eq!(
        request(address, &speedtest, r#"{"config":{},"name":"missing"}"#).0,
        409
    );
    assert_eq!(
        request(
            address,
            &format!("{speedtest}\r\nOrigin: http://evil.test"),
            r#"{"config":{},"name":"missing"}"#
        )
        .0,
        403
    );
    assert_eq!(
        request(
            address,
            &format!("GET /api/v1/proxies/speedtest/missing HTTP/1.1\r\n{local}"),
            ""
        )
        .0,
        404
    );
    assert_eq!(request(address, &format!("DELETE /api/v1/proxies/speedtest/missing HTTP/1.1\r\n{local}\r\nOrigin: http://evil.test"), "").0, 403);
    // Tests started via the desktop control channel can be inspected and cancelled from the web UI; both must share a single task registry.
    let pending = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let test_config = serde_json::json!({"proxies":[{
        "name":"shared", "type":"socks5", "server":"127.0.0.1",
        "port":pending.local_addr().unwrap().port()
    }]});
    let started = controller.handle(runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: session::instance_id(),
        action: Action::Measure {
            request: Measurement::StartSpeedtest {
                config: serde_json::from_value(test_config).unwrap(),
                name: "shared".into(),
            },
        },
    });
    let started: engine::speedtest::Snapshot = runtime::measurement::decode(started).unwrap();
    let url = format!("/api/v1/proxies/speedtest/{}", started.id);
    let (code, _, body) = request(address, &format!("GET {url} HTTP/1.1\r\n{local}"), "");
    assert_eq!(code, 200);
    assert!(
        serde_json::from_str::<engine::speedtest::Snapshot>(&body)
            .unwrap()
            .running
    );
    assert_eq!(
        request(address, &format!("DELETE {url} HTTP/1.1\r\n{local}"), "").0,
        204
    );
    let cancelled = controller.handle(runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: session::instance_id(),
        action: Action::Measure {
            request: Measurement::SpeedtestStatus { id: started.id },
        },
    });
    assert_eq!(
        runtime::measurement::decode::<engine::speedtest::Snapshot>(cancelled)
            .unwrap()
            .phase,
        "cancelled"
    );
    drop(pending);
    // The backend signals closed connections via error kind rather than error text.
    assert_eq!(
        request(
            address,
            &format!("DELETE /api/v1/connections/999999 HTTP/1.1\r\n{local}"),
            ""
        )
        .0,
        404
    );

    let (code, _, body) = request(
        address,
        &format!("GET /api/v1/status HTTP/1.1\r\n{local}"),
        "",
    );
    assert_eq!(code, 200);
    assert!(body.contains("\"revision\":1"));
    let put = format!("PUT /api/v1/config HTTP/1.1\r\n{local}");
    let same = config(address, "cage.internal");
    assert_eq!(request(address, &put, &same).0, 428);
    let (code, headers, _) = request(address, &format!("{put}\r\nIf-Match: \"1\""), &same);
    assert_eq!(code, 200);
    assert!(headers.contains("etag: \"2\""));
    assert_eq!(
        request(address, &format!("{put}\r\nIf-Match: \"1\""), &same).0,
        412
    );
    let invalid = config(address, "cage.local");
    assert_eq!(
        request(address, &format!("{put}\r\nIf-Match: 2"), &invalid).0,
        422
    );

    // Once written to configuration, the control domain is accepted as an access host.
    let https_host = "management.example.com";
    let https_device = device_grant(address, https_host, PASSWORD);
    assert_eq!(
        device_request(
            address,
            &format!("GET /api/v1/status HTTP/1.1\r\nHost: {https_host}"),
            &https_device,
            ""
        )
        .0,
        200
    );
    assert_eq!(device_request(address, &status, &https_device, "").0, 401);
    let domain_cookie = login(address, "cage.internal", "https://cage.internal", PASSWORD);
    let (code, _, body) = authenticated_request(
        address,
        "GET /api/v1/config HTTP/1.1\r\nHost: Cage.Internal",
        "",
        &domain_cookie,
    );
    assert_eq!(code, 200);
    assert!(body.contains("cage.internal"));
    let (_, headers, _) = raw_request(
        address,
        &format!(
            "POST /api/v1/auth/logout HTTP/1.1\r\nHost: cage.internal\r\nOrigin: https://cage.internal\r\nCookie: {domain_cookie}"
        ),
        "",
    );
    assert!(headers.contains("Max-Age=0"));
    assert_eq!(
        authenticated_request(
            address,
            "GET /api/v1/status HTTP/1.1\r\nHost: cage.internal",
            "",
            &domain_cookie
        )
        .0,
        401
    );
    assert_eq!(
        request(
            address,
            "GET /api/v1/status HTTP/1.1\r\nHost: evil.test",
            ""
        )
        .0,
        403
    );
    let toggle = format!("PUT /api/v1/proxy HTTP/1.1\r\n{local}\r\nIf-Match: 2");
    assert_eq!(
        request(
            address,
            &format!("{toggle}\r\nOrigin: http://evil.test"),
            r#"{"enabled":true}"#
        )
        .0,
        403
    );
    let ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
    let (code, headers, _) = raw_request(
        address,
        &format!(
            "OPTIONS /api/v1/proxy HTTP/1.1\r\n{local}\r\nOrigin: {ext_origin}\r\nAccess-Control-Request-Private-Network: true"
        ),
        "",
    );
    assert_eq!(code, 204);
    assert!(headers.contains(&format!("access-control-allow-origin: {ext_origin}")));
    assert!(headers.contains(
        "access-control-allow-headers: Authorization, Content-Type, If-Match, Idempotency-Key"
    ));
    assert!(headers.contains("access-control-allow-private-network: true"));
    let (code, headers, _) = raw_request(
        address,
        &format!("GET /api/v1/status HTTP/1.1\r\n{local}\r\nOrigin: {ext_origin}"),
        "",
    );
    assert_eq!(code, 401);
    assert!(headers.contains(&format!("access-control-allow-origin: {ext_origin}")));
    let (code, headers, body) = raw_request(
        address,
        &format!(
            "POST /api/v1/auth/device HTTP/1.1\r\n{local}\r\nOrigin: {ext_origin}\r\nContent-Type: application/json"
        ),
        &serde_json::json!({ "password": PASSWORD }).to_string(),
    );
    assert_eq!(code, 200, "{body}");
    assert!(headers.contains(&format!("access-control-allow-origin: {ext_origin}")));
    let ext_token = serde_json::from_str::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (code, headers, _) = device_request(
        address,
        &format!("GET /api/v1/status HTTP/1.1\r\n{local}\r\nOrigin: {ext_origin}"),
        &ext_token,
        "",
    );
    assert_eq!(code, 200);
    assert!(headers.contains(&format!("access-control-allow-origin: {ext_origin}")));
    let (code, _, body) = request(address, &toggle, r#"{"enabled":true}"#);
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("\"enabled\":true"));
    let (code, headers, body) = device_request(
        address,
        &format!("PUT /api/v1/proxy HTTP/1.1\r\n{local}\r\nOrigin: {ext_origin}\r\nIf-Match: 2"),
        &ext_token,
        r#"{"enabled":false}"#,
    );
    assert_eq!(code, 200, "{body}");
    assert!(headers.contains(&format!("access-control-allow-origin: {ext_origin}")));
    assert!(body.contains("\"enabled\":false"));
    let (code, headers, _) = device_request(
        address,
        &format!("DELETE /api/v1/auth/device HTTP/1.1\r\n{local}\r\nOrigin: {ext_origin}"),
        &ext_token,
        "",
    );
    assert_eq!(code, 204);
    assert!(headers.contains(&format!("access-control-allow-origin: {ext_origin}")));
    assert_eq!(
        device_request(
            address,
            &format!("GET /api/v1/status HTTP/1.1\r\n{local}\r\nOrigin: {ext_origin}"),
            &ext_token,
            "",
        )
        .0,
        401
    );
    let (code, _, body) = request(address, &toggle, r#"{"enabled":true}"#);
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("\"enabled\":true"));

    let mut events = std::net::TcpStream::connect(address).unwrap();
    write!(
        events,
        "GET /api/v1/events HTTP/1.1\r\n{local}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    events
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut received = String::new();
    let mut buffer = [0; 4096];
    while !received.contains("event: connections") {
        let count = events.read(&mut buffer).unwrap();
        assert!(count > 0);
        received += &String::from_utf8_lossy(&buffer[..count]);
    }
    assert!(received.contains("event: status"));

    // Reject apply when the address is already in use while keeping the existing listener; after switching to a new address, the triggering connection still receives its response.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = config(occupied.local_addr().unwrap(), "cage.internal");
    assert_eq!(
        request(address, &format!("{put}\r\nIf-Match: 2"), &busy).0,
        422
    );
    let moved = free_port();
    let (code, _, _) = request(
        address,
        &format!("{put}\r\nIf-Match: 2"),
        &config(moved, "cage.internal"),
    );
    assert_eq!(code, 200);
    assert!(std::net::TcpStream::connect(address).is_err());
    let (code, _, body) = request(
        moved,
        &format!("GET /api/v1/status HTTP/1.1\r\n{local}"),
        "",
    );
    assert_eq!(code, 200);
    assert!(body.contains("\"revision\":3"));
    let device = device_grant(moved, "127.0.0.1", PASSWORD);
    assert_eq!(device_request(moved, &status, &device, "").0, 200);
    let validate = format!("POST /api/v1/config/validate HTTP/1.1\r\n{local}");
    assert_eq!(device_request(moved, &validate, &device, &same).0, 204);
    assert_eq!(
        device_request(
            moved,
            &format!("{validate}\r\nOrigin: https://evil.test"),
            &device,
            &same
        )
        .0,
        403
    );
    let revoked = device_grant(moved, "127.0.0.1", PASSWORD);
    let revoke = format!("DELETE /api/v1/auth/device HTTP/1.1\r\n{local}");
    assert_eq!(device_request(moved, &revoke, &revoked, "").0, 204);
    assert_eq!(device_request(moved, &status, &revoked, "").0, 401);
    assert_eq!(device_request(moved, &status, &device, "").0, 200);
    let new_password = "replacement-management-password";
    set_password(&controller, new_password);
    assert_eq!(device_request(moved, &status, &device, "").0, 401);
    let replacement_device = device_grant(moved, "127.0.0.1", new_password);
    let device_file = std::fs::read_to_string(directory.join("management-devices.json")).unwrap();
    assert!(!device_file.contains(&replacement_device));
    assert_eq!(request(moved, &status, "").0, 401);
    let mut closed = String::new();
    events.read_to_string(&mut closed).unwrap();
    assert!(closed.ends_with("0\r\n\r\n"), "{closed}");
    let new_cookie = login(moved, "127.0.0.1", origin, new_password);
    assert_eq!(
        authenticated_request(moved, &status, "", &new_cookie).0,
        200
    );
    assert_eq!(login_request(moved, "127.0.0.1", origin, PASSWORD).0, 401);
    assert_eq!(
        login_request(moved, "127.0.0.1", origin, new_password).0,
        429
    );
    drop(events);
    // On Windows, close background-held SQLite files before removing the test directory.
    drop(_endpoint);
    drop(controller);
    let restarted = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let endpoint = Endpoint::attach(&restarted).unwrap();
    assert_eq!(
        authenticated_request(moved, &status, "", &new_cookie).0,
        401
    );
    assert_eq!(device_request(moved, &status, &device, "").0, 401);
    assert_eq!(device_request(moved, &status, &revoked, "").0, 401);
    assert_eq!(
        device_request(moved, &status, &replacement_device, "").0,
        200
    );
    let restarted_cookie = login(moved, "127.0.0.1", origin, new_password);
    assert_eq!(
        authenticated_request(moved, &status, "", &restarted_cookie).0,
        200
    );
    drop(endpoint);
    drop(restarted);
    std::fs::remove_dir_all(directory).unwrap();

    // Controller uses global tls_capture state; run sequentially in one test to avoid stopping each other.
    assert_dns_query_endpoint();
}

fn assert_dns_query_endpoint() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns_addr = socket.local_addr().unwrap();
    let dns_server = std::thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        for _ in 0..2 {
            let (length, peer) = socket.recv_from(&mut buffer).unwrap();
            let mut reply = buffer[..length].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[6] = 0;
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            socket.send_to(&reply, peer).unwrap();
        }
    });

    let directory = std::env::temp_dir().join(format!("cage-dns-query-{}", session::instance_id()));
    let controller = Controller::new_with_backend(
        runtime::Storage::in_directory(&directory),
        Arc::new(|_, _, stop, ready| {
            ready.send(()).unwrap();
            while !runtime::stopped(&stop) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        }),
        BackendKind::Listeners,
    )
    .unwrap();
    let _endpoint = Endpoint::attach(&controller).unwrap();
    let address = free_port();
    let reply = controller.handle(runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: "dns-init".into(),
        action: Action::Apply {
            config: serde_json::from_value(serde_json::json!({"dns":{"upstreams":[{"name":"d","type":"udp","server":dns_addr.ip().to_string(),"port":dns_addr.port()}]},"controller":{"listen":address,"webui":false},"rules":["MATCH,DIRECT"]}))
            .unwrap(),
            expected_revision: 0,
        },
    });
    assert!(reply.error.is_none(), "{:?}", reply.error);

    set_password(&controller, PASSWORD);
    let cookie = login(address, "127.0.0.1", "http://127.0.0.1", PASSWORD);
    let request =
        |address, head: &str, body: &str| authenticated_request(address, head, body, &cookie);
    let endpoint = "POST /api/v1/dns/query HTTP/1.1\r\nHost: 127.0.0.1";
    assert_eq!(
        request(address, endpoint, r#"{"name":"one.example","kind":"A"}"#).0,
        400
    );

    let (code, _, body) = request(address, endpoint, r#"{"name":"one.example","type":"A"}"#);
    assert_eq!(code, 200, "{body}");
    let answer = serde_json::from_str::<serde_json::Value>(&body).unwrap()["answer"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        answer.contains("one.example. A") && answer.contains("192.0.2.1"),
        "{answer}"
    );

    let (code, _, body) = request(address, endpoint, r#"{"name":"two.example"}"#);
    assert_eq!(code, 200, "{body}");
    let answer = serde_json::from_str::<serde_json::Value>(&body).unwrap()["answer"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        answer.contains("two.example. A") && answer.contains("192.0.2.1"),
        "{answer}"
    );

    dns_server.join().unwrap();
    drop(_endpoint);
    drop(controller);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn local_browser_pairing_requires_desktop_approval_and_survives_restart() {
    use serde_json::{Value, json};

    let directory = std::env::temp_dir().join(format!("cage-pairing-{}", session::instance_id()));
    let create_controller = || {
        Controller::new_with_backend(
            runtime::Storage::in_directory(&directory),
            Arc::new(|_, _, _, _| Ok(())),
            BackendKind::Macos,
        )
        .unwrap()
    };
    let controller = create_controller();
    let endpoint = Endpoint::attach(&controller).unwrap();
    let address = free_port();
    let local = |action| {
        let response = controller.handle(runtime::Request {
            protocol_version: runtime::PROTOCOL_VERSION,
            request_id: session::instance_id(),
            action,
        });
        assert!(response.error.is_none(), "{:?}", response.error);
        response.answer
    };
    local(Action::Apply {
        config: serde_json::from_str(&config(address, "cage.internal")).unwrap(),
        expected_revision: 0,
    });
    let origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
    let request = |host, origin| {
        format!(
            "POST /api/v1/auth/local-pairing HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: application/json"
        )
    };
    let start = json!({"kind": "start", "digest": [15, 0, 115, 133, 182, 249, 212, 183, 238, 178, 116, 134, 5, 175, 225, 169, 132, 160, 163, 191, 163, 240, 20, 208, 158, 42, 120, 76, 233, 229, 205, 26]}).to_string();
    let local_head = request("127.0.0.1", origin);
    let status = "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1";
    let token = "A".repeat(43);

    let session = raw_request(
        address,
        "GET /api/v1/auth/session HTTP/1.1\r\nHost: 127.0.0.1",
        "",
    )
    .2;
    let session: Value = serde_json::from_str(&session).unwrap();
    assert_eq!(session["configured"], false);
    assert_eq!(session["localPairing"], true);
    assert_eq!(
        raw_request(address, &request("127.0.0.1", "http://127.0.0.1"), &start).0,
        403
    );
    assert_eq!(
        raw_request(address, &request("management.example.com", origin), &start).0,
        404
    );
    assert_eq!(
        raw_request(address, &local_head, r#"{"kind":"approve"}"#).0,
        400
    );

    let (http, _, body) = raw_request(address, &local_head, &start);
    assert_eq!(http, 200, "{body}");
    let prompt: runtime::management_auth::PairingPrompt = serde_json::from_str(&body).unwrap();
    assert_eq!(prompt.code.len(), 6);
    let check = json!({"kind": "status", "id": prompt.id}).to_string();
    assert_eq!(
        raw_request(address, &local_head, &check).2,
        r#"{"status":"pending"}"#
    );
    assert_eq!(device_request(address, status, &token, "").0, 401);
    let next: runtime::management_auth::PairingPrompt =
        serde_json::from_str(&local(Action::NextLocalPairing).unwrap()).unwrap();
    assert_eq!(next.id, prompt.id);
    assert_eq!(next.code, prompt.code);
    local(Action::DecideLocalPairing {
        id: prompt.id,
        approve: true,
    });
    assert_eq!(
        raw_request(address, &local_head, &check).2,
        r#"{"status":"approved"}"#
    );
    assert_eq!(device_request(address, status, &token, "").0, 200);
    assert_eq!(device_request(address, status, &"B".repeat(43), "").0, 401);

    let denied = json!({"kind": "start", "digest": vec![0; 32]}).to_string();
    let reply = raw_request(address, &local_head, &denied);
    assert_eq!(reply.0, 200, "{}", reply.2);
    let denied: runtime::management_auth::PairingPrompt = serde_json::from_str(&reply.2).unwrap();
    let check = json!({"kind": "status", "id": denied.id}).to_string();
    local(Action::DecideLocalPairing {
        id: denied.id,
        approve: false,
    });
    assert_eq!(
        raw_request(address, &local_head, &check).2,
        r#"{"status":"rejected"}"#
    );

    drop(endpoint);
    drop(controller);
    let controller = create_controller();
    let endpoint = Endpoint::attach(&controller).unwrap();
    assert_eq!(device_request(address, status, &token, "").0, 200);
    let revoke = "DELETE /api/v1/auth/device HTTP/1.1\r\nHost: 127.0.0.1";
    assert_eq!(device_request(address, revoke, &token, "").0, 204);
    assert_eq!(device_request(address, status, &token, "").0, 401);
    drop(endpoint);
    drop(controller);
    std::fs::remove_dir_all(directory).unwrap();
}
