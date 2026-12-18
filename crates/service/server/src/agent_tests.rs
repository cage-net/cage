use super::*;
use bytes::Bytes;
use http_body::{Body, Frame};
use hyper_util::rt::TokioIo;
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll as TaskPoll},
};

struct FullBody(Option<Bytes>);

impl FullBody {
    fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        Self((!bytes.is_empty()).then_some(bytes))
    }
}

impl Body for FullBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> TaskPoll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        TaskPoll::Ready(self.0.take().map(|bytes| Ok(Frame::data(bytes))))
    }
}

async fn collect_body(mut body: hyper::body::Incoming) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        if let Ok(frame) = frame
            && let Ok(data) = frame.into_data()
        {
            out.extend_from_slice(&data);
        }
    }
    out
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    content_type: Option<String>,
    accept: Option<String>,
    user_agent: Option<String>,
    body: serde_json::Value,
}

struct MockResponse {
    status: http::StatusCode,
    headers: Vec<(http::header::HeaderName, http::header::HeaderValue)>,
    body: Bytes,
}

impl MockResponse {
    fn json(value: serde_json::Value) -> Self {
        Self {
            status: http::StatusCode::OK,
            headers: vec![(
                http::header::CONTENT_TYPE,
                http::header::HeaderValue::from_static("application/json"),
            )],
            body: Bytes::from(serde_json::to_vec(&value).unwrap()),
        }
    }

    fn status(status: http::StatusCode, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }
}

type Handler = Box<dyn FnMut(usize, &RecordedRequest) -> MockResponse + Send + 'static>;

struct MockMast {
    url: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockMast {
    async fn start(handler: impl FnMut(usize, &RecordedRequest) -> MockResponse + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let handler: Arc<Mutex<Handler>> = Arc::new(Mutex::new(Box::new(handler)));
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let recorded = recorded.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let recorded = recorded.clone();
                        let handler = handler.clone();
                        async move {
                            if req.method() == http::Method::GET && req.uri().path() == "/api/v1/agent/ws" {
                                let mut response = http::Response::new(FullBody::from_bytes(Bytes::new()));
                                *response.status_mut() = http::StatusCode::NOT_FOUND;
                                return Ok::<_, std::convert::Infallible>(response);
                            }
                            let (parts, body) = req.into_parts();
                            let bytes = collect_body(body).await;
                            let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
                            let header = |name: http::header::HeaderName| {
                                parts
                                    .headers
                                    .get(name)
                                    .and_then(|value| value.to_str().ok())
                                    .map(str::to_owned)
                            };
                            let entry = RecordedRequest {
                                method: parts.method.as_str().to_owned(),
                                path: parts.uri.path().to_owned(),
                                authorization: header(http::header::AUTHORIZATION),
                                content_type: header(http::header::CONTENT_TYPE),
                                accept: header(http::header::ACCEPT),
                                user_agent: header(http::header::USER_AGENT),
                                body: json,
                            };
                            let index = {
                                let mut list = recorded.lock().unwrap();
                                list.push(entry.clone());
                                list.len() - 1
                            };
                            let reply = (handler.lock().unwrap())(index, &entry);
                            let mut response = http::Response::new(FullBody::from_bytes(reply.body));
                            *response.status_mut() = reply.status;
                            for (name, value) in reply.headers {
                                response.headers_mut().append(name, value);
                            }
                            Ok::<_, std::convert::Infallible>(response)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            url: format!("http://{addr}"),
            requests,
            task,
        }
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockMast {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", session::instance_id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_traffic_ledger(dir: &Path, users: &[(&str, u64, u64)]) {
    let rows: Vec<_> = users
        .iter()
        .map(|(id, rx, tx)| {
            serde_json::json!({
                "userId": id,
                "rxBytes": rx,
                "txBytes": tx,
                "weightedMicros": 0,
                "settledBytes": 0,
                "multiplierMicros": 1_000_000
            })
        })
        .collect();
    fs::write(
        dir.join("user-traffic.json"),
        serde_json::to_vec(&serde_json::json!({ "version": 1, "users": rows })).unwrap(),
    )
    .unwrap();
}

#[test]
fn poll_response_ignores_unknown_fields_in_envelope_user_and_rate_limit() {
    let wire = serde_json::json!({
        "protocolVersion": 1,
        "nodeId": "node-tokyo-01",
        "futureTopLevel": { "nested": [1, 2, 3] },
        "trafficAcks": [
            { "batchId": "batch-1", "acceptedAt": 1700000000, "duplicate": false }
        ],
        "configSync": {
            "configRev": 7,
            "config": { "rules": ["MATCH,DIRECT"] },
            "checksum": "sha256:abcd"
        },
        "usersUpdate": {
            "kind": "sync",
            "usersRev": 4,
            "generatedAt": 1700000001,
            "users": [
                {
                    "id": "usr_1",
                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "password": "secret-password-1",
                    "previousPsk": "prev-psk-1",
                    "flow": "xtls-rprx-vision",
                    "rateLimit": {
                        "upload": 125000,
                        "download": 250000,
                        "burstBytes": 65536,
                        "mode": "shared"
                    },
                    "maxConnections": 16,
                    "plan": "pro",
                    "email": "alice@example.test",
                    "metadata": { "tier": 2 }
                }
            ]
        }
    });
    let poll = decode_poll_response(&serde_json::to_vec(&wire).unwrap()).unwrap();
    assert_eq!(poll.node_id.as_deref(), Some("node-tokyo-01"));
    assert_eq!(poll.traffic_acks.len(), 1);
    assert_eq!(poll.traffic_acks[0].batch_id, "batch-1");
    assert_eq!(poll.config_sync.as_ref().unwrap().config_rev, 7);
    let Some(UsersUpdate::Sync { revision, users }) = poll.users_update else {
        panic!("expected UsersUpdate::Sync");
    };
    assert_eq!(revision, 4);
    assert_eq!(users.len(), 1);
    let entry = users[0].entry().unwrap();
    assert_eq!(entry.user_id.as_ref(), "usr_1");
    assert!(entry.vless_vision);
    assert_eq!(entry.previous_password.as_deref(), Some("prev-psk-1"));
    assert_eq!(entry.max_connections, Some(16));
    assert_eq!(
        entry.rate_limit,
        Some(outbound::rate_limit::RateLimit {
            upload: 125000,
            download: 250000,
        })
    );
}

#[test]
fn poll_response_defaults_for_omitted_or_null_collections() {
    let empty = decode_poll_response(b"{}").unwrap();
    assert!(empty.traffic_acks.is_empty());
    assert!(empty.config_sync.is_none());
    assert!(empty.users_update.is_none());

    let null_acks = decode_poll_response(br#"{"trafficAcks":null}"#).unwrap();
    assert!(null_acks.traffic_acks.is_empty());

    let sync_null =
        decode_poll_response(br#"{"usersUpdate":{"kind":"sync","usersRev":2,"users":null}}"#)
            .unwrap();
    let Some(UsersUpdate::Sync { revision, users }) = sync_null.users_update else {
        panic!("expected Sync");
    };
    assert_eq!(revision, 2);
    assert!(users.is_empty());

    let patch_omitted = decode_poll_response(
        br#"{"usersUpdate":{"kind":"patch","fromRev":2,"toRev":3,"revoke":["u1"],"futurePatchField":true}}"#,
    )
    .unwrap();
    let Some(UsersUpdate::Patch {
        from,
        to,
        upsert,
        revoke,
    }) = patch_omitted.users_update
    else {
        panic!("expected Patch");
    };
    assert_eq!((from, to), (2, 3));
    assert!(upsert.is_empty());
    assert_eq!(revoke, vec!["u1"]);

    let null_rate = decode_poll_response(
        br#"{"usersUpdate":{"kind":"sync","usersRev":1,"users":[{"id":"u1","uuid":"550e8400-e29b-41d4-a716-446655440000","password":"pw","rateLimit":{"upload":null,"future":1}}]}}"#,
    )
    .unwrap();
    let Some(UsersUpdate::Sync { users, .. }) = null_rate.users_update else {
        panic!("expected Sync");
    };
    assert_eq!(
        users[0].entry().unwrap().rate_limit,
        Some(outbound::rate_limit::RateLimit {
            upload: 0,
            download: 0,
        })
    );
}

#[test]
fn poll_response_validates_protocol_version_and_node_id() {
    for valid in [
        r#"{}"#,
        r#"{"protocolVersion":1}"#,
        r#"{"protocolVersion":1,"nodeId":"node-tokyo-01"}"#,
    ] {
        assert!(decode_poll_response(valid.as_bytes()).is_ok(), "{valid}");
    }

    for invalid_ver in [
        r#"{"protocolVersion":0}"#,
        r#"{"protocolVersion":2}"#,
        r#"{"protocolVersion":1.0}"#,
        r#"{"protocolVersion":"1"}"#,
        r#"{"protocolVersion":null}"#,
        r#"{"protocolVersion":true}"#,
        // Even if a future v2 response changes the shape of other fields, report version mismatch!
        r#"{"protocolVersion":2,"trafficAcks":"not-an-array","usersUpdate":123}"#,
    ] {
        let error = decode_poll_response(invalid_ver.as_bytes())
            .err()
            .unwrap_or_else(|| panic!("expected rejection for {invalid_ver}"));
        assert!(
            error.contains("Unsupported control plane protocol version"),
            "unexpected error for {invalid_ver}: {error}"
        );
    }

    for invalid_node_id in [
        r#"{"nodeId":""}"#,
        r#"{"nodeId":"   "}"#,
        r#"{"nodeId":"bad\nid"}"#,
        &format!(r#"{{"nodeId":"{}"}}"#, "x".repeat(MAX_NODE_ID_BYTES + 1)),
    ] {
        let error = decode_poll_response(invalid_node_id.as_bytes())
            .err()
            .unwrap_or_else(|| panic!("expected rejection for {invalid_node_id}"));
        assert!(error.contains("Invalid node ID"), "{error}");
    }
}

#[test]
fn poll_response_handles_unknown_users_update_kind_without_blocking_acks() {
    let wire = serde_json::json!({
        "protocolVersion": 1,
        "trafficAcks": [{ "batchId": "b-123" }],
        "usersUpdate": {
            "kind": "deltaV2",
            "fromRev": 1,
            "compressed": "base64..."
        }
    });
    let poll = decode_poll_response(&serde_json::to_vec(&wire).unwrap()).unwrap();
    assert_eq!(poll.traffic_acks.len(), 1);
    assert_eq!(poll.traffic_acks[0].batch_id, "b-123");
    assert!(matches!(poll.users_update, Some(UsersUpdate::Unknown)));
}

#[test]
fn control_url_and_token_validation() {
    assert_eq!(
        parse_control_url("https://MAST.Example.COM:443").unwrap().as_str(),
        "https://mast.example.com/"
    );
    assert_eq!(
        parse_control_url("https://mast.example.com/").unwrap().as_str(),
        "https://mast.example.com/"
    );
    assert_eq!(
        parse_control_url("https://mast.example.com:8443").unwrap().as_str(),
        "https://mast.example.com:8443/"
    );
    assert!(parse_control_url("http://127.0.0.1:8080").is_ok());
    assert!(parse_control_url("http://localhost:8080/").is_ok());
    assert!(parse_control_url("http://[::1]:8080").is_ok());

    for bad_url in [
        "",
        "http://mast.example.com",
        "https://user:pass@mast.example.com",
        "https://mast.example.com/subpath",
        "https://mast.example.com/?a=1",
        "https://mast.example.com/#frag",
        "https://mast.example.com\n",
        "https://mast.example.com ",
    ] {
        assert!(parse_control_url(bad_url).is_err(), "{bad_url}");
    }

    assert!(validate_token("tok_abc-123.XYZ=").is_ok());
    for bad_token in ["", "tok with space", "tok\r\ninjected", "tok\0null"] {
        assert!(validate_token(bad_token).is_err(), "{bad_token:?}");
    }
}

#[test]
fn config_error_sanitizes_control_chars_and_truncates_utf8() {
    let err = ConfigError::new(5, "line 1\r\nline 2\tcontent");
    assert_eq!(err.config_rev, 5);
    assert_eq!(err.message, "line 1  line 2 content");
    assert!(err.occurred_at > 0);

    let long = "€".repeat(MAX_CONFIG_ERROR_CHARS + 50);
    let truncated = ConfigError::new(6, &long);
    assert_eq!(truncated.message.chars().count(), MAX_CONFIG_ERROR_CHARS);
    assert!(truncated.message.ends_with("..."));
}

#[test]
fn state_file_tolerates_unknown_fields_and_clears_stale_config_error() {
    let root = temp_dir("cage-agent-state-compat");
    let path = root.join("state.json");
    fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "controlUrl": "https://mast.example.com/",
            "nodeId": "node-1",
            "configRev": 3,
            "configError": { "configRev": 3, "message": "stale", "occurredAt": 1 },
            "futureAgentField": { "enabled": true }
        }))
        .unwrap(),
    )
    .unwrap();

    let (state, fresh) = load_or_init_state(&path, "https://mast.example.com/").unwrap();
    assert!(!fresh);
    assert_eq!(state.node_id.as_deref(), Some("node-1"));
    assert_eq!(state.config_rev, 3);
    assert!(state.config_error.is_none());

    // Mismatched control plane origin must be rejected.
    assert!(load_or_init_state(&path, "https://other-mast.example.com/").is_err());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn http_poll_wire_format_headers_sync_patch_and_traffic_ack() {
    let root = temp_dir("cage-agent-wire");
    let control_dir = root.join("control");
    fs::create_dir_all(&control_dir).unwrap();
    write_traffic_ledger(&root, &[("u1", 1200, 3400)]);

    let available = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let vless_addr = available.local_addr().unwrap();
    drop(available);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let batch_seen = Arc::new(Mutex::new(None::<String>));
    let batch_seen_srv = batch_seen.clone();

    let server = MockMast::start(move |idx, req| match idx {
        0 => {
            let batch_id = req.body["trafficReports"][0]["batchId"]
                .as_str()
                .expect("first poll should carry captured traffic report")
                .to_owned();
            *batch_seen_srv.lock().unwrap() = Some(batch_id.clone());
            MockResponse::json(serde_json::json!({
                "protocolVersion": 1,
                "nodeId": "node-tokyo-01",
                "futureMastFlag": true,
                "trafficAcks": [{ "batchId": batch_id, "extra": 1 }],
                "configSync": {
                    "configRev": 1,
                    "config": {
                        "rules": ["MATCH,DIRECT"],
                        "inbounds": [{
                            "name": "vless",
                            "type": "vless",
                            "listen": vless_addr,
                            "users": []
                        }]
                    }
                },
                "usersUpdate": {
                    "kind": "sync",
                    "usersRev": 2,
                    "users": [{
                        "id": "u1",
                        "uuid": "550e8400-e29b-41d4-a716-446655440000",
                        "password": "pw1",
                        "flow": "xtls-rprx-vision",
                        "rateLimit": { "upload": 10000, "download": 20000, "burst": 4096 },
                        "maxConnections": 4,
                        "tier": "premium"
                    }]
                }
            }))
        }
        1 => MockResponse::json(serde_json::json!({
            "protocolVersion": 1,
            "nodeId": "node-tokyo-01",
            "usersUpdate": {
                "kind": "patch",
                "fromRev": 2,
                "toRev": 3,
                "upsert": null,
                "revoke": ["u1"]
            }
        })),
        2 => MockResponse::json(serde_json::json!({
            "protocolVersion": 1,
            "nodeId": "node-tokyo-01",
            "usersUpdate": {
                "kind": "patch",
                "fromRev": 9,
                "toRev": 10,
                "revoke": []
            }
        })),
        3 => MockResponse::json(serde_json::json!({
            "protocolVersion": 1,
            "nodeId": "node-tokyo-01",
            "usersUpdate": {
                "kind": "sync",
                "usersRev": 10,
                "users": []
            }
        })),
        _ => {
            stop_flag.store(true, Ordering::Release);
            MockResponse::json(serde_json::json!({ "protocolVersion": 1 }))
        }
    })
    .await;

    // Seed an initial state with window_start = 0 so Poll 1 immediately captures the ledger delta.
    save(
        &control_dir.join("state.json"),
        &State {
            version: STATE_VERSION,
            control_url: format!("{}/", server.url),
            window_start: 0,
            ..Default::default()
        },
    )
    .unwrap();

    tokio::time::timeout(
        Duration::from_secs(10),
        run_inner(
            &server.url,
            "tok_wire_test",
            &root,
            Duration::from_millis(20),
            Duration::from_secs(1),
            stop,
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();

    let requests = server.requests();
    assert!(requests.len() >= 5, "recorded {} polls", requests.len());

    // Poll 1: headers, wire version, and initial captured traffic report.
    let r0 = &requests[0];
    assert_eq!(r0.method, "POST");
    assert_eq!(r0.path, "/api/v1/agent/poll");
    assert_eq!(r0.authorization.as_deref(), Some("Bearer tok_wire_test"));
    assert_eq!(r0.content_type.as_deref(), Some("application/json"));
    assert_eq!(r0.accept.as_deref(), Some("application/json"));
    assert_eq!(
        r0.user_agent.as_deref(),
        Some(format!("Cage-Agent/{}", env!("CARGO_PKG_VERSION")).as_str())
    );
    assert_eq!(r0.body["protocolVersion"], PROTOCOL_VERSION);
    assert_eq!(r0.body["version"], env!("CARGO_PKG_VERSION"));
    assert!(r0.body.get("nodeId").is_none());
    assert!(r0.body.get("configError").is_none());
    assert_eq!(r0.body["configRev"], 0);
    assert_eq!(r0.body["usersRev"], 0);
    assert_eq!(r0.body["ackConfigRev"], 0);
    assert_eq!(r0.body["ackUsersRev"], 0);
    assert!(r0.body["metrics"]["uptimeSecs"].is_u64());
    assert_eq!(r0.body["trafficReports"][0]["usage"][0]["userId"], "u1");
    assert_eq!(r0.body["trafficReports"][0]["usage"][0]["rxBytes"], 1200);
    assert_eq!(r0.body["trafficReports"][0]["usage"][0]["txBytes"], 3400);

    // Poll 2: nodeId bound, traffic report ACKed, config rev 1 and users rev 2 applied.
    let r1 = &requests[1];
    assert_eq!(r1.body["nodeId"], "node-tokyo-01");
    assert_eq!(r1.body["configRev"], 1);
    assert_eq!(r1.body["ackConfigRev"], 1);
    assert_eq!(r1.body["usersRev"], 2);
    assert_eq!(r1.body["ackUsersRev"], 2);
    assert_eq!(r1.body["trafficReports"], serde_json::json!([]));

    // Poll 3: patch applied (rev 3).
    let r2 = &requests[2];
    assert_eq!(r2.body["usersRev"], 3);
    assert_eq!(r2.body["ackUsersRev"], 3);

    // Poll 4: gap in patch requested full sync (usersRev = 0, ackUsersRev stays 3).
    let r3 = &requests[3];
    assert_eq!(r3.body["usersRev"], 0);
    assert_eq!(r3.body["ackUsersRev"], 3);

    // Poll 5: full sync recovered to rev 10.
    let r4 = &requests[4];
    assert_eq!(r4.body["usersRev"], 10);
    assert_eq!(r4.body["ackUsersRev"], 10);

    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn http_poll_reports_config_error_suppresses_same_rev_churn_and_clears_on_next_rev() {
    let root = temp_dir("cage-agent-config-error");
    let available1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr1 = available1.local_addr().unwrap();
    drop(available1);
    let available3 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr3 = available3.local_addr().unwrap();
    drop(available3);
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();

    let v1_cfg = serde_json::json!({
        "rules": ["MATCH,DIRECT"],
        "inbounds": [{ "name": "vless", "type": "vless", "listen": addr1, "users": [] }]
    });
    let broken_v2_cfg = serde_json::json!({
        "rules": ["MATCH,DIRECT"],
        "inbounds": [{ "name": "vless", "type": "vless", "listen": occupied_addr, "users": [] }]
    });
    let v3_cfg = serde_json::json!({
        "rules": ["MATCH,DIRECT"],
        "inbounds": [{ "name": "vless", "type": "vless", "listen": addr3, "users": [] }]
    });

    let server = MockMast::start(move |idx, _req| match idx {
        0 => MockResponse::json(serde_json::json!({
            "protocolVersion": 1,
            "configSync": { "configRev": 1, "config": v1_cfg }
        })),
        1 => MockResponse::json(serde_json::json!({
            "protocolVersion": 1,
            "configSync": { "configRev": 2, "config": broken_v2_cfg }
        })),
        // Simulate an older Mast that ignores configError and re-delivers rev 2.
        2 => MockResponse::json(serde_json::json!({
            "protocolVersion": 1,
            "configSync": { "configRev": 2, "config": broken_v2_cfg }
        })),
        3 => MockResponse::json(serde_json::json!({
            "protocolVersion": 1,
            "configSync": { "configRev": 3, "config": v3_cfg }
        })),
        _ => {
            stop_flag.store(true, Ordering::Release);
            MockResponse::json(serde_json::json!({ "protocolVersion": 1 }))
        }
    })
    .await;

    tokio::time::timeout(
        Duration::from_secs(15),
        run_inner(
            &server.url,
            "tok_cfg_err",
            &root,
            Duration::from_millis(20),
            Duration::from_secs(60),
            stop,
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();

    drop(occupied);
    let requests = server.requests();
    assert!(requests.len() >= 5, "recorded {} polls", requests.len());

    // Poll 2: rev 1 succeeded, no configError.
    assert_eq!(requests[1].body["configRev"], 1);
    assert!(requests[1].body.get("configError").is_none());

    // Poll 3: rev 2 failed and rolled back to rev 1; configError reported.
    assert_eq!(requests[2].body["configRev"], 1);
    assert_eq!(requests[2].body["ackConfigRev"], 1);
    assert_eq!(requests[2].body["configError"]["configRev"], 2);
    let first_err_ts = requests[2].body["configError"]["occurredAt"]
        .as_u64()
        .unwrap();
    assert!(first_err_ts > 0);
    assert!(
        !requests[2].body["configError"]["message"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    // Poll 4: duplicate rev 2 was skipped without re-applying (same occurredAt, no churn).
    assert_eq!(requests[3].body["configRev"], 1);
    assert_eq!(requests[3].body["configError"]["configRev"], 2);
    assert_eq!(requests[3].body["configError"]["occurredAt"], first_err_ts);

    // Poll 5: rev 3 succeeded and cleared configError.
    assert_eq!(requests[4].body["configRev"], 3);
    assert_eq!(requests[4].body["ackConfigRev"], 3);
    assert!(requests[4].body.get("configError").is_none());

    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn http_poll_persists_config_error_across_restart_and_handles_unknown_users_kind() {
    let root = temp_dir("cage-agent-persist-err-unknown-kind");
    let control_dir = root.join("control");
    fs::create_dir_all(&control_dir).unwrap();
    write_traffic_ledger(&root, &[("u1", 500, 600)]);

    let stop1 = Arc::new(AtomicBool::new(false));
    let stop1_flag = stop1.clone();
    let stop2 = Arc::new(AtomicBool::new(false));
    let stop2_flag = stop2.clone();

    let server = MockMast::start(move |idx, req| match idx {
        0 => {
            // Invalid managed config (contains inline users) + unknown usersUpdate kind + valid traffic ACK.
            let batch_id = req.body["trafficReports"][0]["batchId"]
                .as_str()
                .expect("expected traffic report")
                .to_owned();
            stop1_flag.store(true, Ordering::Release);
            MockResponse::json(serde_json::json!({
                "protocolVersion": 1,
                "trafficAcks": [{ "batchId": batch_id }],
                "configSync": {
                    "configRev": 2,
                    "config": {
                        "rules": ["MATCH,DIRECT"],
                        "inbounds": [{
                            "name": "vless",
                            "type": "vless",
                            "listen": "127.0.0.1:0",
                            "users": [{ "uuid": "550e8400-e29b-41d4-a716-446655440000" }]
                        }]
                    }
                },
                "usersUpdate": { "kind": "futureV2", "opaque": true }
            }))
        }
        _ => {
            stop2_flag.store(true, Ordering::Release);
            MockResponse::json(serde_json::json!({ "protocolVersion": 1 }))
        }
    })
    .await;

    save(
        &control_dir.join("state.json"),
        &State {
            version: STATE_VERSION,
            control_url: format!("{}/", server.url),
            users_rev: 4,
            window_start: 0,
            ..Default::default()
        },
    )
    .unwrap();

    tokio::time::timeout(
        Duration::from_secs(10),
        run_inner(
            &server.url,
            "tok_persist_err",
            &root,
            Duration::from_millis(20),
            Duration::from_secs(60),
            stop1,
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();

    // Restart agent: configError from rev 2 must still be reported on the first poll after restart,
    // and trafficReports must remain empty because trafficAcks succeeded despite unknown usersUpdate.kind.
    tokio::time::timeout(
        Duration::from_secs(10),
        run_inner(
            &server.url,
            "tok_persist_err",
            &root,
            Duration::from_millis(20),
            Duration::from_secs(60),
            stop2,
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();

    let requests = server.requests();
    assert!(requests.len() >= 2);
    assert_eq!(requests[1].body["trafficReports"], serde_json::json!([]));
    assert_eq!(requests[1].body["configError"]["configRev"], 2);
    assert!(
        requests[1].body["configError"]["message"]
            .as_str()
            .unwrap()
            .contains("Managed topology must not include user credentials")
    );

    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn http_token_rotation_preserves_state_and_detects_url_or_node_mismatch() {
    let root = temp_dir("cage-agent-token-rotation");
    let control_dir = root.join("control");
    fs::create_dir_all(&control_dir).unwrap();
    write_traffic_ledger(&root, &[("u1", 2048, 4096)]);

    let stop1 = Arc::new(AtomicBool::new(false));
    let stop1_flag = stop1.clone();
    let stop2 = Arc::new(AtomicBool::new(false));
    let stop2_flag = stop2.clone();

    let responses = Arc::new(Mutex::new(VecDeque::from([
        // Run 1, Poll 1 (old token): bind nodeId/config/users, intentionally omit trafficAcks so batch stays pending!
        MockResponse::json(serde_json::json!({
            "protocolVersion": 1,
            "nodeId": "node-alpha",
            "configSync": {
                "configRev": 1,
                "config": { "rules": ["MATCH,DIRECT"], "inbounds": [] }
            },
            "usersUpdate": { "kind": "sync", "usersRev": 1, "users": [] }
        })),
        // Run 2, Poll 1 (rotated token!) -> ACK will be synthesized dynamically below.
        MockResponse::json(serde_json::json!({ "protocolVersion": 1, "nodeId": "node-alpha" })),
        // Run 2, Poll 2 -> verify pending cleared, stop Run 2.
        MockResponse::json(serde_json::json!({ "protocolVersion": 1, "nodeId": "node-alpha" })),
        // Run 4, Poll 1 (mismatched nodeId from server!)
        MockResponse::json(serde_json::json!({ "protocolVersion": 1, "nodeId": "node-beta" })),
    ])));
    let queue = responses.clone();

    let server = MockMast::start(move |idx, req| {
        if idx == 0 {
            stop1_flag.store(true, Ordering::Release);
        } else if idx == 2 {
            stop2_flag.store(true, Ordering::Release);
        }
        let next = queue
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| MockResponse::json(serde_json::json!({ "protocolVersion": 1 })));
        if idx == 1 {
            let batch_id = req.body["trafficReports"][0]["batchId"]
                .as_str()
                .expect("pending traffic report must survive token rotation")
                .to_owned();
            return MockResponse::json(serde_json::json!({
                "protocolVersion": 1,
                "nodeId": "node-alpha",
                "trafficAcks": [{ "batchId": batch_id }]
            }));
        }
        next
    })
    .await;

    // Seed state so Run 1 immediately captures the pending batch.
    save(
        &control_dir.join("state.json"),
        &State {
            version: STATE_VERSION,
            control_url: format!("{}/", server.url),
            window_start: 0,
            ..Default::default()
        },
    )
    .unwrap();

    // Run 1: boot with initial token.
    tokio::time::timeout(
        Duration::from_secs(10),
        run_inner(
            &server.url,
            "tok_secret_old_123",
            &root,
            Duration::from_millis(20),
            Duration::from_secs(60),
            stop1,
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();

    // state.json must NOT contain the raw token and must bind controlUrl + nodeId.
    let raw_state = fs::read_to_string(root.join("control/state.json")).unwrap();
    assert!(!raw_state.contains("tok_secret_old_123"));
    let parsed_state: serde_json::Value = serde_json::from_str(&raw_state).unwrap();
    assert_eq!(parsed_state["version"], 1);
    assert_eq!(parsed_state["controlUrl"], format!("{}/", server.url));
    assert_eq!(parsed_state["nodeId"], "node-alpha");
    assert!(parsed_state.get("identity").is_none());
    let pending_batch_id = parsed_state["pending"]["batchId"]
        .as_str()
        .expect("unacked batch must remain in state.json")
        .to_owned();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(root.join("control")).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(root.join("control/state.json")).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    // Run 2: rotate CAGE_NODE_TOKEN on the same data directory and control URL.
    tokio::time::timeout(
        Duration::from_secs(10),
        run_inner(
            &server.url,
            "tok_secret_new_456",
            &root,
            Duration::from_millis(20),
            Duration::from_secs(60),
            stop2,
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap();

    let requests = server.requests();
    assert_eq!(requests[0].authorization.as_deref(), Some("Bearer tok_secret_old_123"));
    assert_eq!(requests[1].authorization.as_deref(), Some("Bearer tok_secret_new_456"));
    assert_eq!(requests[1].body["nodeId"], "node-alpha");
    assert_eq!(requests[1].body["configRev"], 1);
    assert_eq!(requests[1].body["usersRev"], 1);
    assert_eq!(requests[1].body["trafficReports"][0]["batchId"], pending_batch_id);
    // Poll after ACK has cleared pending report.
    assert_eq!(requests[2].body["trafficReports"], serde_json::json!([]));

    // Run 3: reusing the same data directory with a DIFFERENT control URL fails at startup.
    let err = run_inner(
        "http://127.0.0.1:1",
        "tok_secret_new_456",
        &root,
        Duration::from_millis(20),
        Duration::from_secs(60),
        Arc::new(AtomicBool::new(false)),
        false,
    )
    .await
    .unwrap_err();
    assert!(err.contains("control plane URL mismatch"), "{err}");

    // Run 4: same control URL, but server returns a DIFFERENT nodeId -> agent halts cleanly.
    let err = tokio::time::timeout(
        Duration::from_secs(10),
        run_inner(
            &server.url,
            "tok_other_node",
            &root,
            Duration::from_millis(20),
            Duration::from_secs(60),
            Arc::new(AtomicBool::new(false)),
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(err.contains("does not match local control cache"), "{err}");

    // Verify state.json was NOT overwritten with node-beta.
    let after_mismatch: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("control/state.json")).unwrap()).unwrap();
    assert_eq!(after_mismatch["nodeId"], "node-alpha");

    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn http_transport_rejects_redirect_oversized_response_and_unsupported_version() {
    tls::install_default_crypto_provider();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(POLL_TIMEOUT)
        .user_agent(format!("Cage-Agent/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .unwrap();

    let redirect_target = MockMast::start(|_, _| MockResponse::json(serde_json::json!({}))).await;
    let target_url = format!("{}/api/v1/agent/poll", redirect_target.url);
    let mast = MockMast::start(move |idx, _| match idx {
        0 => MockResponse {
            status: http::StatusCode::FOUND,
            headers: vec![(
                http::header::LOCATION,
                http::header::HeaderValue::from_str(&target_url).unwrap(),
            )],
            body: Bytes::new(),
        },
        1 => MockResponse::status(
            http::StatusCode::OK,
            vec![b' '; MAX_RESPONSE_BYTES + 1],
        ),
        2 => MockResponse::json(serde_json::json!({ "protocolVersion": 2 })),
        _ => MockResponse::status(http::StatusCode::UNAUTHORIZED, "unauthorized"),
    })
    .await;

    let endpoint = reqwest::Url::parse(&mast.url)
        .unwrap()
        .join("api/v1/agent/poll")
        .unwrap();
    let state = State::default();
    let payload = build_poll_request(&state, false, Node::new().telemetry.metrics(), None);

    // 1. Redirect must NOT be followed (protects Bearer token).
    let err = send_poll(&client, &endpoint, "tok_secret", &payload)
        .await
        .err()
        .unwrap();
    assert!(err.contains("302"), "{err}");
    assert!(redirect_target.requests().is_empty());

    // 2. Oversized > 16 MiB body must be rejected.
    let err = send_poll(&client, &endpoint, "tok_secret", &payload)
        .await
        .err()
        .unwrap();
    assert!(err.contains("too large"), "{err}");

    // 3. Unsupported protocolVersion must be rejected with clear error.
    let err = send_poll(&client, &endpoint, "tok_secret", &payload)
        .await
        .err()
        .unwrap();
    assert!(err.contains("Unsupported control plane protocol version: 2"), "{err}");

    // 4. Non-2xx status must surface status code without leaking token.
    let err = send_poll(&client, &endpoint, "tok_secret", &payload)
        .await
        .err()
        .unwrap();
    assert!(err.contains("401"), "{err}");
    assert!(!err.contains("tok_secret"));
}

#[tokio::test]
async fn agent_websocket_push_and_lost_ack_fall_back_to_http() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{
        WebSocketStream,
        tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let directory = temp_dir("cage-agent-ws");
    let control = directory.join("control");
    fs::create_dir_all(&control).unwrap();
    let path = control.join("state.json");
    let batch_id = "0123456789abcdef0123456789abcdef";
    save(
        &path,
        &State {
            version: STATE_VERSION,
            control_url: format!("{origin}/"),
            window_start: now(),
            pending: Some(Report {
                batch_id: batch_id.into(),
                window_start: 1,
                window_end: 2,
                usage: vec![],
            }),
            ..Default::default()
        },
    )
    .unwrap();

    let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let records = received.clone();
    let mast = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let records = records.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    move |mut req: http::Request<hyper::body::Incoming>| {
                        let records = records.clone();
                        async move {
                            assert_eq!(
                                req.headers()[http::header::AUTHORIZATION],
                                "Bearer ws-test"
                            );
                            if req.uri().path() == "/api/v1/agent/ws" {
                                assert_eq!(req.method(), http::Method::GET);
                                assert_eq!(
                                    req.headers()[http::header::SEC_WEBSOCKET_PROTOCOL],
                                    agent_ws::SUBPROTOCOL
                                );
                                let key = derive_accept_key(
                                    req.headers()[http::header::SEC_WEBSOCKET_KEY].as_bytes(),
                                );
                                let upgrade = hyper::upgrade::on(&mut req);
                                tokio::spawn(async move {
                                    let mut socket = WebSocketStream::from_raw_socket(
                                        TokioIo::new(upgrade.await.unwrap()),
                                        Role::Server,
                                        None,
                                    )
                                    .await;
                                    for i in 0..3 {
                                        let message = socket.next().await.unwrap().unwrap();
                                        let request: serde_json::Value =
                                            serde_json::from_str(message.to_text().unwrap())
                                                .unwrap();
                                        assert_eq!(request["type"], "agent.poll");
                                        assert_eq!(
                                            request["trafficReports"][0]["batchId"],
                                            batch_id
                                        );
                                        records.lock().unwrap().push(request.clone());
                                        match i {
                                            0 => {
                                                let reply = serde_json::json!({"type":"control.poll","protocolVersion":1,"nodeId":"ws-node"});
                                                socket
                                                    .send(Message::Text(reply.to_string().into()))
                                                    .await
                                                    .unwrap();
                                                // The next configured poll/report is tens of seconds away.
                                                // This unsolicited notification must trigger synchronization now.
                                                tokio::time::sleep(Duration::from_millis(50)).await;
                                                socket
                                                    .send(Message::Text(
                                                        r#"{"type":"control.changed"}"#.into(),
                                                    ))
                                                    .await
                                                    .unwrap();
                                            }
                                            1 => {
                                                let reply = serde_json::json!({"type":"control.poll","protocolVersion":1,"nodeId":"ws-node","usersUpdate":{"kind":"sync","usersRev":1,"users":[]}});
                                                socket
                                                    .send(Message::Text(reply.to_string().into()))
                                                    .await
                                                    .unwrap();
                                            }
                                            _ => {
                                                assert_eq!(request["ackUsersRev"], 1);
                                                // Pretend the batch has committed, but drop its ACK.
                                                socket.close(None).await.unwrap();
                                            }
                                        }
                                    }
                                });
                                let response = http::Response::builder()
                                    .status(101)
                                    .header(http::header::CONNECTION, "Upgrade")
                                    .header(http::header::UPGRADE, "websocket")
                                    .header(http::header::SEC_WEBSOCKET_ACCEPT, key)
                                    .header(
                                        http::header::SEC_WEBSOCKET_PROTOCOL,
                                        agent_ws::SUBPROTOCOL,
                                    )
                                    .body(FullBody::from_bytes(Bytes::new()))
                                    .unwrap();
                                return Ok::<_, std::convert::Infallible>(response);
                            }

                            assert_eq!(req.uri().path(), "/api/v1/agent/poll");
                            assert_eq!(req.method(), http::Method::POST);
                            let body = collect_body(req.into_body()).await;
                            let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            assert_eq!(request["trafficReports"][0]["batchId"], batch_id);
                            assert_eq!(request["ackUsersRev"], 1);
                            records.lock().unwrap().push(request);
                            let response = serde_json::json!({"protocolVersion":1,"nodeId":"ws-node","trafficAcks":[{"batchId":batch_id,"duplicate":true}]});
                            Ok(http::Response::new(FullBody::from_bytes(
                                response.to_string(),
                            )))
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let stop = Arc::new(AtomicBool::new(false));
    let run = run_inner(
        &origin,
        "ws-test",
        &directory,
        Duration::from_secs(30),
        Duration::from_secs(60),
        stop.clone(),
        false,
    );
    let verify = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let state: State = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                if state.users_rev == 1 && state.pending.is_none() {
                    assert_eq!(state.node_id.as_deref(), Some("ws-node"));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("push + fallback must not wait for the periodic poll");
        stop.store(true, Ordering::Release);
    };
    let (result, ()) =
        tokio::time::timeout(Duration::from_secs(7), async { tokio::join!(run, verify) })
            .await
            .unwrap();
    result.unwrap();
    let records = received.lock().unwrap();
    assert_eq!(records.len(), 4);
    assert!(records[..3].iter().all(|r| r["type"] == "agent.poll"));
    assert!(records[3].get("type").is_none());
    mast.abort();
    fs::remove_dir_all(directory).unwrap();
}
