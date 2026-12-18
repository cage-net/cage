use super::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn new_capture() -> (tempfile::TempDir, Arc<Capture>) {
    let dir = tempfile::tempdir().unwrap();
    let capture = Capture::open(dir.path(), "test".into()).unwrap();
    capture
        .request(Request::Generate {
            expected_version: 0,
        })
        .unwrap();
    (dir, capture)
}
fn settings(mode: Mode) -> Settings {
    Settings {
        enabled: true,
        mode,
        include: vec!["*.example.com".into()],
        exclude: vec!["private.example.com".into()],
    }
}

#[test]
fn independent_lists_and_versions() {
    let (_dir, capture) = new_capture();
    let mut include = settings(Mode::Include);
    include.validate().unwrap();
    assert!(include.matches("api.example.com"));
    assert!(!include.matches("example.com"));
    assert!(!include.matches("evil-example.com"));
    assert!(!include.matches("example.com.evil"));
    capture
        .request(Request::Configure {
            settings: include.clone(),
            expected_version: 1,
        })
        .unwrap();
    assert!(
        capture
            .request(Request::Configure {
                settings: include,
                expected_version: 1
            })
            .is_err()
    );
    let exclude = settings(Mode::Exclude);
    assert!(!exclude.matches("private.example.com"));
    assert!(exclude.matches("public.example.com"));
    capture
        .request(Request::Configure {
            settings: exclude,
            expected_version: 2,
        })
        .unwrap();
    let status = capture.request(Request::Status {}).unwrap();
    assert_eq!(status["settings"]["include"][0], "*.example.com");
    assert_eq!(status["settings"]["exclude"][0], "private.example.com");
    assert!(
        capture
            .request(Request::Rebuild {
                expected_version: 3
            })
            .is_err()
    );
}
#[test]
fn certificate_persistence_rotation_and_permissions() {
    let (dir, capture) = new_capture();
    let original =
        capture.request(Request::Status {}).unwrap()["certificate"]["fingerprint"].clone();
    let export = capture
        .request(Request::ExportCertificate { der: false })
        .unwrap();
    assert!(
        export["content"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    assert!(!export.to_string().contains("PRIVATE KEY"));
    let reloaded = Capture::open(dir.path(), "test".into()).unwrap();
    assert_eq!(
        reloaded.request(Request::Status {}).unwrap()["certificate"]["fingerprint"],
        original
    );
    capture
        .request(Request::Rebuild {
            expected_version: 1,
        })
        .unwrap();
    assert_ne!(
        capture.request(Request::Status {}).unwrap()["certificate"]["fingerprint"],
        original
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.path().join("tls-capture/authority.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    capture
        .request(Request::RemoveCertificate {
            expected_version: 2,
        })
        .unwrap();
    assert!(capture.request(Request::Status {}).unwrap()["certificate"].is_null());
}
#[tokio::test]
async fn bypass_replays_bytes_and_preserves_half_close() {
    let (_dir, capture) = new_capture();
    let (upstream, mut target) = tokio::io::duplex(32);
    let mut proxy = proxy::wrap(
        capture,
        Box::new(upstream),
        7,
        443,
        settings(Mode::Include),
        0,
    );
    let server = tokio::spawn(async move {
        let mut bytes = Vec::new();
        target.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"plain text");
        target.write_all(b"reply").await.unwrap();
        target.shutdown().await.unwrap();
    });
    proxy.write_all(b"plain text").await.unwrap();
    proxy.shutdown().await.unwrap();
    let mut received = Vec::new();
    proxy.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"reply");
    server.await.unwrap();
}

async fn http_roundtrip(
    h2: bool,
    client_h2: bool,
    trust_upstream: bool,
) -> (tempfile::TempDir, Arc<Capture>) {
    let (dir, capture) = new_capture();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let alpn = if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    };
    let server = tls::server_config(
        generated.cert.pem().as_bytes(),
        generated.signing_key.serialize_pem().as_bytes(),
        std::slice::from_ref(&alpn),
        false,
        false,
    )
    .unwrap();
    let (upstream, target) = tokio::io::duplex(4096);
    let target_task = tokio::spawn(async move {
        let Ok(target) = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(target)
            .await
        else {
            return;
        };
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let barrier = barrier.clone();
                async move {
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(bytes.len(), BODY_LIMIT + 129);
                    if h2 && client_h2 {
                        barrier.wait().await;
                    }
                    let mut response =
                        hyper::Response::new(Full::new(Bytes::from(vec![b'z'; BODY_LIMIT + 333])));
                    response
                        .headers_mut()
                        .append("set-cookie", "a=1".parse().unwrap());
                    response
                        .headers_mut()
                        .append("set-cookie", "b=2".parse().unwrap());
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(target), service)
            .await;
    });
    let (client, accepted) = tokio::io::duplex(4096);
    let mut upstream_config =
        tls::client_config(std::slice::from_ref(&alpn), false, false).unwrap();
    if trust_upstream {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(generated.cert.der().clone()).unwrap();
        upstream_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        upstream_config.alpn_protocols = vec![alpn.clone()];
    }
    let owner = capture.clone();
    let proxy_task = tokio::spawn(async move {
        proxy::intercept_with_config(
            owner,
            accepted,
            Box::new(upstream),
            Vec::new(),
            ConnectionContext {
                connection_id: 42,
                port: 443,
                host: "localhost".into(),
            },
            upstream_config,
        )
        .await
    });
    let root = capture
        .request(Request::ExportCertificate { der: false })
        .unwrap();
    let root = rustls::pki_types::CertificateDer::from_pem_slice(
        root["content"].as_str().unwrap().as_bytes(),
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let mut client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_config.alpn_protocols = vec![if client_h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    let result = tokio_rustls::TlsConnector::from(Arc::new(client_config))
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            client,
        )
        .await;
    if !trust_upstream {
        assert!(result.is_err());
        assert!(proxy_task.await.unwrap().is_err());
        target_task.abort();
        return (dir, capture);
    }
    let client = result.unwrap();
    let request = hyper::Request::builder()
        .method("POST")
        .uri(if client_h2 {
            "https://localhost/upload?x=1"
        } else {
            "/upload?x=1"
        })
        .header("host", "localhost")
        .body(Full::new(Bytes::from(vec![b'x'; BODY_LIMIT + 129])))
        .unwrap();
    let bytes = if client_h2 {
        let (mut sender, driver) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = driver.await;
        });
        if !h2 {
            sender
                .send_request(request)
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        } else {
            let second = hyper::Request::builder()
                .method("POST")
                .uri("https://localhost/parallel")
                .body(Full::new(Bytes::from(vec![b'x'; BODY_LIMIT + 129])))
                .unwrap();
            let mut other = sender.clone();
            let (first, second) =
                tokio::join!(sender.send_request(request), other.send_request(second));
            let (first, second) = tokio::join!(
                first.unwrap().into_body().collect(),
                second.unwrap().into_body().collect()
            );
            assert_eq!(second.unwrap().to_bytes().len(), BODY_LIMIT + 333);
            first.unwrap().to_bytes()
        }
    } else {
        let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = driver.await;
        });
        sender
            .send_request(request)
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
    };
    assert_eq!(bytes.len(), BODY_LIMIT + 333);
    assert!(bytes.iter().all(|b| *b == b'z'));
    // Body EOF publishes before forwarding EOF to the client.
    let state = capture.state.lock().unwrap();
    assert_eq!(state.records.len(), if h2 && client_h2 { 2 } else { 1 });
    let record = state.records.front().unwrap();
    assert_eq!(record.status, Some(200));
    assert_eq!(record.request.body_bytes, (BODY_LIMIT + 129) as u64);
    assert_eq!(record.response.body_bytes, (BODY_LIMIT + 333) as u64);
    assert!(record.request.truncated && record.response.truncated);
    assert!(record.request.complete && record.response.complete);
    assert_eq!(
        STANDARD.decode(&record.response.body_base64).unwrap().len(),
        BODY_LIMIT
    );
    assert_eq!(
        record
            .response
            .headers
            .iter()
            .filter(|(k, _)| k == "set-cookie")
            .count(),
        2
    );
    drop(state);
    proxy_task.abort();
    target_task.abort();
    (dir, capture)
}
#[tokio::test]
async fn http1_streaming_capture_save_reload_and_export() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let (dir, capture) = http_roundtrip(false, false, true).await;
        let id = capture
            .state
            .lock()
            .unwrap()
            .records
            .front()
            .unwrap()
            .id
            .clone();
        capture.request(Request::Save { id: id.clone() }).unwrap();
        let export = capture
            .request(Request::Export {
                id: id.clone(),
                format: "har".into(),
            })
            .unwrap();
        let har: serde_json::Value =
            serde_json::from_str(export["content"].as_str().unwrap()).unwrap();
        assert_eq!(har["log"]["entries"][0]["request"]["method"], "POST");
        let reloaded = Capture::open(dir.path(), "test".into()).unwrap();
        assert_eq!(
            reloaded.request(Request::Read { id }).unwrap()["saved"],
            true
        );
        reloaded.request(Request::Clear {}).unwrap();
        assert_eq!(
            reloaded.request(Request::List {}).unwrap(),
            serde_json::json!([])
        );
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn http2_streaming_capture() {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        http_roundtrip(true, true, true),
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn untrusted_upstream_is_rejected_before_client_certificate() {
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        http_roundtrip(false, false, false),
    )
    .await
    .unwrap();
}

#[test]
fn compressed_preview_is_bounded_and_preserves_raw_export() {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&vec![b'a'; BODY_LIMIT * 8]).unwrap();
    let bytes = encoder.finish().unwrap();
    let message = Message {
        headers: vec![("content-encoding".into(), "gzip".into())],
        body_base64: STANDARD.encode(&bytes),
        body_bytes: bytes.len() as u64,
        complete: true,
        ..Message::default()
    };
    let record = Record {
        id: "compressed".into(),
        connection_id: 1,
        instance_id: "test".into(),
        started_at: 0,
        host: "localhost".into(),
        port: 443,
        method: "GET".into(),
        path: "/".into(),
        protocol: "HTTP/1.1".into(),
        status: Some(200),
        request: Message::default(),
        response: message,
        error: None,
        saved: false,
        tunnel: None,
    };
    let detail = representation::detail(&record).unwrap();
    assert_eq!(
        detail["response"]["preview"].as_str().unwrap().len(),
        BODY_LIMIT
    );
    assert!(detail["response"]["previewNote"].is_string());
    assert_eq!(
        STANDARD
            .decode(detail["response"]["bodyBase64"].as_str().unwrap())
            .unwrap(),
        bytes
    );
}
#[test]
fn switch_and_lists_survive_restart_but_records_require_save() {
    let (dir, capture) = new_capture();
    capture
        .request(Request::Configure {
            settings: settings(Mode::Exclude),
            expected_version: 1,
        })
        .unwrap();
    let reloaded = Capture::open(dir.path(), "test".into()).unwrap();
    let status = reloaded.request(Request::Status {}).unwrap();
    assert!(
        reloaded
            .request(Request::Configure {
                settings: settings(Mode::Include),
                expected_version: 2
            })
            .is_err()
    );
    assert_eq!(status["settings"]["enabled"], true);
    assert_eq!(status["settings"]["mode"], "exclude");
    assert_eq!(
        reloaded.request(Request::List {}).unwrap(),
        serde_json::json!([])
    );
}
#[test]
fn list_keeps_only_content_type_from_headers() {
    let (_dir, capture) = new_capture();
    let message = Message {
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("authorization".into(), "Bearer secret".into()),
        ],
        body_base64: "e30=".into(),
        ..Message::default()
    };
    capture.insert(Record {
        id: "1".into(),
        connection_id: 1,
        instance_id: "test".into(),
        started_at: 0,
        host: "example.com".into(),
        port: 443,
        method: "GET".into(),
        path: "/".into(),
        protocol: "HTTP/2".into(),
        status: Some(200),
        request: message.clone(),
        response: message,
        error: None,
        saved: false,
        tunnel: None,
    });
    let rows = capture.request(Request::List {}).unwrap();
    for side in ["request", "response"] {
        assert_eq!(
            rows[0][side]["headers"],
            serde_json::json!([["Content-Type", "application/json"]])
        );
        assert_eq!(rows[0][side]["bodyBase64"], "");
    }
}
#[tokio::test]
async fn dropping_wrapper_releases_owned_upstream() {
    let (_dir, capture) = new_capture();
    let (upstream, mut target) = tokio::io::duplex(32);
    let proxy = proxy::wrap(
        capture,
        Box::new(upstream),
        1,
        443,
        settings(Mode::Include),
        0,
    );
    drop(proxy);
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        assert_eq!(
            target.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disabling_interrupts_a_pending_handshake_and_releases_the_permit() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (_dir, capture) = new_capture();
        let settings = Settings {
            enabled: true,
            mode: Mode::Include,
            include: vec!["localhost".into()],
            exclude: vec![],
        };
        capture
            .request(Request::Configure {
                settings: settings.clone(),
                expected_version: 1,
            })
            .unwrap();
        let (upstream, mut target) = tokio::io::duplex(4096);
        let stream = proxy::wrap(capture.clone(), Box::new(upstream), 1, 443, settings, 2);
        let config = tls::client_config(&[b"http/1.1".to_vec()], false, false).unwrap();
        let client = tokio::spawn(async move {
            tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    stream,
                )
                .await
        });
        // Upstream ClientHello was sent, confirming SNI match, connection permit acquisition, and task startup.
        assert_eq!(target.read_u8().await.unwrap(), 22);
        assert_eq!(capture.permits.available_permits(), 31);
        capture.stop();
        assert!(client.await.unwrap().is_err());
        assert_eq!(capture.permits.available_permits(), 32);
        let rows = capture.request(Request::List {}).unwrap();
        assert!(rows[0]["error"].as_str().unwrap().contains("disabled"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_versions_negotiate_independently_on_both_legs() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        http_roundtrip(true, false, true).await;
        http_roundtrip(false, true, true).await;
    })
    .await
    .unwrap();
}

#[test]
fn text_preview_preserves_utf8_prefix_when_capture_cuts_a_character() {
    let text = "€".repeat(BODY_LIMIT);
    let record = Record {
        id: "utf8".into(),
        connection_id: 1,
        instance_id: "test".into(),
        started_at: 0,
        host: "localhost".into(),
        port: 443,
        method: "POST".into(),
        path: "/".into(),
        protocol: "HTTP/1.1".into(),
        status: None,
        request: Message {
            body_base64: STANDARD.encode(&text.as_bytes()[..BODY_LIMIT]),
            body_bytes: text.len() as u64,
            truncated: true,
            ..Message::default()
        },
        response: Message::default(),
        error: None,
        saved: false,
        tunnel: None,
    };
    let detail = representation::detail(&record).unwrap();
    let preview = detail["request"]["preview"].as_str().unwrap();
    assert_eq!(preview, "€".repeat(BODY_LIMIT / 3));
    assert!(detail["request"]["previewNote"].is_string());
}
