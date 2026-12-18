use super::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_rustls::{client::TlsStream as ClientTls, server::TlsStream as ServerTls};

struct Harness {
    _directory: tempfile::TempDir,
    capture: Arc<Capture>,
    client: ClientTls<DuplexStream>,
    target: ServerTls<DuplexStream>,
    proxy: tokio::task::JoinHandle<Result<(), proxy::Error>>,
}
async fn harness(client_h2: bool, target_h2: bool) -> Harness {
    harness_offering(
        vec![if client_h2 {
            b"h2".to_vec()
        } else {
            b"http/1.1".to_vec()
        }],
        target_h2,
    )
    .await
}
async fn harness_offering(client_alpn: Vec<Vec<u8>>, target_h2: bool) -> Harness {
    let client_h2 = client_alpn.iter().any(|protocol| protocol == b"h2");
    let expected_h2 =
        client_h2 && (target_h2 || !client_alpn.iter().any(|protocol| protocol == b"http/1.1"));
    let directory = tempfile::tempdir().unwrap();
    let capture = Capture::open(directory.path(), "tunnel-test".into()).unwrap();
    capture
        .request(Request::Generate {
            expected_version: 0,
        })
        .unwrap();
    capture
        .request(Request::Configure {
            settings: Settings {
                enabled: true,
                mode: Mode::Include,
                include: vec!["localhost".into()],
                exclude: vec![],
            },
            expected_version: 1,
        })
        .unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let protocols = if target_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let server = tls::server_config(
        generated.cert.pem().as_bytes(),
        generated.signing_key.serialize_pem().as_bytes(),
        &protocols,
        false,
        false,
    )
    .unwrap();
    let (upstream, target) = tokio::io::duplex(4096);
    let accepting = tokio::spawn(async move {
        tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(target)
            .await
            .unwrap()
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(generated.cert.der().clone()).unwrap();
    let mut upstream_config = trusted(roots);
    upstream_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let (client, accepted) = tokio::io::duplex(4096);
    let owner = capture.clone();
    let proxy = tokio::spawn(async move {
        let mut changed = owner.changed.subscribe();
        tokio::select! {
            result=proxy::intercept_with_config(owner.clone(),accepted,Box::new(upstream),Vec::new(),ConnectionContext {connection_id:42,port:443,host:"localhost".into()},upstream_config)=>result,
            _=changed.changed()=>Err(io::Error::other("decryption settings updated").into()),
        }
    });
    let pem = capture
        .request(Request::ExportCertificate { der: false })
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pem["content"].as_str().unwrap().as_bytes()).unwrap())
        .unwrap();
    let mut config = trusted(roots);
    config.alpn_protocols = client_alpn;
    let client = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), client)
        .await
        .unwrap();
    let target = accepting.await.unwrap();
    assert_eq!(
        client.get_ref().1.alpn_protocol(),
        Some(if expected_h2 {
            &b"h2"[..]
        } else {
            &b"http/1.1"[..]
        })
    );
    if !client_h2 {
        assert_eq!(target.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    }
    Harness {
        _directory: directory,
        capture,
        client,
        target,
        proxy,
    }
}
fn trusted(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}
async fn head(io: &mut (impl AsyncRead + Unpin)) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(io.read_u8().await.unwrap());
        assert!(bytes.len() < 64 * 1024);
    }
    String::from_utf8(bytes).unwrap()
}
async fn expect(io: &mut (impl AsyncRead + Unpin), expected: &[u8]) {
    let mut bytes = vec![0; expected.len()];
    io.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, expected);
}
fn websocket_request() -> &'static [u8] {
    b"GET /chat?room=1 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: chat\r\n\r\n"
}
const WS_RESPONSE:&[u8]=b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: chat\r\n\r\n";

fn ws_frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut frame = vec![0x80 | opcode];
    let mask = if masked { 0x80 } else { 0 };
    match payload.len() {
        0..=125 => frame.push(mask | payload.len() as u8),
        126..=65535 => {
            frame.push(mask | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        _ => {
            frame.push(mask | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    let key = [1, 2, 3, 4];
    if masked {
        frame.extend_from_slice(&key);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ key[index % 4]),
        );
    } else {
        frame.extend_from_slice(payload);
    }
    frame
}
#[tokio::test]
async fn websocket_preserves_prefetched_frames_large_binary_data_and_half_close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let Harness {
            mut client,
            mut target,
            capture,
            proxy,
            _directory,
        } = harness(false, true).await;
        let frame = b"\x81\x82\x01\x02\x03\x04ni";
        let payload = vec![0xa5; BODY_LIMIT * 2 + 17];
        let large = ws_frame(2, &payload, true);
        let echoed = large.clone();
        let reply = ws_frame(2, &payload, false);
        let returned = reply.clone();
        let close = ws_frame(8, &[], true);
        let expected_close = close.clone();
        let target_task = tokio::spawn(async move {
            let request = head(&mut target).await;
            assert!(request.starts_with("GET /chat?room=1 HTTP/1.1"));
            assert!(request.to_ascii_lowercase().contains("upgrade: websocket"));
            assert!(request.contains("sec-websocket-protocol: chat"));
            let mut first = WS_RESPONSE.to_vec();
            first.extend_from_slice(b"\x81\x02hi");
            target.write_all(&first).await.unwrap();
            expect(&mut target, frame).await;
            expect(&mut target, &echoed).await;
            target.write_all(&returned).await.unwrap();
            target.flush().await.unwrap();
            expect(&mut target, &expected_close).await;
            let mut tail = Vec::new();
            target.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            target.write_all(b"\x88\x00").await.unwrap();
            target.shutdown().await.unwrap();
        });
        let mut initial = websocket_request().to_vec();
        initial.extend_from_slice(frame);
        client.write_all(&initial).await.unwrap();
        let response = head(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 101"));
        assert!(response.contains("sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        expect(&mut client, b"\x81\x02hi").await;
        client.write_all(&large).await.unwrap();
        client.flush().await.unwrap();
        expect(&mut client, &reply).await;
        client.write_all(&close).await.unwrap();
        client.shutdown().await.unwrap();
        expect(&mut client, b"\x88\x00").await;
        let mut end = Vec::new();
        client.read_to_end(&mut end).await.unwrap();
        assert!(end.is_empty());
        target_task.await.unwrap();
        proxy.await.unwrap().unwrap();
        let records = capture.request(Request::List {}).unwrap();
        let id = records[0]["id"].as_str().unwrap().to_owned();
        let record = capture.request(Request::Read { id: id.clone() }).unwrap();
        assert_eq!(record["status"], 101);
        assert_eq!(record["tunnel"]["kind"], "websocket");
        assert_eq!(record["tunnel"]["state"], "closed");
        assert_eq!(
            record["tunnel"]["uploadBytes"],
            (frame.len() + large.len() + close.len()) as u64
        );
        assert_eq!(record["tunnel"]["downloadBytes"], (reply.len() + 6) as u64);
        assert_eq!(record["response"]["bodyBytes"], 0);
        assert_eq!(record["request"]["bodyBytes"], 0);
        assert_eq!(record["response"]["bodyBase64"], "");
        assert!(records[0]["tunnel"].get("messages").is_none());
        assert_eq!(records[0]["tunnel"]["messageCount"], 6);
        let messages = record["tunnel"]["messages"].as_array().unwrap();
        let sent = |upload: bool| {
            messages
                .iter()
                .filter(|message| message["upload"] == upload)
                .map(|message| {
                    (
                        message["kind"].as_str().unwrap(),
                        message["bytes"].as_u64().unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let large_size = payload.len() as u64;
        assert_eq!(
            sent(true),
            [("text", 2), ("binary", large_size), ("close", 0)]
        );
        assert_eq!(
            sent(false),
            [("text", 2), ("binary", large_size), ("close", 0)]
        );
        let texts: Vec<_> = messages
            .iter()
            .filter(|message| message["kind"] == "text")
            .map(|message| (message["upload"].as_bool().unwrap(), &message["text"]))
            .collect();
        assert!(texts.contains(&(true, &serde_json::json!("ok"))));
        assert!(texts.contains(&(false, &serde_json::json!("hi"))));
        capture.request(Request::Save { id: id.clone() }).unwrap();
        let exported = capture
            .request(Request::Export {
                id: id.clone(),
                format: "har".into(),
            })
            .unwrap();
        let har: serde_json::Value =
            serde_json::from_str(exported["content"].as_str().unwrap()).unwrap();
        assert_eq!(har["log"]["entries"][0]["_tunnel"]["state"], "closed");
        let entry = &har["log"]["entries"][0];
        assert!(entry["_tunnel"].get("messages").is_none());
        assert_eq!(entry["_webSocketMessages"].as_array().unwrap().len(), 6);
        let reopened = Capture::open(_directory.path(), "restarted".into()).unwrap();
        assert_eq!(
            reopened.request(Request::Read { id }).unwrap()["tunnel"]["state"],
            "closed"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_preserves_authority_authentication_prefetch_and_any_h1_success_status() {
    tokio::time::timeout(Duration::from_secs(5),async {
        let Harness {mut client,mut target,capture,proxy,..}=harness(false,false).await;
        let target_task=tokio::spawn(async move {
            let request=head(&mut target).await;assert!(request.starts_with("CONNECT [::1]:9443 HTTP/1.1"));assert!(request.contains("proxy-authorization: Basic dGVzdDp0ZXN0"));
            target.write_all(b"HTTP/1.1 201 Created\r\n\r\n\x00server-first").await.unwrap();
            expect(&mut target,b"\x00client-first").await;target.shutdown().await.unwrap();
            let mut rest=Vec::new();target.read_to_end(&mut rest).await.unwrap();assert_eq!(rest,b"after-server-fin");
        });
        client.write_all(b"CONNECT [::1]:9443 HTTP/1.1\r\nHost: [::1]:9443\r\nProxy-Authorization: Basic dGVzdDp0ZXN0\r\n\r\n\x00client-first").await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 201"));let mut data=Vec::new();client.read_to_end(&mut data).await.unwrap();assert_eq!(data,b"\x00server-first");client.write_all(b"after-server-fin").await.unwrap();client.shutdown().await.unwrap();
        target_task.await.unwrap();proxy.await.unwrap().unwrap();let record=capture.request(Request::List {}).unwrap()[0].clone();assert_eq!(record["path"],"[::1]:9443");assert_eq!(record["host"],"localhost");assert_eq!(record["tunnel"]["target"],"[::1]:9443");assert_eq!(record["tunnel"]["state"],"closed");
    }).await.unwrap();
}

#[tokio::test]
async fn failed_connect_remains_http_and_preserves_proxy_challenges() {
    tokio::time::timeout(Duration::from_secs(5),async {
        let Harness {mut client,mut target,capture,proxy,..}=harness(false,false).await;
        let target_task=tokio::spawn(async move {
            assert!(head(&mut target).await.starts_with("CONNECT target.test:443"));
            target.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 7\r\n\r\ndenied!").await.unwrap();
            assert!(head(&mut target).await.starts_with("GET /normal HTTP/1.1"));target.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();target.shutdown().await.unwrap();
        });
        client.write_all(b"CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n").await.unwrap();let response=head(&mut client).await;assert!(response.starts_with("HTTP/1.1 407"));assert!(response.contains("proxy-authenticate: Basic realm=\"proxy\""));expect(&mut client,b"denied!").await;
        client.write_all(b"GET /normal HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));expect(&mut client,b"ok").await;target_task.await.unwrap();proxy.await.unwrap().unwrap();
        let records=capture.request(Request::List {}).unwrap();assert_eq!(records.as_array().unwrap().len(),2);assert!(records.as_array().unwrap().iter().all(|record|record.get("tunnel").is_none()));
    }).await.unwrap();
}

#[tokio::test]
async fn closing_capture_interrupts_websocket_and_releases_both_streams() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let Harness {
            mut client,
            mut target,
            capture,
            proxy,
            _directory,
        } = harness(false, false).await;
        let (ready, started) = tokio::sync::oneshot::channel();
        let target_task = tokio::spawn(async move {
            head(&mut target).await;
            target.write_all(WS_RESPONSE).await.unwrap();
            target.flush().await.unwrap();
            ready.send(()).unwrap();
            let mut bytes = Vec::new();
            let _ = target.read_to_end(&mut bytes).await;
        });
        client.write_all(websocket_request()).await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 101"));
        started.await.unwrap();
        let rows = capture.request(Request::List {}).unwrap();
        let id = rows[0]["id"].as_str().unwrap().to_owned();
        capture.request(Request::Save { id: id.clone() }).unwrap();
        capture.stop();
        assert!(proxy.await.unwrap().is_err());
        target_task.await.unwrap();
        let mut bytes = Vec::new();
        let _ = client.read_to_end(&mut bytes).await;
        let records = capture.request(Request::List {}).unwrap();
        assert_eq!(records[0]["tunnel"]["state"], "interrupted");
        assert!(records[0]["error"].is_string());
        let reopened = Capture::open(_directory.path(), "restarted".into()).unwrap();
        let saved = reopened.request(Request::Read { id }).unwrap();
        assert_eq!(saved["tunnel"]["state"], "interrupted");
        assert!(saved["error"].as_str().unwrap().contains("background service restarted"));
    })
    .await
    .unwrap();
}

async fn h2_connect(target_h2: bool) {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let Harness {
        client,
        target,
        capture,
        proxy,
        ..
    } = harness(true, target_h2).await;
    let (done, mut completed) = tokio::sync::mpsc::channel(1);
    let target_task = tokio::spawn(async move {
        let service = hyper::service::service_fn(
            move |mut request: hyper::Request<hyper::body::Incoming>| {
                let done = done.clone();
                async move {
                    if request.method() == hyper::Method::CONNECT {
                        assert_eq!(
                            request.uri().authority().unwrap().as_str(),
                            "target.test:9443"
                        );
                        assert!(request.uri().scheme().is_none());
                        let upgrade = hyper::upgrade::on(&mut request);
                        tokio::spawn(async move {
                            let mut io = TokioIo::new(upgrade.await.unwrap());
                            io.write_all(b"ready").await.unwrap();
                            expect(&mut io, b"binary\x00payload").await;
                            let mut rest = Vec::new();
                            io.read_to_end(&mut rest).await.unwrap();
                            assert!(rest.is_empty());
                            io.write_all(b"reply").await.unwrap();
                            io.shutdown().await.unwrap();
                            done.send(()).await.unwrap();
                        });
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::new(),
                        )))
                    } else {
                        assert_eq!(request.uri().path(), "/parallel");
                        Ok(hyper::Response::new(Full::new(Bytes::from_static(
                            b"normal",
                        ))))
                    }
                }
            },
        );
        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
            .serve_connection_with_upgrades(TokioIo::new(target), service)
            .await;
    });
    let (mut sender, driver) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
            .await
            .unwrap();
    let driver = tokio::spawn(driver);
    let request = hyper::Request::builder()
        .method("CONNECT")
        .uri("target.test:9443")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let mut tunnel = TokioIo::new(hyper::upgrade::on(&mut response).await.unwrap());
    expect(&mut tunnel, b"ready").await;
    let request = hyper::Request::builder()
        .uri("https://localhost/parallel")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "normal"
    );
    tunnel.write_all(b"binary\x00payload").await.unwrap();
    tunnel.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    tunnel.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"reply");
    completed.recv().await.unwrap();
    drop(tunnel);
    loop {
        let rows = capture.request(Request::List {}).unwrap();
        if rows
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["tunnel"]["state"] == "closed")
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    proxy.abort();
    let _ = proxy.await;
    drop(sender);
    let _ = driver.await;
    target_task.await.unwrap();
    let rows = capture.request(Request::List {}).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2);
    let record = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["method"] == "CONNECT")
        .unwrap();
    assert_eq!(record["tunnel"]["state"], "closed");
    assert_eq!(record["tunnel"]["uploadBytes"], 14);
    assert_eq!(record["tunnel"]["downloadBytes"], 10);
}
#[tokio::test]
async fn http2_connect_is_stream_scoped_and_keeps_other_requests_alive() {
    tokio::time::timeout(Duration::from_secs(8), h2_connect(true))
        .await
        .unwrap();
}
#[tokio::test]
async fn cross_protocol_connect_is_rejected_without_breaking_other_http2_streams() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    tokio::time::timeout(Duration::from_secs(5), async {
        let Harness {
            client,
            mut target,
            capture,
            proxy,
            ..
        } = harness(true, false).await;
        let target_task = tokio::spawn(async move {
            assert!(head(&mut target).await.starts_with("GET /normal HTTP/1.1"));
            target
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let (mut sender, driver) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                .await
                .unwrap();
        let driver = tokio::spawn(async move {
            let _ = driver.await;
        });
        let request = hyper::Request::builder()
            .method("CONNECT")
            .uri("target.test:443")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(sender.send_request(request).await.unwrap().status(), 501);
        let request = hyper::Request::builder()
            .uri("https://localhost/normal")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "ok"
        );
        assert_eq!(
            capture
                .request(Request::List {})
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            2
        );
        proxy.abort();
        let _ = proxy.await;
        driver.abort();
        target_task.await.unwrap();
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn rejected_upgrade_and_invalid_connect_leave_http_connection_usable() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let Harness {
            mut client,
            mut target,
            capture,
            proxy,
            ..
        } = harness(false, false).await;
        let target_task = tokio::spawn(async move {
            assert!(head(&mut target).await.starts_with("GET /normal HTTP/1.1"));
            target
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            target.shutdown().await.unwrap();
        });
        client
            .write_all(
                b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
            )
            .await
            .unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 501"));
        client
            .write_all(b"CONNECT missing-port HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 400"));
        client
            .write_all(b"GET /normal HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
        expect(&mut client, b"ok").await;
        target_task.await.unwrap();
        proxy.await.unwrap().unwrap();
        assert_eq!(
            capture
                .request(Request::List {})
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            3
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shared_http1_alpn_preserves_upgrade_when_client_offers_both_versions() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let Harness {
            mut client,
            mut target,
            capture,
            proxy,
            ..
        } = harness_offering(vec![b"h2".to_vec(), b"http/1.1".to_vec()], false).await;
        let target_task = tokio::spawn(async move {
            head(&mut target).await;
            let mut response = WS_RESPONSE.to_vec();
            response.extend_from_slice(b"\x88\x00");
            target.write_all(&response).await.unwrap();
            target.shutdown().await.unwrap();
            let mut end = Vec::new();
            target.read_to_end(&mut end).await.unwrap();
        });
        client.write_all(websocket_request()).await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 101"));
        expect(&mut client, b"\x88\x00").await;
        client.shutdown().await.unwrap();
        target_task.await.unwrap();
        proxy.await.unwrap().unwrap();
        assert_eq!(
            capture.request(Request::List {}).unwrap()[0]["protocol"],
            "HTTP/1.1"
        );
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn denied_websocket_remains_http_with_response_body_and_keep_alive() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let Harness {
            mut client,
            mut target,
            capture,
            proxy,
            ..
        } = harness(false, false).await;
        let target_task = tokio::spawn(async move {
            head(&mut target).await;
            target
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")
                .await
                .unwrap();
            assert!(head(&mut target).await.starts_with("GET /normal"));
            target
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            target.shutdown().await.unwrap();
        });
        client.write_all(websocket_request()).await.unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 403"));
        expect(&mut client, b"denied").await;
        client
            .write_all(b"GET /normal HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(head(&mut client).await.starts_with("HTTP/1.1 200"));
        expect(&mut client, b"ok").await;
        target_task.await.unwrap();
        proxy.await.unwrap().unwrap();
        let rows = capture.request(Request::List {}).unwrap();
        let denied = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["status"] == 403)
            .unwrap();
        assert!(denied.get("tunnel").is_none());
        assert_eq!(denied["response"]["bodyBytes"], 6);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn parser_rejects_http2_when_alpn_negotiated_http1() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let Harness {
            mut client,
            mut target,
            capture,
            proxy,
            ..
        } = harness(false, false).await;
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        client.flush().await.unwrap();
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response).await;
        assert!(proxy.await.unwrap().is_err());
        let mut forwarded = Vec::new();
        let _ = target.read_to_end(&mut forwarded).await;
        assert!(forwarded.is_empty());
        assert_eq!(
            capture.request(Request::List {}).unwrap(),
            serde_json::json!([])
        );
    })
    .await
    .unwrap();
}
