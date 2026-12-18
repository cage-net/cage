//! End-to-end integration tests for `ingress`: connection-level (SNI / ALPN / ECH), HTTP/1.1 & HTTP/2 request-level, multi-upstream reverse proxy, and `adaptive` combinations.
use super::*;
use bytes::Bytes;
use rustls::pki_types::ServerName;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TestEmptyBody;
impl http_body::Body for TestEmptyBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        std::task::Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(0)
    }
}

const CABLE_PSK: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Clone, Debug)]
struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn insecure_tls_client(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

fn free_addr() -> SocketAddr {
    // The shared listener needs the same port for TCP and QUIC.
    for _ in 0..32 {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        match std::net::UdpSocket::bind(addr) {
            Ok(_) => return addr,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("cannot bind UDP on {addr}: {error}"),
        }
    }
    panic!("no local port available for both TCP and UDP");
}

struct WildcardCertFiles(PathBuf);
impl WildcardCertFiles {
    fn new(sans: Vec<String>) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cage-ingress-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let cert = rcgen::generate_simple_self_signed(sans).unwrap();
        std::fs::write(root.join("cert.pem"), cert.cert.pem()).unwrap();
        std::fs::write(root.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
        Self(root)
    }

    fn tls(&self) -> serde_json::Value {
        serde_json::json!({"cert":{"type":"file","certificate":self.0.join("cert.pem"),"privateKey":self.0.join("key.pem")}})
    }
}
impl Drop for WildcardCertFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Starts a minimal HTTP/1.1 backend supporting both regular requests and WebSocket Upgrade echo.
async fn start_mock_http_backend(label: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    total += n;
                    if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let head_end = pos + 4;
                        let req = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                        let first_line = req.lines().next().unwrap_or("");
                        let host = req
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                            .map(|l| l.split_once(':').map(|(_, v)| v.trim()).unwrap_or(""))
                            .unwrap_or("missing");
                        let xfp = req
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("x-forwarded-proto:"))
                            .map(|l| l.split_once(':').map(|(_, v)| v.trim()).unwrap_or(""))
                            .unwrap_or("missing");
                        let is_upgrade = req
                            .lines()
                            .any(|l| l.to_ascii_lowercase().starts_with("upgrade:"));
                        if is_upgrade && !first_line.contains("/reject-upgrade") {
                            let res = format!(
                                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Backend: {label}\r\n\r\n"
                            );
                            if stream.write_all(res.as_bytes()).await.is_err() {
                                return;
                            }
                            if head_end < total {
                                let _ = stream.write_all(&buf[head_end..total]).await;
                            }
                            let mut echo = [0u8; 1024];
                            while let Ok(n) = stream.read(&mut echo).await
                                && n > 0
                            {
                                let mut out = format!("{label}:").into_bytes();
                                out.extend_from_slice(&echo[..n]);
                                if stream.write_all(&out).await.is_err() {
                                    break;
                                }
                            }
                            return;
                        }
                        let body = format!("{label}|{first_line}|{host}|{xfp}");
                        let status = if is_upgrade {
                            "400 Bad Request"
                        } else {
                            "200 OK"
                        };
                        let res = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(res.as_bytes()).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    if total == buf.len() {
                        return;
                    }
                }
            });
        }
    });
    (addr, task)
}

/// Starts a raw TCP upstream echo server.
async fn start_mock_tcp_backend(prefix: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let mut out = prefix.as_bytes().to_vec();
                    out.extend_from_slice(&buf[..n]);
                    let _ = stream.write_all(&out).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    (addr, task)
}

async fn start_server_with_config(
    config: ProxyConfig,
) -> (Arc<AtomicBool>, tokio::task::JoinHandle<Result<(), String>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let stop_clone = stop.clone();
    let task =
        tokio::spawn(
            async move { crate::serve(config, None, None, stop_clone, Some(ready_tx)).await },
        );
    if tokio::task::spawn_blocking(move || ready_rx.recv())
        .await
        .unwrap()
        .is_err()
    {
        panic!("ingress exited before readiness: {:?}", task.await);
    }
    (stop, task)
}

async fn relay_tcp_via_outbound(node: serde_json::Value) {
    let config: ProxyConfig =
        serde_json::from_value(serde_json::json!({ "proxies": [node] })).unwrap();
    let engine = Engine::new(&config).unwrap();
    let outbound = engine.proxy(0).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = tcp.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut s, _) = tcp.accept().await.unwrap();
        let mut buf = [0u8; 10];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ingress-ok");
        s.write_all(b"pong-reply").await.unwrap();
        let _ = s.shutdown().await;
    });
    let mut stream = outbound
        .connect_tcp(
            &Target {
                host: target.ip().to_string(),
                port: target.port(),
            },
            Exit::default(),
        )
        .await
        .unwrap();
    stream.write_all(b"ingress-ok").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong-reply");
    echo.await.unwrap();
}

async fn send_h2_get(
    sender: &mut h2::client::SendRequest<Bytes>,
    authority: &str,
    path: &str,
) -> (http::StatusCode, String) {
    let req = http::Request::builder()
        .method("GET")
        .uri(format!("https://{authority}{path}"))
        .body(())
        .unwrap();
    let (res_fut, _) = sender.send_request(req, true).unwrap();
    let res = res_fut.await.unwrap();
    let status = res.status();
    let mut body = res.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        out.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    (status, String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn cable_service_id_defaults_and_admission_are_preserved_across_ingress_targets() {
    let mut inbound: InboundConfig = serde_json::from_value(serde_json::json!({
        "name":"cable", "type":"cage-cable", "maxConnections":8,
        "path":"/sync", "authHeader":"x-sync", "capabilities":{"h3Datagram":false},"users":[]
    }))
    .unwrap();
    let cert: engine::CertificateConfig = serde_json::from_value(serde_json::json!({
        "acme":{"hosts":["*.example.test", "server.example.test"]}
    }))
    .unwrap();
    let acme_host = certificates::acme_service_id(&cert);
    let quota = protocol_listener::cable_admission(&inbound).unwrap();
    assert!(protocol_listener::cable_server_config(&inbound, None, None).is_err());
    let dedicated =
        protocol_listener::cable_server_config(&inbound, acme_host, Some(quota.clone())).unwrap();
    assert_eq!(dedicated.service_id, "server.example.test");
    for invalid in [String::new(), "€".repeat(21_846)] {
        inbound.service_id = Some(invalid);
        assert!(protocol_listener::cable_server_config(&inbound, acme_host, None).is_err());
        assert!(protocol_listener::cable_server_config(&inbound, None, None).is_err());
    }
    inbound.service_id = Some("public.example.test".into());
    let shared =
        protocol_listener::cable_server_config(&inbound, None, Some(quota.clone())).unwrap();
    let dedicated =
        protocol_listener::cable_server_config(&inbound, acme_host, Some(quota.clone())).unwrap();
    for config in [dedicated, shared] {
        assert_eq!(config.service_id, "public.example.test");
        assert_eq!(config.path, "/sync");
        assert_eq!(config.auth_header, "x-sync");
        assert!(!config.h3_datagram);
        assert!(Arc::ptr_eq(&quota, config.admission.as_ref().unwrap()));
    }
}

#[tokio::test]
async fn cage_reserved_headers_leave_body_and_credentials_with_ingress_website() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let cert = CertificateFiles::new();
        let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = free_addr();
        let users = serde_json::json!([{"uuid":UUID,"psk":CABLE_PSK}]);
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({
            "inbounds":[
                {"name":"cable","type":"cage-cable","serviceId":"localhost","path":"/sync","authHeader":"Content-Type","users":users},
                {"name":"dual","type":"cage-cable","serviceId":"localhost","path":"/dual","access":["direct","cdn"],"proofHeader":"dAtE","users":users},
                {"name":"wire","type":"cage-wire","serviceId":"localhost","path":"/wire","authHeader":"Content-Length","users":users}
            ],
            "ingress":[{"name":"edge","listen":address,"tls":cert.tls(),"routes":[
                {"path":{"type":"exact","value":"/wire"},"type":"http","target":{"type":"inbound","name":"wire"}},
                {"path":{"type":"exact","value":"/dual"},"type":"http","target":{"type":"inbound","name":"dual"}},
                {"path":{"type":"exact","value":"/sync"},"type":"http","target":{"type":"inbound","name":"cable"}}
            ],"fallback":format!("http://{}", site.local_addr().unwrap())}]
        })).unwrap();
        config.validate().unwrap();
        let (stop, server) = start_server_with_config(config).await;
        let site = &site;
        let upstream = |path: &'static str| async move {
            let (mut stream, _) = site.accept().await.unwrap();
            let mut received = Vec::new();
            while !received.ends_with(b"\r\n\r\nbody") {
                assert!(stream.read_buf(&mut received).await.unwrap() > 0);
            }
            let text = String::from_utf8(received).unwrap().to_ascii_lowercase();
            if path != "/wire" {
                assert!(text.starts_with(&format!("post {path} http/1.1\r\n")));
                assert!(text.contains("\r\ncontent-type: application/grpc\r\n"));
            } else {
                assert!(text.starts_with("get /wire http/1.1\r\n"));
                assert!(text.contains("\r\ncontent-length: 4\r\n"));
            }
            assert!(text.contains("\r\nauthorization: ordinary\r\n"));
            stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        };
        let request = |path: &'static str| async move {
            let tcp = TcpStream::connect(address).await.unwrap();
            let tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]))
                .connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
            let (mut client, connection) = h2::client::handshake(tls).await.unwrap();
            let driver = tokio::spawn(connection);
            let req = http::Request::post(format!("https://localhost{path}"))
                .header("content-type", "application/grpc")
                .header("content-length", "4")
                .header("authorization", "ordinary")
                .body(()).unwrap();
            let (response, mut upload) = client.send_request(req, false).unwrap();
            upload.send_data(bytes::Bytes::from_static(b"body"), true).unwrap();
            assert_eq!(response.await.unwrap().status(), http::StatusCode::NO_CONTENT);
            driver.abort();
        };
        for path in ["/sync", "/dual"] {
            tokio::join!(request(path), upstream(path));
        }
        let wire = async {
            let tcp = TcpStream::connect(address).await.unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]))
                .connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
            tls.write_all(b"GET /wire HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nAuthorization: ordinary\r\n\r\nbody").await.unwrap();
            let mut status = [0; 12];
            tls.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 204");
        };
        tokio::join!(wire, upstream("/wire"));
        stop.store(true, Ordering::Release);
        let _ = server.await;
    }).await.unwrap();
}

#[tokio::test]
async fn ingress_and_standalone_cable_advertise_their_configured_alt_svc() {
    async fn unauth_alt_svc(
        address: SocketAddr,
        expected_status: http::StatusCode,
    ) -> Option<http::HeaderValue> {
        let tcp = TcpStream::connect(address).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut client, connection) = h2::client::handshake(tls).await.unwrap();
        let driver = tokio::spawn(connection);
        let request = http::Request::get("https://localhost/probe")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), expected_status);
        driver.abort();
        response.headers().get(http::header::ALT_SVC).cloned()
    }

    async fn authed_alt_svc(address: SocketAddr) -> Option<http::HeaderValue> {
        let uuid = outbound::parse_uuid(UUID).unwrap();
        let psk = cage_cable::parse_psk(CABLE_PSK).unwrap();
        let key = cage_cable::crypto::user_key(&psk, &uuid);
        let tcp = TcpStream::connect(address).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let exporter = tls
            .get_ref()
            .1
            .export_keying_material([0; 32], cage_cable::server::EXPORTER_LABEL, None)
            .unwrap();
        let (mut client, connection) = h2::client::handshake(tls).await.unwrap();
        let driver = tokio::spawn(connection);
        let ctx = cage_cable::crypto::direct_ctx("localhost", &exporter).unwrap();
        let nonce = [0x42u8; 16];
        let meta = cage_cable::auth::TokenMeta {
            mode: cage_cable::Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: 1,
        };
        let token = cage_cable::auth::encode_token(&uuid, &key, &ctx, nonce, meta, &[]).unwrap();
        let c2s_secret = cage_cable::crypto::direct_c2s_key(
            &key,
            &nonce,
            &ctx,
            [
                cage_cable::auth::PROTOCOL_VERSION,
                cage_cable::auth::FLAG_SERVER_PROOF | cage_cable::auth::FLAG_INNER_AEAD,
            ],
            1,
        );
        let mut sealer = cage_cable::crypto::RecordSealer::new(
            &c2s_secret,
            cage_cable::crypto::Direction::ClientToServer,
        );
        // Unknown mode (0xFE) cleanly returns 200 OK response headers + OPEN_ERROR(STATUS_UNSUPPORTED)
        // without requiring a target socket.
        let mut plain = vec![1, 0xFE, 0, 0, 0, 0];
        let ct = sealer.seal(&plain).unwrap();
        plain.clear();
        let mut grpc = Vec::with_capacity(5 + ct.len());
        grpc.push(0);
        grpc.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        grpc.extend_from_slice(&ct);
        let request = http::Request::post(format!("https://localhost{}", cage_cable::DEFAULT_PATH))
            .header("content-type", "application/grpc")
            .header("authorization", cage_cable::auth::encode_bearer(&token))
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(request, false).unwrap();
        send.send_data(Bytes::from(grpc), false).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        driver.abort();
        response.headers().get(http::header::ALT_SVC).cloned()
    }

    let cert = CertificateFiles::new();
    let (site_addr, site_task) = start_mock_http_backend("site").await;
    for configured in [None, Some("h3=\":9443\"; ma=60")] {
        let mut cable = serde_json::json!({"name":"cable","type":"cage-cable","serviceId":"localhost","users":[{"uuid":UUID,"psk":CABLE_PSK}]});
        if let Some(value) = configured {
            cable["altSvc"] = value.into();
        }
        // Without a fallback website, unified default 404 never advertises Alt-Svc.
        let mut no_fb = cable.clone();
        no_fb["listen"] = "127.0.0.1:0".into();
        no_fb["tls"] = cert.tls();
        let mut no_fb_cfg =
            serde_json::from_value(serde_json::json!({"inbounds":[no_fb]})).unwrap();
        let (no_fb_bound, no_fb_task) = start(&mut no_fb_cfg).await;
        assert!(
            tokio::time::timeout(
                Duration::from_secs(5),
                unauth_alt_svc(no_fb_bound, http::StatusCode::NOT_FOUND),
            )
            .await
            .unwrap()
            .is_none()
        );
        no_fb_task.abort();

        // With a fallback website, standalone H2 fallback and authenticated Direct H2 both advertise Alt-Svc.
        let mut standalone = cable.clone();
        standalone["listen"] = "127.0.0.1:0".into();
        standalone["tls"] = cert.tls();
        standalone["fallback"] = format!("http://{site_addr}").into();
        let mut config =
            serde_json::from_value(serde_json::json!({"inbounds":[standalone]})).unwrap();
        let (bound, task) = start(&mut config).await;
        let default = format!("h3=\":{}\"; ma=86400", bound.port());
        let fb_advertised = tokio::time::timeout(
            Duration::from_secs(5),
            unauth_alt_svc(bound, http::StatusCode::OK),
        )
        .await
        .unwrap();
        assert_eq!(fb_advertised.unwrap(), configured.unwrap_or(&default));
        let auth_advertised = tokio::time::timeout(Duration::from_secs(5), authed_alt_svc(bound))
            .await
            .unwrap();
        assert_eq!(auth_advertised.unwrap(), configured.unwrap_or(&default));
        task.abort();

        let address = free_addr();
        let config = serde_json::from_value(serde_json::json!({"inbounds":[cable],"ingress":[{"name":"edge","listen":address,"tls":cert.tls(),"routes":[{"path":{"type":"exact","value":cage_cable::DEFAULT_PATH},"type":"http","target":{"type":"inbound","name":"cable"}}]}]}))
        .unwrap();
        let (stop, task) = start_server_with_config(config).await;
        assert!(
            tokio::time::timeout(
                Duration::from_secs(5),
                unauth_alt_svc(address, http::StatusCode::NOT_FOUND),
            )
            .await
            .unwrap()
            .is_none()
        );
        let advertised = tokio::time::timeout(Duration::from_secs(5), authed_alt_svc(address))
            .await
            .unwrap();
        assert_eq!(
            advertised.as_ref().map(|header| header.to_str().unwrap()),
            configured
        );
        stop.store(true, Ordering::Release);
        task.await.unwrap().unwrap();
    }
    site_task.abort();
}

#[tokio::test]
async fn ingress_connection_and_http_routing_share_single_port() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let certs = WildcardCertFiles::new(vec![
            "*.example.test".into(),
            "*.blog.example.test".into(),
            "localhost".into(),
        ]);
        let (api_addr, api_task) = start_mock_http_backend("api").await;
        let (blog_addr, blog_task) = start_mock_http_backend("blog").await;
        let (fallback_addr, fallback_task) = start_mock_http_backend("fallback").await;
        let (tcp_addr, tcp_task) = start_mock_tcp_backend("tcp-up:").await;
        let listen_addr = free_addr();

        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["INBOUND,http-proxy,DIRECT","INBOUND,legacy-adaptive,DIRECT","INBOUND,vless-vision,DIRECT","INBOUND,anytls-in,DIRECT","INBOUND,cable,DIRECT","INBOUND,vless-ws,DIRECT","MATCH,REJECT"],"inbounds":[{"name":"http-proxy","type":"http","users":[{"uuid":UUID,"password":PASSWORD}]},{"name":"legacy-adaptive","type":"adaptive","protocols":["vless","trojan"],"users":[{"uuid":UUID,"password":PASSWORD}]},{"name":"vless-vision","type":"vless","users":[{"uuid":UUID,"flow":"xtls-rprx-vision"}]},{"name":"anytls-in","type":"anytls","users":[{"password":PASSWORD}]},{"name":"cable","type":"cage-cable","serviceId":"api.example.test","users":[{"uuid":UUID,"psk":CABLE_PSK}]},{"name":"vless-ws","type":"vless","users":[{"uuid":UUID}],"transport":{"type":"ws","path":"/ws"}}],"ingress":[{"name":"public-443","listen":listen_addr.to_string(),"tls":certs.tls(),"routes":[{"sni":"proxy.example.test","type":"connection","target":{"type":"inbound","name":"http-proxy"}},{"sni":"legacy.example.test","type":"connection","target":{"type":"inbound","name":"legacy-adaptive"}},{"sni":"vision.example.test","type":"connection","target":{"type":"inbound","name":"vless-vision"}},{"sni":"anytls.example.test","type":"connection","target":{"type":"inbound","name":"anytls-in"}},{"sni":"tcp.example.test","type":"connection","target":{"type":"upstream","address":tcp_addr.to_string()}},{"sni":"api.example.test","host":"api.example.test","path":{"type":"exact","value":"/api.v1.SyncService/Stream"},"type":"http","target":{"type":"inbound","name":"cable"}},{"host":"api.example.test","type":"http","target":{"type":"upstream","origin":format!("http://{api_addr}")}},{"host":"ws.example.test","type":"http","target":{"type":"inbound","name":"vless-ws"},"path":{"type":"prefix","value":"/ws"}},{"host":"*.blog.example.test","type":"http","target":{"type":"upstream","origin":format!("http://{blog_addr}")}}],"fallback":format!("http://{fallback_addr}")}]}))
        .unwrap();
        let (stop, server) = start_server_with_config(config).await;

        // 1. Connection-level SNI -> HTTP forward proxy
        relay_tcp_via_outbound(serde_json::json!({"name":"http-client","type":"http","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"username":UUID,"password":PASSWORD,"protocol":{"type":"h2","tls":{"sni":"proxy.example.test","skipCertVerify":true}}}))
        .await;

        // 2. Connection-level SNI -> Adaptive (VLESS + Trojan)
        relay_tcp_via_outbound(serde_json::json!({"name":"adaptive-vless","type":"vless","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"uuid":UUID,"tls":{"sni":"legacy.example.test","skipCertVerify":true}}))
        .await;
        relay_tcp_via_outbound(serde_json::json!({"name":"adaptive-trojan","type":"trojan","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"password":PASSWORD,"tls":{"sni":"legacy.example.test","skipCertVerify":true}}))
        .await;
        // 3. Connection-level SNI -> VLESS Vision
        relay_tcp_via_outbound(serde_json::json!({"name":"vision-client","type":"vless","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"uuid":UUID,"flow":"xtls-rprx-vision","tls":{"sni":"vision.example.test","skipCertVerify":true}}))
        .await;

        // 4. Connection-level SNI -> AnyTLS
        relay_tcp_via_outbound(serde_json::json!({"name":"anytls-client","type":"anytls","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"password":PASSWORD,"tls":{"sni":"anytls.example.test","skipCertVerify":true}}))
        .await;

        // 5. Connection-level SNI -> raw TCP upstream
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[]));
            let mut tls = connector
                .connect(ServerName::try_from("tcp.example.test").unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(b"hello-raw").await.unwrap();
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"tcp-up:hello-raw");
        }

        // 6. HTTP/2 request-level -> Cage Cable Direct (TLS exporter verified!)
        relay_tcp_via_outbound(serde_json::json!({"name":"cable-client","type":"cage-cable","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"uuid":UUID,"psk":CABLE_PSK,"serviceId":"api.example.test","access":"direct","carrier":"h2","tls":{"sni":"api.example.test","skipCertVerify":true}}))
        .await;

        // 7. HTTP/2 connection coalescing across api, *.blog, and fallback on ONE H2 connection
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]));
            let tls = connector
                .connect(ServerName::try_from("api.example.test").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = h2::client::handshake(tls).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let (st1, body1) = send_h2_get(&mut sender, "api.example.test", "/health?v=1").await;
            assert_eq!(st1, http::StatusCode::OK);
            assert!(
                body1.contains("api|GET /health?v=1 HTTP/1.1|api.example.test|https"),
                "{body1}"
            );

            let (st2, body2) = send_h2_get(&mut sender, "tech.blog.example.test", "/post/1").await;
            assert_eq!(st2, http::StatusCode::OK);
            assert!(
                body2.contains("blog|GET /post/1 HTTP/1.1|tech.blog.example.test|https"),
                "{body2}"
            );

            // The matched WebSocket route rejects H2 requests; the later generic fallback must not take over.
            let (status, _) = send_h2_get(&mut sender, "ws.example.test", "/ws").await;
            assert_eq!(status, http::StatusCode::BAD_REQUEST);

            let (st3, body3) = send_h2_get(&mut sender, "other.example.test", "/unknown").await;
            assert_eq!(st3, http::StatusCode::OK);
            assert!(
                body3.contains("fallback|GET /unknown HTTP/1.1|other.example.test|https"),
                "{body3}"
            );
        }

        // 8. HTTP/1.1 request-level -> VLESS WebSocket
        relay_tcp_via_outbound(serde_json::json!({"name":"vless-ws-client","type":"vless","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"uuid":UUID,"tls":{"sni":"ws.example.test","skipCertVerify":true},"transport":{"type":"ws","path":"/ws"}}))
        .await;

        // 9. HTTP/1.1 multi-request keep-alive routing across api, *.blog, and fallback
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]));
            let mut tls = connector
                .connect(ServerName::try_from("api.example.test").unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(
                b"GET /one HTTP/1.1\r\nHost: api.example.test\r\n\r\n\
                  GET /two HTTP/1.1\r\nHost: notes.blog.example.test:443\r\n\r\n\
                  GET /three HTTP/1.1\r\nHost: other.example.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut raw = Vec::new();
            tls.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8_lossy(&raw);
            assert!(
                text.contains("api|GET /one HTTP/1.1|api.example.test|https"),
                "{text}"
            );
            assert!(
                text.contains("blog|GET /two HTTP/1.1|notes.blog.example.test:443|https"),
                "{text}"
            );
            assert!(
                text.contains("fallback|GET /three HTTP/1.1|other.example.test|https"),
                "{text}"
            );
        }

        // 10. HTTP/1.1 upgrade after ordinary requests; rejected upgrades remain HTTP.
        {
            use http_body::Body;
            use hyper_util::rt::TokioIo;
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]));
            let tls = connector
                .connect(ServerName::try_from("api.example.test").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            let driver = tokio::spawn(async move {
                conn.with_upgrades().await.unwrap();
            });
            for (path, host, upgrade, status) in [
                ("/one", "api.example.test", false, http::StatusCode::OK),
                (
                    "/reject-upgrade",
                    "api.example.test",
                    true,
                    http::StatusCode::BAD_REQUEST,
                ),
                (
                    "/two",
                    "notes.blog.example.test",
                    false,
                    http::StatusCode::OK,
                ),
            ] {
                let mut req = http::Request::builder().uri(path).header("host", host);
                if upgrade {
                    req = req
                        .header("upgrade", "websocket")
                        .header("connection", "upgrade");
                }
                let res = sender
                    .send_request(req.body(TestEmptyBody).unwrap())
                    .await
                    .unwrap();
                assert_eq!(res.status(), status);
                let mut body = res.into_body();
                while let Some(frame) =
                    std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
                {
                    frame.unwrap();
                }
            }
            let mut res = sender
                .send_request(
                    http::Request::builder()
                        .uri("/live")
                        .header("host", "api.example.test")
                        .header("upgrade", "websocket")
                        .header("connection", "upgrade")
                        .body(TestEmptyBody)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), http::StatusCode::SWITCHING_PROTOCOLS);
            assert_eq!(res.headers()["x-backend"], "api");
            let mut stream = TokioIo::new(hyper::upgrade::on(&mut res).await.unwrap());
            stream.write_all(b"ws-msg").await.unwrap();
            let mut msg = [0u8; 10];
            stream.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"api:ws-msg");
            drop(stream);
            driver.await.unwrap();
        }

        // 11. A protocol handler can own the upgrade on a reused HTTP/1.1 connection.
        {
            use http_body::Body;
            use hyper_util::rt::TokioIo;
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]));
            let tls = connector
                .connect(ServerName::try_from("ws.example.test").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            let driver = tokio::spawn(async move {
                conn.with_upgrades().await.unwrap();
            });
            let res = sender
                .send_request(
                    http::Request::builder()
                        .uri("/one")
                        .header("host", "api.example.test")
                        .body(TestEmptyBody)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), http::StatusCode::OK);
            let mut body = res.into_body();
            while let Some(frame) =
                std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
            {
                frame.unwrap();
            }
            let mut res = sender
                .send_request(
                    http::Request::builder()
                        .uri("/ws")
                        .header("host", "ws.example.test")
                        .header("upgrade", "websocket")
                        .header("connection", "upgrade")
                        .header("sec-websocket-version", "13")
                        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                        .body(TestEmptyBody)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), http::StatusCode::SWITCHING_PROTOCOLS);
            let stream = hyper::upgrade::on(&mut res).await.unwrap();
            drop(stream);
            driver.await.unwrap();
        }

        stop.store(true, Ordering::Release);
        let _ = server.await;
        api_task.abort();
        blog_task.abort();
        fallback_task.abort();
        tcp_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ingress_without_fallback_returns_404() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let certs = WildcardCertFiles::new(vec!["*.example.test".into()]);
        let (api_addr, api_task) = start_mock_http_backend("api").await;
        let listen_addr = free_addr();

        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"ingress":[{"name":"public","listen":listen_addr.to_string(),"tls":certs.tls(),"routes":[{"host":"api.example.test","type":"http","target":{"type":"upstream","origin":format!("http://{api_addr}")}}]}]}))
        .unwrap();
        let (stop, server) = start_server_with_config(config).await;

        // H2 unmatched -> 404
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]));
            let tls = connector
                .connect(ServerName::try_from("missing.example.test").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = h2::client::handshake(tls).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let (st, _) = send_h2_get(&mut sender, "missing.example.test", "/").await;
            assert_eq!(st, http::StatusCode::NOT_FOUND);
        }

        // H1 unmatched -> 404
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]));
            let mut tls = connector
                .connect(ServerName::try_from("missing.example.test").unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(
                b"GET / HTTP/1.1\r\nHost: missing.example.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf);
            assert!(text.starts_with("HTTP/1.1 404"), "{text}");
        }

        stop.store(true, Ordering::Release);
        let _ = server.await;
        api_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ingress_routes_http_headers_per_request() {
    tokio::time::timeout(Duration::from_secs(15), async {
        use http_body::Body;
        use hyper_util::rt::TokioIo;

        let certs = WildcardCertFiles::new(vec!["*.example.test".into()]);
        let (selected, selected_task) = start_mock_http_backend("selected").await;
        let (fallback, fallback_task) = start_mock_http_backend("fallback").await;
        let listen = free_addr();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"ingress":[{"name":"edge","listen":listen.to_string(),"tls":certs.tls(),"routes":[{"alpn":"h2","headers":{"X-Api-Version":"3"},"type":"http","target":{"type":"upstream","origin":format!("http://{selected}")}},{"headers":{"X-Api-Version":"2","Accept":"application/json"},"type":"http","target":{"type":"upstream","origin":format!("http://{selected}")}}],"fallback":format!("http://{fallback}")}]}))
        .unwrap();
        let (stop, server) = start_server_with_config(config).await;
        let cases: &[(&[(&str, &str)], &str, &str)] = &[
            (
                &[("x-api-version", "2"), ("accept", "application/json")],
                "selected",
                "selected",
            ),
            (&[("x-api-version", "2")], "fallback", "fallback"),
            (
                &[("x-api-version", "2"), ("accept", "Application/JSON")],
                "fallback",
                "fallback",
            ),
            (&[("x-api-version", "3")], "fallback", "selected"),
            (
                &[
                    ("x-api-version", "1"),
                    ("x-api-version", "2"),
                    ("accept", "application/json"),
                ],
                "selected",
                "selected",
            ),
            (&[], "fallback", "fallback"),
        ];

        // Both HTTP/1.1 and HTTP/2 route per-request on the same connection based on actual request headers.
        let tcp = TcpStream::connect(listen).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]))
            .connect(ServerName::try_from("api.example.test").unwrap(), tcp)
            .await
            .unwrap();
        let (mut h1, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let h1_driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        for (headers, expected, _) in cases {
            let mut request = http::Request::builder()
                .uri("/data")
                .header("host", "api.example.test");
            for (name, value) in *headers {
                request = request.header(*name, *value);
            }
            let response = h1
                .send_request(request.body(TestEmptyBody).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let mut body = response.into_body();
            let mut data = Vec::new();
            while let Some(frame) =
                std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
            {
                if let Ok(chunk) = frame.unwrap().into_data() {
                    data.extend_from_slice(&chunk);
                }
            }
            let text = String::from_utf8(data).unwrap();
            assert!(
                text.starts_with(&format!("{expected}|")),
                "{headers:?}: {text}"
            );
        }
        drop(h1);
        let _ = h1_driver.await;

        let tcp = TcpStream::connect(listen).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]))
            .connect(ServerName::try_from("api.example.test").unwrap(), tcp)
            .await
            .unwrap();
        let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
        let h2_driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        for (headers, _, expected) in cases {
            let mut request = http::Request::builder().uri("https://api.example.test/data");
            for (name, value) in *headers {
                request = request.header(*name, *value);
            }
            let (response, _) = h2.send_request(request.body(()).unwrap(), true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let mut data = Vec::new();
            let mut body = response.into_body();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                data.extend_from_slice(&chunk);
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            let text = String::from_utf8(data).unwrap();
            assert!(
                text.starts_with(&format!("{expected}|")),
                "{headers:?}: {text}"
            );
        }
        drop(h2);
        h2_driver.abort();

        stop.store(true, Ordering::Release);
        server.await.unwrap().unwrap();
        selected_task.abort();
        fallback_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ingress_http2_routes_grpc_inbound() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let certs = WildcardCertFiles::new(vec!["grpc.example.test".into()]);
        let (api_addr, api_task) = start_mock_http_backend("api").await;
        let listen_addr = free_addr();

        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["INBOUND,vless-grpc,DIRECT","MATCH,REJECT"],"inbounds":[{"name":"vless-grpc","type":"vless","users":[{"uuid":UUID}],"transport":{"type":"grpc","serviceName":"sync.Tunnel"}}],"ingress":[{"name":"public","listen":listen_addr.to_string(),"tls":certs.tls(),"routes":[{"host":"grpc.example.test","type":"http","target":{"type":"inbound","name":"vless-grpc"},"path":{"type":"prefix","value":"/sync.Tunnel/"}},{"host":"grpc.example.test","type":"http","target":{"type":"upstream","origin":format!("http://{api_addr}")}}]}]}))
        .unwrap();
        let (stop, server) = start_server_with_config(config).await;

        relay_tcp_via_outbound(serde_json::json!({"name":"vless-grpc-client","type":"vless","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"uuid":UUID,"tls":{"sni":"grpc.example.test","skipCertVerify":true},"transport":{"type":"grpc","serviceName":"sync.Tunnel"}}))
        .await;

        // Same host, non-gRPC path -> upstream
        let tcp = TcpStream::connect(listen_addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]));
        let tls = connector
            .connect(ServerName::try_from("grpc.example.test").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (st, body) = send_h2_get(&mut sender, "grpc.example.test", "/status").await;
        assert_eq!(st, http::StatusCode::OK);
        assert!(
            body.contains("api|GET /status HTTP/1.1|grpc.example.test|https"),
            "{body}"
        );

        stop.store(true, Ordering::Release);
        let _ = server.await;
        api_task.abort();
    })
    .await
    .unwrap();
}

#[cfg(feature = "ech")]
#[tokio::test]
async fn ingress_ech_routes_by_inner_sni_and_ech_flag() {
    tokio::time::timeout(Duration::from_secs(20), async {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cage-ingress-ech-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Cage Ingress ECH Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        transport::ech::register_test_root_der(ca_cert.der());
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let sign = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
            let cert = params.signed_by(&key, &issuer).unwrap();
            (cert.pem(), key.serialize_pem())
        };
        let (pub_cert, pub_key) = sign("public.example.test");
        let (inner_cert, inner_key) = sign("secret.example.test");
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let public_der = CertificateDer::from_pem_slice(pub_cert.as_bytes()).unwrap();
        std::fs::write(dir.join("pub.pem"), pub_cert).unwrap();
        std::fs::write(dir.join("pub.key"), pub_key).unwrap();
        std::fs::write(dir.join("inner.pem"), inner_cert).unwrap();
        std::fs::write(dir.join("inner.key"), inner_key).unwrap();

        let secret = [0x42u8; 32];
        let ech_cfg = transport::ech::marshal_test_config(7, &secret, "public.example.test", 64);
        let ech_list = transport::ech::encode_test_config_list(&ech_cfg);
        std::fs::write(dir.join("ech.cfg"), &ech_cfg).unwrap();
        std::fs::write(dir.join("ech.key"), &secret).unwrap();

        let (decoy_addr, decoy_task) = start_mock_http_backend("decoy").await;
        let (pub_addr, pub_task) = start_mock_http_backend("public-site").await;
        let listen_addr = free_addr();

        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["INBOUND,cable,DIRECT","MATCH,REJECT"],"inbounds":[{"name":"cable","type":"cage-cable","serviceId":"secret.example.test","users":[{"uuid":UUID,"psk":CABLE_PSK}]}],"certs":{"shared":{"type":"file","certificate":dir.join("inner.pem"),"privateKey":dir.join("inner.key")}},"ingress":[{"name":"ech-443","h3":{"enabled":true},"listen":listen_addr.to_string(),"tls":{"alpnBySni":{"secret.example.test":["private-test","h2"]},"ech":{"publicCertificate":dir.join("pub.pem"),"publicPrivateKey":dir.join("pub.key"),"keys":[{"config":dir.join("ech.cfg"),"privateKey":dir.join("ech.key"),"retry":true}]},"cert":"shared"},"routes":[{"sni":"secret.example.test","ech":true,"host":"secret.example.test","path":{"type":"exact","value":"/api.v1.SyncService/Stream"},"type":"http","target":{"type":"inbound","name":"cable"}},{"sni":"public.example.test","host":"public.example.test","type":"http","target":{"type":"upstream","origin":format!("http://{pub_addr}")}}],"fallback":format!("http://{decoy_addr}")}]}))
        .unwrap();
        let mut config = config;
        let ingress = &mut config.ingress[0];
        let mut wildcard = ingress.routes[1].clone();
        wildcard.sni = Some("*.example.test".into());
        wildcard.host = Some("site.example.test".into());
        ingress.routes.push(wildcard);
        let mut host_only = ingress.routes[0].clone();
        host_only.sni = None;
        host_only.ech = None;
        host_only.host = Some("host-only.test".into());
        ingress.routes.push(host_only);
        assert_eq!(ingress.ech_sni_rules().unwrap(), vec![
            ("public.example.test".into(), false),
            ("secret.example.test".into(), true),
            ("*.example.test".into(), false),
        ]);
        let mut mixed = ingress.clone();
        let mut same_name = mixed.routes[1].clone();
        same_name.sni = Some("SECRET.example.test".into());
        mixed.routes.push(same_name);
        assert!(!mixed.ech_sni_rules().unwrap()[1].1);
        mixed.routes.last_mut().unwrap().ech = Some(false);
        assert!(!mixed.ech_sni_rules().unwrap()[1].1);
        let (stop, server) = start_server_with_config(config).await;

        // Successful ECH selects the inner certificate and Cable route.
        relay_tcp_via_outbound(serde_json::json!({"name":"cable-ech","type":"cage-cable","server":listen_addr.ip().to_string(),"port":listen_addr.port(),"uuid":UUID,"psk":CABLE_PSK,"serviceId":"secret.example.test","access":"direct","carrier":"h2","tls":{"sni":"secret.example.test","ech":{"configList":ech_list,"type":"config-list"}}}))
        .await;

        // Skip hostname verification to inspect the decoy after the public handshake.
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"private-test", b"h2"]));
            let tls = connector
                .connect(ServerName::try_from("secret.example.test").unwrap(), tcp)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.peer_certificates().unwrap()[0], public_der);
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let (mut sender, conn) = h2::client::handshake(tls).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let (st, body) = send_h2_get(
                &mut sender,
                "secret.example.test",
                "/api.v1.SyncService/Stream",
            )
            .await;
            assert_eq!(st, http::StatusCode::OK);
            assert!(body.contains("decoy|"), "{body}");
        }

        // Plain QUIC must see the same public certificate as plain TCP.
        {
            let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(insecure_tls_client(&[b"h3"])).unwrap();
            let conn = endpoint.connect_with(quinn::ClientConfig::new(Arc::new(crypto)),
                listen_addr, "secret.example.test").unwrap().await.unwrap();
            let chain = conn.peer_identity().unwrap().downcast::<Vec<CertificateDer<'static>>>().unwrap();
            assert_eq!(chain[0], public_der);
            assert_eq!(transport::quic::handshake_info(&conn).alpn.as_deref(), Some(b"h3".as_slice()));
        }

        // 3. Plain client visiting public_name -> public-site upstream
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]));
            let tls = connector
                .connect(ServerName::try_from("public.example.test").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = h2::client::handshake(tls).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let (st, body) = send_h2_get(&mut sender, "public.example.test", "/").await;
            assert_eq!(st, http::StatusCode::OK);
            assert!(body.contains("public-site|"), "{body}");
        }

        stop.store(true, Ordering::Release);
        let _ = server.await;
        decoy_task.abort();
        pub_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ingress_h3_routes_http_requests_and_protocol_connections() {
    tokio::time::timeout(Duration::from_secs(30), async {
        use bytes::Buf;
        let certs = WildcardCertFiles::new(vec!["*.example.test".into()]);
        let (selected, selected_task) = start_mock_http_backend("selected").await;
        let (fallback, fallback_task) = start_mock_http_backend("fallback").await;
        let echo_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_address = echo_backend.local_addr().unwrap();
        let payload = vec![0x5a; 64 * 1024];
        let expected_payload = payload.clone();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo_backend.accept().await.unwrap();
            let (head, mut body) = http_proxy::server::read_http_head(&mut stream).await.unwrap();
            assert!(String::from_utf8_lossy(&head).starts_with("POST /echo HTTP/1.1"));
            while body.len() < expected_payload.len() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                body.extend_from_slice(&buf[..n]);
            }
            assert_eq!(body.as_ref(), expected_payload.as_slice());
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let listen = free_addr();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["DOMAIN,blocked.example,REJECT","MATCH,DIRECT"],"tweak":{"connection":{"udpIdleTimeoutMs":1000}},"inbounds":[{"name":"cable-conn","type":"cage-cable","serviceId":"conn.example.test","users":[{"uuid":UUID,"psk":CABLE_PSK}]},{"name":"cable-request","type":"cage-cable","serviceId":"request.example.test","users":[{"uuid":UUID,"psk":CABLE_PSK}]},{"name":"http","type":"http","users":[{"uuid":UUID,"password":PASSWORD}]},{"name":"adaptive","type":"adaptive","protocols":["tuic","hysteria2"],"users":[{"uuid":UUID,"password":PASSWORD}]}],"certs":{"shared":certs.tls()["cert"].clone()},"ingress":[{"name":"edge","listen":listen.to_string(),"tls":{"cert":"shared"},"routes":[{"alpn":"h3","sni":"conn.example.test","type":"connection","target":{"type":"inbound","name":"cable-conn"}},{"alpn":"h3","sni":"http.example.test","type":"connection","target":{"type":"inbound","name":"http"}},{"alpn":"h3","sni":"adaptive.example.test","type":"connection","target":{"type":"inbound","name":"adaptive"}},{"alpn":"h3","host":"request.example.test","path":{"type":"exact","value":"/api.v1.SyncService/Stream"},"type":"http","target":{"type":"inbound","name":"cable-request"}},{"alpn":"h3","host":"api.example.test","headers":{"X-Api-Version":"2"},"type":"http","target":{"type":"upstream","origin":format!("http://{selected}")}},{"alpn":"h3","host":"upload.example.test","path":{"type":"exact","value":"/echo"},"type":"http","target":{"type":"upstream","origin":format!("http://{echo_address}")}}],"fallback":format!("http://{fallback}"),"h3":{"enabled":true}}]})).unwrap();
        let (stop, server) = start_server_with_config(config).await;

        // Plain HTTP/3 requests on the same connection can select different backends by request headers.
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(insecure_tls_client(&[b"h3"])).unwrap();
        let connection = endpoint.connect_with(quinn::ClientConfig::new(Arc::new(crypto)), listen, "api.example.test").unwrap().await.unwrap();
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(connection)).await.unwrap();
        let driver = tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
        for (version, expected) in [("2", "selected"), ("1", "fallback"), ("2", "selected")] {
            let request = http::Request::builder().uri("https://api.example.test/data").header("x-api-version", version).body(()).unwrap();
            let mut stream = send.send_request(request).await.unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                let len = chunk.remaining();
                body.extend_from_slice(&chunk.copy_to_bytes(len));
            }
            let text = String::from_utf8(body).unwrap();
            assert!(text.starts_with(&format!("{expected}|GET /data HTTP/1.1|api.example.test|https")), "{text}");
        }
        let request = http::Request::builder()
            .method("POST").uri("https://upload.example.test/echo")
            .header("content-length", payload.len().to_string()).body(()).unwrap();
        let mut stream = send.send_request(request).await.unwrap();
        for chunk in payload.chunks(8192) {
            stream.send_data(Bytes::copy_from_slice(chunk)).await.unwrap();
        }
        stream.finish().await.unwrap();
        assert_eq!(stream.recv_response().await.unwrap().status(), http::StatusCode::OK);
        let mut received = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            let len = chunk.remaining();
            received.extend_from_slice(&chunk.copy_to_bytes(len));
        }
        assert_eq!(received, payload);
        echo_task.await.unwrap();
        driver.abort();
        endpoint.close(0u32.into(), b"done");

        // The same listen address continues serving regular TCP TLS / HTTP/1.1 traffic.
        let tcp = TcpStream::connect(listen).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]))
            .connect(ServerName::try_from("api.example.test").unwrap(), tcp).await.unwrap();
        tls.write_all(b"GET /data HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        assert!(String::from_utf8_lossy(&response).contains("fallback|GET /data HTTP/1.1"));

        for name in ["conn", "request"] {
            relay_tcp_via_outbound(serde_json::json!({"name":"cable","type":"cage-cable","server":listen.ip().to_string(),"port":listen.port(),"uuid":UUID,"psk":CABLE_PSK,"serviceId":format!("{name}.example.test"),"access":"direct","carrier":"h3","tls":{"sni":format!("{name}.example.test"),"skipCertVerify":true}})).await;
        }

        // Cage Cable request-level H3 UDP relay preserves datagram boundaries.
        let client: ProxyConfig = serde_json::from_value(serde_json::json!({"proxies":[{"name":"cable-udp","type":"cage-cable","server":listen.ip().to_string(),"port":listen.port(),"uuid":UUID,"psk":CABLE_PSK,"serviceId":"request.example.test","access":"direct","carrier":"h3","tls":{"sni":"request.example.test","skipCertVerify":true}}]})).unwrap();
        let engine = Engine::new(&client).unwrap();
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            for _ in 0..2 {
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                udp.send_to(&buf[..n], peer).await.unwrap();
            }
        });
        let target = Target { host: addr.ip().to_string(), port: addr.port() };
        let client = engine.proxy(0).unwrap();
        // A fixed association must finish target admission before it can accept a datagram.
        let blocked = Target { host: "blocked.example".into(), port: 53 };
        let denied = client.connect_udp_target(&blocked, Exit::default()).await;
        assert!(matches!(denied, Err(outbound::Error::Connect(error)) if error.kind() == std::io::ErrorKind::PermissionDenied));
        let a = client.connect_udp_target(&target, Exit::default()).await.unwrap().io;
        let b = client.udp_session(Exit::default()).await.unwrap();
        let first = b"first h3 datagram".to_vec();
        let second = b"second h3 datagram".to_vec();
        assert!(a.send_to(&blocked, b"wrong destination").await.is_err());
        a.send_to(&target, &first).await.unwrap();
        a.shutdown_send().await.unwrap();
        b.send_to(&target, &second).await.unwrap();
        assert_eq!(a.recv_from().await.unwrap(), (target.clone(), first));
        assert_eq!(b.recv_from().await.unwrap(), (target.clone(), second));
        echo.await.unwrap();
        drop(a);
        drop(b);

        for kind in ["tuic", "hysteria2"] {
            let mut node = serde_json::json!({
                "name":"adaptive-native", "type":kind, "server":listen.ip().to_string(),
                "port":listen.port(), "password":PASSWORD,"tls":{"sni":"adaptive.example.test","skipCertVerify":true}
            });
            if kind == "tuic" { node["uuid"] = UUID.into(); }
            relay_tcp_via_outbound(node).await;
        }
        relay_tcp_via_outbound(serde_json::json!({"name":"http","type":"http","server":listen.ip().to_string(),"port":listen.port(),"username":UUID,"password":PASSWORD,"protocol":{"type":"h3","tls":{"sni":"http.example.test","skipCertVerify":true}}})).await;

        stop.store(true, Ordering::Release);
        server.await.unwrap().unwrap();
        selected_task.abort();
        fallback_task.abort();
    }).await.unwrap();
}

#[tokio::test]
async fn ingress_native_quic_targets_share_listener() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let certs = WildcardCertFiles::new(vec!["*.example.test".into()]);
        let (website, website_task) = start_mock_http_backend("website").await;
        let listen = free_addr();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"tuic","type":"tuic","users":[{"uuid":UUID,"password":PASSWORD}]},{"name":"hy2","type":"hysteria2","users":[{"password":PASSWORD}]}],"ingress":[{"name":"edge","listen":listen.to_string(),"tls":certs.tls(),"routes":[{"sni":"tuic.example.test","type":"connection","target":{"type":"inbound","name":"tuic"}},{"sni":"hy2.example.test","alpn":"h3","type":"connection","target":{"type":"inbound","name":"hy2"}},{"alpn":"http/1.1","host":"tuic.example.test","type":"http","target":{"type":"upstream","origin":format!("http://{website}")}}],"h3":{"enabled":true}}]})).unwrap();
        let (stop, server) = start_server_with_config(config).await;

        // A QUIC-only connection route must not intercept TCP HTTP requests for the same SNI.
        let tcp = TcpStream::connect(listen).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]))
            .connect(ServerName::try_from("tuic.example.test").unwrap(),tcp).await.unwrap();
        tls.write_all(b"GET /status HTTP/1.1\r\nHost: tuic.example.test\r\nConnection: close\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        assert!(String::from_utf8_lossy(&response).contains("website|GET /status HTTP/1.1"));

        // Verify TCP and UDP loopback against both targets with existing clients, covering both UDP modes.
        for (kind, host, mode) in [
            ("tuic", "tuic.example.test", "native"),
            ("tuic", "tuic.example.test", "quic"),
            ("hysteria2", "hy2.example.test", "native"),
        ] {
            let mut node = serde_json::json!({
                "name":"remote", "type":kind, "server":listen.ip().to_string(),
                "port":listen.port(), "password":PASSWORD,"tls":{"sni":host,"skipCertVerify":true}
            });
            if kind != "hysteria2" {
                node["uuid"] = UUID.into();
                node["udpRelayMode"] = mode.into();
            }
            exercise(node).await;
        }

        stop.store(true, Ordering::Release);
        server.await.unwrap().unwrap();
        website_task.abort();
    }).await.unwrap();
}

#[tokio::test]
async fn cage_wire_tcp_udp_and_auth_failure_on_dedicated_listener_and_ingress() {
    use outbound::{Exit, Target};
    use std::time::Duration;

    tokio::time::timeout(Duration::from_secs(20), async {
        for shared in [false, true] {
            let certs = WildcardCertFiles::new(vec!["localhost".into()]);
            let addr = free_addr();
            let mut settings = serde_json::json!({"rules":["DOMAIN,blocked.example,REJECT","MATCH,DIRECT"],"tweak":{"tcp":{"notSentLowatBytes":if shared { 262144 } else { 0 }}},"inbounds":[{"name":"wire-in","type":"cage-wire","serviceId":"wire.example","users":[{"uuid":"550e8400-e29b-41d4-a716-446655440000","psk":"2d".repeat(32),"previousPsk":CABLE_PSK}],"ktls":{"enabled":true}}]});
            let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            // A clean UDP half-close drains pending replies through the association idle deadline.
            settings["tweak"]["connection"] = serde_json::json!({"udpIdleTimeoutMs": 1000});
            settings["dns"] = serde_json::json!({"upstreams":[{
                "name":"test","type":"udp","server":"127.0.0.1","port":dns.local_addr().unwrap().port()
            }]});
            let resolver = tokio::spawn(async move {
                let mut packet = [0; 4096];
                while let Ok((n, peer)) = dns.recv_from(&mut packet).await {
                    // NXDOMAIN, retaining the question, transaction ID and any EDNS options.
                    packet[2..4].copy_from_slice(&[0x81, 0x83]);
                    dns.send_to(&packet[..n], peer).await.unwrap();
                }
            });
            if shared {
                let mut tls = certs.tls();
                tls["alpnBySni"] = serde_json::json!({ "localhost": ["http/1.1"] });
                settings["inbounds"][0]["ktls"]["pipeSizeKiB"] = serde_json::json!(4);
                settings["ingress"] = serde_json::json!([{
                    "name": "edge", "listen": addr, "tls": tls,
                    "routes":[{"type":"http","host":"localhost","target":{"type":"inbound","name":"wire-in"}}]
                }]);
            } else {
                settings["inbounds"][0]["listen"] = serde_json::json!(addr);
                settings["inbounds"][0]["tls"] = certs.tls();
            }
            let (stop, server) = start_server_with_config(serde_json::from_value(settings).unwrap()).await;
            let mut node = serde_json::json!({
                "name": "wire", "type": "cage-wire", "server": "127.0.0.1",
                "port": addr.port(), "serviceId": "wire.example",
                "uuid": "550e8400-e29b-41d4-a716-446655440000", "psk": CABLE_PSK,
                "tls": {"sni": "localhost", "skipCertVerify": true},
                "prewarm": {"enabled": false}, "tcp":{"mode":"raw"}, "ktls": {"enabled": true}
            });
            let raw_engine = Engine::new(&serde_json::from_value(serde_json::json!({"tweak":{"tcp":{"notSentLowatBytes":131072}},"proxies":[node.clone()]})).unwrap()).unwrap();
            node["tcp"] = serde_json::json!({"mode":"chunked","rawEscalationBytes":1048576});
            let shaped_engine = Engine::new(&serde_json::from_value(serde_json::json!({"tweak":{"tcp":{"notSentLowatBytes":131072}},"proxies":[node]})).unwrap()).unwrap();
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = Target { host: "127.0.0.1".into(), port: tcp.local_addr().unwrap().port() };

            for (engine, size, consumed) in [
                (&raw_engine, u16::MAX as usize, true),
                (&raw_engine, u16::MAX as usize + 1, false),
                (&shaped_engine, u16::MAX as usize - 4, true),
                (&shaped_engine, u16::MAX as usize, false),
            ] {
                let expected = vec![0xa9; size];
                let echo = async {
                    let (mut peer, _) = tcp.accept().await.unwrap();
                    let mut upload = Vec::new();
                    peer.read_to_end(&mut upload).await.unwrap();
                    assert_eq!(upload, expected);
                    peer.write_all(&upload).await.unwrap();
                    peer.shutdown().await.unwrap();
                };
                let proxy = engine.proxy(0).unwrap();
                let client = async {
                    let connected = proxy.connect_tcp_with_initial(&target, Exit::default(), &expected).await.unwrap();
                    assert_eq!(connected.info.initial_upload_consumed(), consumed);
                    let mut stream = connected.io;
                    if !consumed {
                        stream.write_all(&expected).await.unwrap();
                    }
                    stream.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    stream.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, expected);
                };
                tokio::join!(echo, client);
                tokio::task::yield_now().await;
            }

            // Exercise the cutover while both write directions stay open, with enough raw
            // payload after the adaptive cutover to reach the kernel relay.
            let expected = vec![0xb7; 2 * 1024 * 1024];
            let echo = async {
                let (mut peer, _) = tcp.accept().await.unwrap();
                let mut opener = [0; 5];
                peer.read_exact(&mut opener).await.unwrap();
                assert_eq!(&opener, b"hello");
                peer.write_all(b"ready").await.unwrap();
                let mut upload = vec![0; expected.len()];
                peer.read_exact(&mut upload).await.unwrap();
                assert_eq!(upload, expected);
                peer.write_all(&upload).await.unwrap();
                peer.shutdown().await.unwrap();
            };
            let client = async {
                let mut stream = shaped_engine.proxy(0).unwrap()
                    .connect_tcp(&target, Exit::default()).await.unwrap();
                stream.write_all(b"hello").await.unwrap();
                stream.flush().await.unwrap();
                let mut ready = [0; 5];
                stream.read_exact(&mut ready).await.unwrap();
                assert_eq!(&ready, b"ready");
                stream.write_all(&expected).await.unwrap();
                stream.flush().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, expected);
                stream.shutdown().await.unwrap();
            };
            tokio::join!(echo, client);

            // Both endpoints may produce large payloads and half-close at the
            // same time; neither direction may wait for the other's EOF.
            for engine in [&raw_engine, &shaped_engine] {
                let upload = vec![0x39; 2 * 1024 * 1024];
                let download = vec![0x93; 3 * 1024 * 1024];
                let destination = async {
                    let (peer, _) = tcp.accept().await.unwrap();
                    let (mut read, mut write) = peer.into_split();
                    let receive = async {
                        let mut actual = Vec::new();
                        read.read_to_end(&mut actual).await.unwrap();
                        assert_eq!(actual, upload);
                    };
                    let send = async {
                        write.write_all(&download).await.unwrap();
                        write.shutdown().await.unwrap();
                    };
                    tokio::join!(receive, send);
                };
                let proxy = async {
                    let stream = engine.proxy(0).unwrap()
                        .connect_tcp(&target, Exit::default()).await.unwrap();
                    let (mut read, mut write) = tokio::io::split(stream);
                    let send = async {
                        write.write_all(&upload).await.unwrap();
                        write.shutdown().await.unwrap();
                    };
                    let receive = async {
                        let mut actual = Vec::new();
                        read.read_to_end(&mut actual).await.unwrap();
                        assert_eq!(actual, download);
                    };
                    tokio::join!(send, receive);
                };
                tokio::join!(destination, proxy);
            }

            let node = raw_engine.proxy(0).unwrap();
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket2::SockRef::from(&udp).set_send_buffer_size(64 * 1024).unwrap();
            let udp_target = Target { host: "127.0.0.1".into(), port: udp.local_addr().unwrap().port() };
            let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let other = Target { host: "127.0.0.1".into(), port: second.local_addr().unwrap().port() };
            let opening_payload_sizes = [0, 65_507];
            let echo = async {
                let mut buf = vec![0; 65_535];
                for _ in opening_payload_sizes {
                    let (received, association_peer) = udp.recv_from(&mut buf).await.unwrap();
                    udp.send_to(&buf[..received], association_peer).await.unwrap();
                    for _ in 0..2 {
                        let (received, peer) = udp.recv_from(&mut buf).await.unwrap();
                        assert_eq!(peer, association_peer);
                        udp.send_to(&buf[..received], peer).await.unwrap();
                    }
                }
            };
            let client = async {
                for size in opening_payload_sizes {
                    let session = if size == 0 {
                        node.connect_udp_target(&udp_target, Exit::default()).await.unwrap().io
                    } else {
                        let session = node.udp_session(Exit::default()).await.unwrap();
                        // A denied destination must not terminate a multi-target association.
                        session.send_to(&Target { host: "blocked.example".into(), port: 53 }, b"blocked").await.unwrap();
                        session.send_to(&other, b"second").await.unwrap();
                        let mut buf = [0; 32];
                        let (n, source) = second.recv_from(&mut buf).await.unwrap();
                        second.send_to(&buf[..n], source).await.unwrap();
                        assert_eq!(session.recv_from().await.unwrap(), (other.clone(), b"second".to_vec()));
                        session
                    };
                    let opening_payload = vec![0x5a; size];
                    let next_payload = vec![0x6b; 1200];
                    let (first, second) = tokio::join!(
                        session.send_to(&udp_target, &opening_payload),
                        session.send_to(&udp_target, &next_payload),
                    );
                    first.unwrap();
                    second.unwrap();
                    let mut replies = [
                        session.recv_from().await.unwrap(),
                        session.recv_from().await.unwrap(),
                    ];
                    let mut expected = [
                        (udp_target.clone(), opening_payload),
                        (udp_target.clone(), next_payload),
                    ];
                    replies.sort_unstable_by_key(|(_, payload)| payload.len());
                    expected.sort_unstable_by_key(|(_, payload)| payload.len());
                    assert_eq!(replies, expected);

                    let payload = b"next datagram";
                    session.send_to(&udp_target, payload).await.unwrap();
                    assert!(session.supports_half_close());
                    session.shutdown_send().await.unwrap();
                    assert_eq!(
                        session.recv_from().await.unwrap(),
                        (udp_target.clone(), payload.to_vec())
                    );
                }
            };
            tokio::join!(echo, client);

            // Send the first packet with OPEN. A second packet on the same
            // association must not be displaced by a replay of the first.
            let initial = async {
                let connected = node.connect_udp_with_initial(
                    outbound::UdpAssociation::Fixed, &udp_target, Exit::default(), b"first",
                ).await.unwrap();
                assert!(connected.info.initial_upload_consumed());
                connected.io.send_to(&udp_target, b"second").await.unwrap();
                assert_eq!(connected.io.recv_from().await.unwrap(), (udp_target.clone(), b"reply".to_vec()));
            };
            let receive = async {
                let mut buf = [0; 32];
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"first");
                let (n, next) = udp.recv_from(&mut buf).await.unwrap();
                assert_eq!((next, &buf[..n]), (peer, &b"second"[..]));
                udp.send_to(b"reply", peer).await.unwrap();
            };
            tokio::join!(initial, receive);

            let blocked = Target { host: "blocked.example".into(), port: 443 };
            let denied = node.connect_udp_target(&blocked, Exit::default()).await;
            assert!(matches!(denied, Err(outbound::Error::Connect(error)) if error.kind() == std::io::ErrorKind::PermissionDenied));
            let denied = node.connect_udp_with_initial(
                outbound::UdpAssociation::Fixed, &blocked, Exit::default(), b"denied",
            ).await;
            assert!(matches!(denied, Err(outbound::Error::Connect(error)) if error.kind() == std::io::ErrorKind::PermissionDenied));
            let result = node.connect_tcp(&blocked, Exit::default()).await;
            assert!(matches!(result, Err(outbound::Error::Connect(error)) if error.kind() == std::io::ErrorKind::PermissionDenied));

            let refused = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let refused_target = Target { host: "127.0.0.1".into(), port: refused.local_addr().unwrap().port() };
            drop(refused);
            let trace = outbound::timing::Trace::default();
            let failed = trace.scope(node.connect_tcp(&refused_target, Exit::default())).await;
            assert!(matches!(failed, Err(outbound::Error::Connect(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused));
            let snapshot = trace.snapshot();
            let link = snapshot.link.unwrap();
            assert_eq!(link.client_server, "connected");
            assert!(matches!(link.target_error, Some(outbound::link::Event::Failed { code, .. }) if code == "refused"));

            let malformed = Target { host: format!("{}.invalid", "x".repeat(64)), port: 443 };
            let trace = outbound::timing::Trace::default();
            let failed = trace.scope(node.connect_tcp(&malformed, Exit::default())).await;
            assert!(matches!(failed, Err(outbound::Error::Connect(error)) if error.kind() == io::ErrorKind::InvalidData));
            assert!(trace.snapshot().remote.is_empty());

            let dns_failure = Target { host: "missing.invalid".into(), port: 443 };
            let trace = outbound::timing::Trace::default();
            let failed = trace.scope(node.connect_tcp(&dns_failure, Exit::default())).await;
            assert!(matches!(failed, Err(outbound::Error::Connect(error)) if error.kind() == io::ErrorKind::NotFound));
            let snapshot = trace.snapshot();
            let link = snapshot.link.unwrap();
            assert_eq!(link.client_server, "connected");
            assert!(matches!(link.target_error, Some(outbound::link::Event::Failed { code, stage, .. }) if code == "notFound" && stage == "resolve"));
            assert!(snapshot.remote[0].stages.iter().any(|stage| stage.name == "resolve" && stage.status == "failed"));
            assert!(!snapshot.remote[0].stages.iter().any(|stage| stage.name == "tcp-connect"));

            resolver.abort();
            let mut invalid = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]))
                .connect(ServerName::try_from("localhost").unwrap(), TcpStream::connect(addr).await.unwrap())
                .await.unwrap();
            invalid.write_all(&[0;36]).await.unwrap();
            invalid.flush().await.unwrap();
            if shared {
                let mut reply = [0; 64];
                let n = tokio::time::timeout(Duration::from_secs(1), invalid.read(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
                let text = String::from_utf8_lossy(&reply[..n]);
                assert!(text.starts_with("HTTP/1.1 400"), "{text:?}");
            } else {
                let mut byte=[0];
                let closed=tokio::time::timeout(Duration::from_secs(1),invalid.read(&mut byte)).await.unwrap();
                assert!(!matches!(closed,Ok(n) if n>0));
            }
            stop.store(true, Ordering::Relaxed);
            server.await.unwrap().unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn cage_wire_server_first_payload_and_flow_quota_are_reported() {
    use outbound::{Exit, Target};
    use std::time::Duration;

    tokio::time::timeout(Duration::from_secs(8), async {
        let user_id = "test-wire-greeting-quota";
        let baseline = session::traffic::global().snapshot().into_iter()
            .find(|row| row.user_id == user_id);
        let certs = WildcardCertFiles::new(vec!["localhost".into()]);
        let addr = free_addr();
        let (stop, server) = start_server_with_config(serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"wire-in","type":"cage-wire","serviceId":"wire.example","listen":addr,"tls":certs.tls(),"users":[{"id":user_id,"uuid":"550e8400-e29b-41d4-a716-446655440000","psk":CABLE_PSK,"maxConnections":1}]}]})).unwrap()).await;
        let engine = Engine::new(&serde_json::from_value(serde_json::json!({
            "proxies": [{
                "name": "wire", "type": "cage-wire", "server": "127.0.0.1",
                "port": addr.port(), "serviceId": "wire.example",
                "uuid": "550e8400-e29b-41d4-a716-446655440000", "psk": CABLE_PSK,
                "tls": {"sni": "localhost", "skipCertVerify": true},
                "prewarm": {"enabled": false}, "tcp":{"initialPadding":"always"}
            }]
        })).unwrap()).unwrap();
        let node = engine.proxy(0).unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target { host: "127.0.0.1".into(), port: destination.local_addr().unwrap().port() };
        let expected = b"server sends first";
        let (connected, peer) = tokio::join!(
            node.connect_tcp(&target, Exit::default()),
            async {
                let (mut peer, _) = destination.accept().await.unwrap();
                peer.write_all(expected).await.unwrap();
                peer
            }
        );
        let mut client = connected.unwrap();
        let mut peer = peer;
        let mut greeting = [0; 18];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, expected);
        let trace = outbound::timing::Trace::default();
        let second = trace.scope(node.connect_tcp(&target, Exit::default())).await;
        assert!(matches!(second, Err(outbound::Error::Connect(error)) if error.kind() == io::ErrorKind::ResourceBusy));
        let link = trace.snapshot().link.unwrap();
        assert_eq!(link.client_server, "connected");
        assert!(matches!(link.target_error, Some(outbound::link::Event::Failed { code, .. }) if code == "quotaExceeded"));

        // The rejected request must not affect the already admitted stream.
        client.write_all(b"upload").await.unwrap();
        client.shutdown().await.unwrap();
        let mut upload = Vec::new();
        peer.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, b"upload");
        peer.write_all(b"final").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"final");
        stop.store(true, Ordering::Relaxed);
        server.await.unwrap().unwrap();
        let usage = session::traffic::global().snapshot().into_iter()
            .find(|row| row.user_id == user_id).unwrap();
        assert_eq!(usage.rx_bytes - baseline.as_ref().map_or(0, |row| row.rx_bytes), 6);
        assert_eq!(usage.tx_bytes - baseline.as_ref().map_or(0, |row| row.tx_bytes), 23);
    }).await.unwrap();
}

#[tokio::test]
async fn wire_shared_website_and_node_admission_before_target() {
    use cage_wire::{
        client::{Client, Config},
        wire::*,
    };
    use outbound::{Exit, Target};
    let test = async {
        let certs = WildcardCertFiles::new(vec!["wire.local".into(), "site.local".into()]);
        let direct = free_addr();
        let shared = free_addr();
        let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = Target {
            host: "127.0.0.1".into(),
            port: echo.local_addr().unwrap().port(),
        };
        let mut shared_tls = certs.tls();
        shared_tls["alpnBySni"] = serde_json::json!({ "wire.local": ["http/1.1"] });
        let config: engine::ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"tweak":{"inbound":{"maxFlows":1}},"inbounds":[{"name":"wire-direct","type":"cage-wire","listen":direct,"tls":certs.tls(),"serviceId":"local-wire","users":[{"uuid":"550e8400-e29b-41d4-a716-446655440000","psk":CABLE_PSK}],"reuse":{"drainGraceSecs":1}},{"name":"wire-shared","type":"cage-wire","serviceId":"local-wire","users":[{"uuid":"550e8400-e29b-41d4-a716-446655440000","psk":CABLE_PSK}],"reuse":{"drainGraceSecs":1}}],"ingress":[{"name":"edge","listen":shared,"tls":shared_tls,"routes":[{"host":"wire.local","type":"http","target":{"type":"inbound","name":"wire-shared"}}],"fallback":format!("http://{}", fallback.local_addr().unwrap())}]}))
        .unwrap();
        config.validate().unwrap();
        let (stop, server) = start_server_with_config(config).await;
        let uuid = outbound::parse_uuid("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let psk = cage_wire::parse_psk(CABLE_PSK).unwrap();
        let make_client = |addr: SocketAddr| {
            Client::new(
                Target {
                    host: "127.0.0.1".into(),
                    port: addr.port(),
                },
                "local-wire".into(),
                uuid,
                psk,
                transport::Tls {
                    server_name: Some("wire.local".into()),
                    verify_name: None,
                    // Browser-like dual ALPN works seamlessly with alpnBySni.
                    alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                    skip_cert_verify: true,
                    client_fingerprint: None,
                    ech: None,
                },
                true,
                None,
                None,
                Config {
                    min_idle: 0,
                    open_timeout: Duration::from_secs(2),
                    ..Default::default()
                },
            )
            .unwrap()
        };

        // Verify alpnBySni negotiates h2 on site.local and http/1.1 on wire.local on the same port.
        let dual_connector =
            tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2", b"http/1.1"]));
        {
            let h2_tls = dual_connector
                .connect(
                    "site.local".try_into().unwrap(),
                    TcpStream::connect(shared).await.unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(h2_tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let h1_tls = dual_connector
                .connect(
                    "wire.local".try_into().unwrap(),
                    TcpStream::connect(shared).await.unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(h1_tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        }

        // A partial warm OPEN must leave the node slot available to another inbound.
        let tcp = TcpStream::connect(direct).await.unwrap();
        let mut stalled = dual_connector
            .connect("wire.local".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let binding = stalled
            .get_ref()
            .1
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .unwrap();
        let ctx = context("local-wire", &binding);
        let proof = AuthProof::new(
            &uuid,
            &user_key(&uuid, &psk),
            &binding,
            &ctx,
            AuthMode::Standby,
            0,
        )
        .unwrap();
        let envelope = proof.encode_http_envelope("wire.local", "/", DEFAULT_AUTH_HEADER);
        stalled.write_all(&envelope).await.unwrap();
        stalled.flush().await.unwrap();
        let mut settings = [0; SETTINGS_LEN];
        stalled.read_exact(&mut settings).await.unwrap();
        let settings = proof.parse_settings(settings, AuthMode::Standby).unwrap();
        assert!(settings.ttl > 0);
        stalled.read_exact(&mut vec![0; usize::from(settings.pad_len)]).await.unwrap();
        let open = OpenRequest {
            pad_len: 8,
            seq: 1,
            mode: Mode::TcpChunked,
            flags: 0,
            target: Some(dest.clone()),
        }
        .encode()
        .unwrap();
        stalled.write_all(&open[..OPEN_LEN]).await.unwrap();
        stalled.flush().await.unwrap();
        let shared_client = make_client(shared);
        let holder = make_client(shared);
        let mut held = holder.open_tcp(dest.clone(), Exit::default(), b"").await.unwrap();
        let (mut target, _) = echo.accept().await.unwrap();
        // OPEN_OK plus the target accept synchronize the quota assertion.
        stalled.write_all(&open[OPEN_LEN..]).await.unwrap();
        stalled.flush().await.unwrap();
        let mut response = [0; RESPONSE_LEN];
        stalled.read_exact(&mut response).await.unwrap();
        assert_eq!(response[4], Status::QuotaExceeded as u8);
        assert_ne!(u16::from_be_bytes([response[6], response[7]]) & NO_TARGET_ATTEMPT, 0);
        let failure = shared_client
            .open_tcp(dest.clone(), Exit::default(), b"")
            .await
            .err()
            .expect("node flow quota");
        assert_eq!(failure.error.kind(), io::ErrorKind::ResourceBusy);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), echo.accept())
                .await
                .is_err()
        );
        drop(stalled);
        held.opened.flow.shutdown().await.unwrap();
        target.read_to_end(&mut Vec::new()).await.unwrap();
        target.shutdown().await.unwrap();
        held.opened.flow.read_to_end(&mut Vec::new()).await.unwrap();
        held.finish(true).await.unwrap();

        let target_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut tcp, _) = echo.accept().await.unwrap();
                let mut data = Vec::new();
                tcp.read_to_end(&mut data).await.unwrap();
                tcp.write_all(&data).await.unwrap();
                tcp.shutdown().await.unwrap();
            }
        });
        // Shared ingress supports cold open and sequential reuse.
        for i in 0..2 {
            let mut opened = shared_client
                .open_tcp(dest.clone(), Exit::default(), b"hello")
                .await
                .unwrap();
            assert_eq!(
                opened.source,
                if i == 0 {
                    cage_wire::client::CarrierSource::Cold
                } else {
                    cage_wire::client::CarrierSource::Recycled
                }
            );
            opened.opened.flow.shutdown().await.unwrap();
            let mut result = Vec::new();
            opened.opened.flow.read_to_end(&mut result).await.unwrap();
            assert_eq!(result, b"hello");
            assert!(opened.finish(true).await.unwrap());
        }
        // Standalone and shared listeners use the same request format.
        let direct_client = make_client(direct);
        {
            let mut opened = direct_client
                .open_tcp(dest.clone(), Exit::default(), b"direct-ok")
                .await
                .unwrap();
            opened.opened.flow.shutdown().await.unwrap();
            let mut result = Vec::new();
            opened.opened.flow.read_to_end(&mut result).await.unwrap();
            assert_eq!(result, b"direct-ok");
            assert!(opened.finish(true).await.unwrap());
        }
        target_task.await.unwrap();

        // The bytes after an authenticated handshake are Wire data on both listeners.
        for address in [shared, direct] {
            for framing in [
                "Content-Length: 0\r\n",
                "Content-Length: invalid\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Transfer-Encoding: invalid\r\n",
                "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            ] {
                let mut stream = dual_connector
                    .connect(
                        "wire.local".try_into().unwrap(),
                        TcpStream::connect(address).await.unwrap(),
                    )
                    .await
                    .unwrap();
                let binding = stream
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], EXPORTER_LABEL, None)
                    .unwrap();
                let ctx = context("local-wire", &binding);
                let proof = AuthProof::new(
                    &uuid,
                    &user_key(&uuid, &psk),
                    &binding,
                    &ctx,
                    AuthMode::Standby,
                    3,
                )
                .unwrap();
                let req = format!(
                    "GET / HTTP/1.1\r\nHost: wire.local\r\nAuthorization: Bearer {}\r\n{framing}\r\npad",
                    proof.encode_b64()
                );
                stream.write_all(req.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();
                let mut settings = [0; SETTINGS_LEN];
                stream.read_exact(&mut settings).await.unwrap();
                let settings = proof.parse_settings(settings, AuthMode::Standby).unwrap();
                assert!(settings.ttl > 0);
            }
        }

        // Malformed short probe receives immediate HTTP 400 from hyper (no 5s Wire preauth stall).
        {
            let mut probe = dual_connector
                .connect(
                    "wire.local".try_into().unwrap(),
                    TcpStream::connect(shared).await.unwrap(),
                )
                .await
                .unwrap();
            probe.write_all(b"BAD\r\n").await.unwrap();
            probe.flush().await.unwrap();
            let mut resp = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_millis(500), probe.read(&mut resp))
                .await
                .expect("immediate 400 without preauth timeout")
                .unwrap();
            assert!(
                std::str::from_utf8(&resp[..n])
                    .unwrap()
                    .starts_with("HTTP/1.1 400")
            );
        }

        // Ordinary HTTP requests to the same hostname reach the website fallback cleanly.
        let bad_authorization = format!("Bearer {}", "A".repeat(AUTH_B64_LEN));
        let bad_credentials = format!(
            "GET / HTTP/1.1\r\nHost: wire.local\r\nAuthorization: {bad_authorization}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        );
        for (request, body) in [
            ("GET / HTTP/1.0\r\n\r\n", ""),
            (
                "GET /website HTTP/1.1\r\nHost: wire.local\r\nConnection: close\r\n\r\n",
                "",
            ),
            (bad_credentials.as_str(), "hello"),
        ] {
            let tcp = TcpStream::connect(shared).await.unwrap();
            let mut browser = dual_connector
                .connect("wire.local".try_into().unwrap(), tcp)
                .await
                .unwrap();
            let website = async {
                let (mut stream, _) = fallback.accept().await.unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    headers.push(stream.read_u8().await.unwrap());
                }
                let path = request.split_whitespace().nth(1).unwrap();
                let headers = String::from_utf8(headers).unwrap();
                assert!(headers.starts_with(&format!("GET {path} ")));
                if !body.is_empty() {
                    assert!(headers.lines().any(|line| {
                        line.split_once(": ").is_some_and(|(name, value)| {
                            name.eq_ignore_ascii_case("authorization") && value == bad_authorization
                        })
                    }));
                    let mut received = vec![0; body.len()];
                    stream.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, body.as_bytes());
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nsite",
                    )
                    .await
                    .unwrap();
            };
            let visit = async {
                for part in request.as_bytes().chunks(13) {
                    browser.write_all(part).await.unwrap();
                    browser.flush().await.unwrap();
                }
                let mut response = Vec::new();
                while !response.ends_with(b"site") {
                    response.push(browser.read_u8().await.unwrap());
                }
            };
            tokio::join!(website, visit);
        }
        // A valid Wire token accompanied by an invalid duplicate must still be HTTP.
        let tcp = TcpStream::connect(shared).await.unwrap();
        let mut duplicate = dual_connector
            .connect("wire.local".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let binding = duplicate
            .get_ref()
            .1
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .unwrap();
        let ctx = context("local-wire", &binding);
        let proof = AuthProof::new(
            &uuid,
            &user_key(&uuid, &psk),
            &binding,
            &ctx,
            AuthMode::Standby,
            0,
        )
        .unwrap();
        let expected = format!("bEaReR {}", proof.encode_b64());
        let request = format!(
            "GET / HTTP/1.1\r\nHost: wire.local\r\nAuthorization: {expected}\r\naUtHoRiZaTiOn: invalid\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        duplicate.write_all(request.as_bytes()).await.unwrap();
        duplicate.flush().await.unwrap();
        let website = async {
            let (mut stream, _) = fallback.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let head = std::str::from_utf8(&head).unwrap();
            let values = head
                .lines()
                .filter_map(|line| line.split_once(": "))
                .filter_map(|(name, value)| {
                    name.eq_ignore_ascii_case("authorization").then_some(value)
                })
                .collect::<Vec<_>>();
            assert_eq!(values, [expected.as_str(), "invalid"]);
            let mut received = [0; 5];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"hello");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        };
        let visit = async {
            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\n") {
                response.push(duplicate.read_u8().await.unwrap());
            }
            assert!(response.starts_with(b"HTTP/1.1 200"));
        };
        tokio::join!(website, visit);

        drop(shared_client);
        drop(direct_client);
        stop.store(true, Ordering::Release);
        server.await.unwrap().unwrap();
    };
    tokio::time::timeout(Duration::from_secs(15), test)
        .await
        .unwrap();
}

#[tokio::test]
async fn shared_website_survives_wire_admission_limits_and_draining() {
    use cage_wire::wire::{
        AuthMode, AuthProof, DEFAULT_AUTH_HEADER, EXPORTER_LABEL, SETTINGS_LEN, context, user_key,
    };
    use tokio_rustls::{TlsConnector, client::TlsStream};

    let certs = WildcardCertFiles::new(vec!["localhost".into()]);
    let direct = free_addr();
    let shared = free_addr();
    let (site, site_task) = start_mock_http_backend("website").await;
    let mut shared_tls = certs.tls();
    shared_tls["alpnBySni"] = serde_json::json!({ "localhost": ["http/1.1"] });
    let config: ProxyConfig = serde_json::from_value(serde_json::json!({"inbounds":[{"name":"wire","type":"cage-wire","serviceId":"localhost","users":[{"uuid":UUID,"psk":CABLE_PSK}],"limits":{"maxCarriers":2,"maxPreauth":1}}],"ingress":[{"name":"edge","listen":shared,"tls":shared_tls,"routes":[{"host":"localhost","type":"http","target":{"type":"inbound","name":"wire"}}],"fallback":format!("http://{site}")}]}))
    .unwrap();
    let inbound = &config.inbounds[0];
    let users = protocol_listener::build_static_user_registry(inbound).unwrap();
    let handler = Arc::new(protocol_listener::wire_handler(inbound, users.clone(), None).unwrap());
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    let mut dedicated_config = inbound.clone();
    dedicated_config.listen = vec![direct];
    dedicated_config.tls = serde_json::from_value::<engine::InboundConfig>(serde_json::json!({"name":"wire","type":"cage-wire","serviceId":"localhost","users":[],"tls":certs.tls()})).unwrap().tls;
    let dedicated = protocol_listener::bind_with_wire(
        &dedicated_config,
        Default::default(),
        None,
        None,
        Some(handler.clone()),
    )
    .await
    .unwrap();
    let target = ingress::InboundTarget::build_with_wire(
        inbound,
        users,
        tx.clone(),
        None,
        Some(handler.clone()),
    )
    .unwrap();
    let targets = HashMap::from([("wire".into(), Arc::new(target))]);
    let live = LiveEngine::new(Arc::new(Engine::new(&config).unwrap()), 0);
    let listener = ingress::Listener::bind_all(
        &config.ingress[0],
        &config.inbounds,
        &targets,
        None,
        Default::default(),
        (&live, Default::default()),
    )
    .await
    .unwrap()
    .pop()
    .unwrap();
    let dedicated_task = tokio::spawn(async move { dedicated.serve(tx).await });
    let shared_task = tokio::spawn(listener.serve());

    let connect = |addr| async move {
        TlsConnector::from(insecure_tls_client(&[b"h2", b"http/1.1"]))
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap()
    };
    async fn standby(stream: &mut TlsStream<TcpStream>) -> std::io::Result<()> {
        let uuid = outbound::parse_uuid(UUID).unwrap();
        let key = user_key(&uuid, &cage_wire::parse_psk(CABLE_PSK).unwrap());
        let binding = stream
            .get_ref()
            .1
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .unwrap();
        let ctx = context("localhost", &binding);
        let proof = AuthProof::new(&uuid, &key, &binding, &ctx, AuthMode::Standby, 0)?;
        let envelope = proof.encode_http_envelope("localhost", "/", DEFAULT_AUTH_HEADER);
        stream.write_all(&envelope).await?;
        stream.flush().await?;
        let mut settings = [0; SETTINGS_LEN];
        stream.read_exact(&mut settings).await?;
        assert!(proof.parse_settings(settings, AuthMode::Standby)?.ttl > 0);
        Ok(())
    }
    let check = || async {
        let mut browser = connect(shared).await;
        browser
            .write_all(b"GET /check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        browser.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("website|GET /check"));
        assert!(standby(&mut connect(shared).await).await.is_err());
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        // A completed dedicated TLS handshake holds the only preauth slot.
        let mut first = connect(direct).await;
        check().await;
        standby(&mut first).await.unwrap();
        // Both authenticated idle carriers now hold the physical quota.
        let mut second = connect(shared).await;
        standby(&mut second).await.unwrap();
        check().await;
        // Drain with no quota pressure; a new HTTP request still reaches the site.
        assert!(handler.wait_drained().await);
        check().await;
    })
    .await
    .unwrap();
    dedicated_task.abort();
    shared_task.abort();
    site_task.abort();
}

#[tokio::test]
async fn unified_three_stage_auth_and_query_path_on_shared_ingress() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let certs = WildcardCertFiles::new(vec!["edge.example.test".into(), "wire.example.test".into()]);
        let listen = free_addr();
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let (fb_tx, mut fb_rx) = tokio::sync::mpsc::channel::<(String, Vec<u8>)>(16);
        let fb_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = fallback_listener.accept().await {
                let fb_tx = fb_tx.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let head_end = loop {
                        let Ok(n) = stream.read(&mut buf).await else { return };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                    let content_len = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while raw.len() < head_end + content_len {
                        let Ok(n) = stream.read(&mut buf).await else { return };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    let body = raw[head_end..].to_vec();
                    let _ = fb_tx.send((head, body)).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfb-site",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let current_psk = "aa".repeat(32);
        let rotated_psk = CABLE_PSK;
        let mut tls_cfg = certs.tls();
        tls_cfg["alpnBySni"] = serde_json::json!({ "wire.example.test": ["http/1.1"] });
        let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({
            "rules": ["MATCH,DIRECT"],
            "inbounds": [
                {
                    "name": "wire-q",
                    "type": "cage-wire",
                    "serviceId": "wire.example.test",
                    "path": "/wire?v=1",
                    "users": [{"uuid": UUID, "psk": current_psk, "previousPsk": rotated_psk}]
                },
                {
                    "name": "cable-q",
                    "type": "cage-cable",
                    "serviceId": "edge.example.test",
                    "path": "/cable?v=1",
                    "access": ["direct", "cdn"],
                    "users": [{"uuid": UUID, "psk": current_psk, "previousPsk": rotated_psk}]
                }
            ],
            "ingress": [{
                "name": "edge",
                "listen": listen.to_string(),
                "tls": tls_cfg,
                "h3": {"enabled": true},
                "routes": [
                    {
                        "host": "wire.example.test",
                        "path": {"type": "exact", "value": "/wire?v=1"},
                        "type": "http",
                        "target": {"type": "inbound", "name": "wire-q"}
                    },
                    {
                        "host": "edge.example.test",
                        "path": {"type": "exact", "value": "/cable?v=1"},
                        "type": "http",
                        "target": {"type": "inbound", "name": "cable-q"}
                    }
                ],
                "fallback": format!("http://{fallback_addr}")
            }]
        }))
        .unwrap();
        // The public schema does not expose this server-side test restriction.
        config.inbounds.iter_mut().find(|inbound| inbound.name == "cable-q")
            .unwrap().allow_inner_aes_gcm = Some(false);
        config.validate().unwrap();
        let (stop, server) = start_server_with_config(config).await;

        let uuid = outbound::parse_uuid(UUID).unwrap();
        let psk_bytes = cage_cable::parse_psk(rotated_psk).unwrap();

        // --- 1. Stage 1 (Unrecognized) on Cable H2 & H3 & WSS and Wire H1 passes through unmodified to ingress.fallback ---
        {
            let tcp = TcpStream::connect(listen).await.unwrap();
            let tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]))
                .connect(ServerName::try_from("edge.example.test").unwrap(), tcp)
                .await
                .unwrap();
            let exporter = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], cage_cable::server::EXPORTER_LABEL, None)
                .unwrap();
            let (mut h2_cli, h2_conn) = h2::client::handshake(tls).await.unwrap();
            let h2_drv = tokio::spawn(h2_conn);

            let req1 = http::Request::post("https://edge.example.test/cable?v=1")
                .header("content-type", "application/grpc")
                .header("content-length", "9")
                .header("authorization", "Bearer stage1-ordinary-token")
                .body(())
                .unwrap();
            let (res1, mut send1) = h2_cli.send_request(req1, false).unwrap();
            send1
                .send_data(Bytes::from_static(b"h2-body-1"), true)
                .unwrap();
            assert_eq!(res1.await.unwrap().status(), http::StatusCode::OK);
            let (seen_head, seen_body) = fb_rx.recv().await.unwrap();
            assert!(
                seen_head
                    .to_ascii_lowercase()
                    .contains("post /cable?v=1 http/1.1\r\n"),
                "{seen_head}"
            );
            assert!(
                seen_head
                    .to_ascii_lowercase()
                    .contains("\r\nauthorization: bearer stage1-ordinary-token\r\n"),
                "{seen_head}"
            );
            assert_eq!(seen_body, b"h2-body-1");

            // --- 2. Stage 2 (RecognizedInvalid) on Cable Direct H2 (rotated previousPsk recognized, AES-GCM disallowed) -> local 404, NO fallback! ---
            let ctx = cage_cable::crypto::direct_ctx("edge.example.test", &exporter).unwrap();
            let key = cage_cable::crypto::user_key(&psk_bytes, &uuid);
            let stage2_token = cage_cable::auth::encode_token(
                &uuid,
                &key,
                &ctx,
                [0x11; 16],
                cage_cable::auth::TokenMeta {
                    mode: cage_cable::Mode::Direct,
                    aes256_gcm: true,
                    ts_or_stream_id: 3,
                },
                &[],
            )
            .unwrap();
            let req2 = http::Request::post("https://edge.example.test/cable?v=1")
                .header("content-type", "application/grpc")
                .header("authorization", cage_cable::auth::encode_bearer(&stage2_token))
                .body(())
                .unwrap();
            let (res2, mut send2) = h2_cli.send_request(req2, false).unwrap();
            send2
                .send_data(Bytes::from_static(b"never-forwarded"), true)
                .unwrap();
            let res2 = res2.await.unwrap();
            assert_eq!(res2.status(), http::StatusCode::NOT_FOUND);
            assert!(res2.headers().contains_key(http::header::DATE));
            assert_eq!(res2.headers()[http::header::CONTENT_LENGTH], "0");
            assert!(fb_rx.try_recv().is_err());
            h2_drv.abort();
        }

        // --- 3. Stage 2 (RecognizedInvalid) on Wire HTTP/1.1 (rotated previousPsk recognized, invalid AuthMeta pad_len > 2048) -> local 404, NO fallback! ---
        {
            let tcp = TcpStream::connect(listen).await.unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]))
                .connect(ServerName::try_from("wire.example.test").unwrap(), tcp)
                .await
                .unwrap();
            let binding = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], cage_wire::EXPORTER_LABEL, None)
                .unwrap();
            let ctx = cage_wire::wire::context("wire.example.test", &binding);
            let ukey = cage_wire::wire::user_key(&uuid, &psk_bytes);
            let raw_token = cage_wire::wire::AuthProof::seal_raw_meta(
                &uuid,
                &ukey,
                &binding,
                &ctx,
                [0x01, 0x00, (5000u16 >> 8) as u8, (5000u16 & 0xFF) as u8],
            );
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw_token);
            let req = format!(
                "GET /wire?v=1 HTTP/1.1\r\nHost: wire.example.test\r\nAuthorization: Bearer {b64}\r\n\r\nextra"
            );
            tls.write_all(req.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            let resp_text = String::from_utf8_lossy(&resp);
            assert!(resp_text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{resp_text}");
            assert!(resp_text.to_ascii_lowercase().contains("\r\nconnection: close\r\n"));
            assert!(fb_rx.try_recv().is_err());
        }

        // --- 4. Stage 2 (RecognizedInvalid) on Cable Direct WSS over HTTP/1.1 -> local 404, NO fallback! ---
        {
            let tcp = TcpStream::connect(listen).await.unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]))
                .connect(ServerName::try_from("edge.example.test").unwrap(), tcp)
                .await
                .unwrap();
            let exporter = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], cage_cable::server::EXPORTER_LABEL, None)
                .unwrap();
            let ctx = cage_cable::crypto::direct_ws_ctx("edge.example.test", &exporter).unwrap();
            let key = cage_cable::crypto::user_key(&psk_bytes, &uuid);
            let bad_ws_token = cage_cable::auth::encode_token(
                &uuid,
                &key,
                &ctx,
                [0x22; 16],
                cage_cable::auth::TokenMeta {
                    mode: cage_cable::Mode::Direct,
                    aes256_gcm: false,
                    ts_or_stream_id: 2, // Direct WSS is always bound to stream 1.
                },
                &[],
            )
            .unwrap();
            let req = format!(
                "GET /cable?v=1 HTTP/1.1\r\nHost: edge.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: {}\r\n\r\n",
                cage_cable::auth::encode_bearer(&bad_ws_token)
            );
            tls.write_all(req.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            // Verify the complete local HTTP response before TLS teardown.
            let (resp, extra) = http_proxy::server::read_http_head(&mut tls).await.unwrap();
            assert!(extra.is_empty());
            let resp_text = String::from_utf8_lossy(&resp);
            assert!(resp_text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{resp_text}");
            assert!(resp_text.to_ascii_lowercase().contains("\r\nconnection: close\r\n"));
            assert!(resp_text.to_ascii_lowercase().contains("\r\ncontent-length: 0"));
            assert!(fb_rx.try_recv().is_err());
        }

        // --- 5. Stage 3 (Accepted) end-to-end TCP relay with rotated previousPsk + query-bearing paths across Wire, Cable H2, Cable WSS, and Cable H3 ---
        relay_tcp_via_outbound(serde_json::json!({
            "name": "wire-rot",
            "type": "cage-wire",
            "server": listen.ip().to_string(),
            "port": listen.port(),
            "uuid": UUID,
            "psk": rotated_psk,
            "serviceId": "wire.example.test",
            "path": "/wire?v=1",
            "tls": {"sni": "wire.example.test", "skipCertVerify": true}
        }))
        .await;

        for carrier in ["h2", "ws", "h3"] {
            relay_tcp_via_outbound(serde_json::json!({
                "name": format!("cable-{carrier}"),
                "type": "cage-cable",
                "server": listen.ip().to_string(),
                "port": listen.port(),
                "uuid": UUID,
                "psk": rotated_psk,
                "serviceId": "edge.example.test",
                "path": "/cable?v=1",
                "access": "direct",
                "carrier": carrier,
                "innerCipher": "chacha20",
                "tls": {"sni": "edge.example.test", "skipCertVerify": true}
            }))
            .await;
        }

        stop.store(true, Ordering::Release);
        server.await.unwrap().unwrap();
        fb_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cage_wire_udp_padded_fast_path_multi_and_counter_continuity() {
    use cage_wire::{
        carrier::{ClientCarrier, ClientEnvelope},
        wire::*,
    };
    use outbound::Target;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn encode_target(out: &mut Vec<u8>, target: &Target) {
        let ip: std::net::Ipv4Addr = target.host.parse().unwrap();
        out.push(1);
        out.extend_from_slice(&ip.octets());
        out.extend_from_slice(&target.port.to_be_bytes());
    }

    fn encode_ordinary(target: Option<&Target>, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        if let Some(target) = target {
            encode_target(&mut out, target);
        }
        out.extend_from_slice(payload);
        out
    }

    fn encode_padded(target: Option<&Target>, payload: &[u8], pad: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xFFFEu16.to_be_bytes());
        out.extend_from_slice(&(pad.len() as u16).to_be_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        if let Some(target) = target {
            encode_target(&mut out, target);
        }
        out.extend_from_slice(payload);
        out.extend_from_slice(pad);
        out
    }

    let test = async {
        let certs = WildcardCertFiles::new(vec!["wire.local".into()]);
        let direct = free_addr();
        let udp1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target1 = Target {
            host: "127.0.0.1".into(),
            port: udp1.local_addr().unwrap().port(),
        };
        let target2 = Target {
            host: "127.0.0.1".into(),
            port: udp2.local_addr().unwrap().port(),
        };

        let config: engine::ProxyConfig = serde_json::from_value(serde_json::json!({
            "rules": ["MATCH,DIRECT"],
            "inbounds": [{
                "name": "wire-direct",
                "type": "cage-wire",
                "listen": direct,
                "tls": certs.tls(),
                "serviceId": "local-wire",
                "users": [{
                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "psk": CABLE_PSK
                }],
                "reuse": {"drainGraceSecs": 1}
            }]
        }))
        .unwrap();
        config.validate().unwrap();
        let (stop, server) = start_server_with_config(config).await;

        let uuid = outbound::parse_uuid("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let psk = cage_wire::parse_psk(CABLE_PSK).unwrap();
        let user = user_key(&uuid, &psk);
        let tls_cfg = transport::Tls {
            server_name: Some("wire.local".into()),
            verify_name: None,
            alpn: vec![b"http/1.1".to_vec()],
            skip_cert_verify: true,
            client_fingerprint: None,
            ech: None,
        };
        let tls_client = transport::TlsClient::new_for_wire(&tls_cfg, false).unwrap();
        let dial_wire = || {
            let tls_client = tls_client.clone();
            async move {
                let dst = Target {
                    host: direct.ip().to_string(),
                    port: direct.port(),
                };
                let mut req = transport::TcpTlsRequest::new(&dst, "wire.local");
                req.exporter = Some(EXPORTER_LABEL);
                tls_client
                    .dial_tcp(req, None, outbound::Exit::default())
                    .await
                    .unwrap()
            }
        };

        // --- A. Fixed-target fast path (cold INITIAL_OPEN):
        //        padded #1 consumed before OPEN_OK -> #2..#8 interleaved -> #9 padded rejected! ---
        {
            let first_frame = encode_padded(None, b"first", &[0xaa; 32]);
            let open = OpenRequest {
                seq: 1,
                mode: Mode::UdpFixed,
                pad_len: 0,
                flags: 0,
                target: Some(target1.clone()),
            };
            let mut opened = ClientCarrier::inline(
                dial_wire().await,
                "local-wire",
                &uuid,
                &user,
                ClientEnvelope::new("wire.local"),
                open,
                &first_frame,
                None,
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
            .await
            .unwrap();
            assert_eq!(opened.initial_consumed, first_frame.len());

            // Verify upstream received ONLY the 5-byte UDP payload (no padding).
            let mut buf = [0u8; 64];
            let (n, peer) = udp1.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"first");
            udp1.send_to(b"ack-1", peer).await.unwrap();

            // Read ordinary reply from server.
            let mut hdr = [0u8; 2];
            opened.flow.read_exact(&mut hdr).await.unwrap();
            assert_eq!(u16::from_be_bytes(hdr), 5);
            let mut reply = [0u8; 5];
            opened.flow.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ack-1");

            // Send datagrams #2..#8 (interleaved ordinary/padded/empty, with #8 padded).
            let packets: Vec<(Vec<u8>, bool)> = vec![
                (b"p2".to_vec(), false),
                (vec![], true),
                (b"p4".to_vec(), true),
                (vec![], false),
                (b"p6".to_vec(), false),
                (b"p7".to_vec(), true),
                (b"p8".to_vec(), true),
            ];
            for (payload, padded) in &packets {
                let frame = if *padded {
                    encode_padded(None, payload, &[0xbb; 11])
                } else {
                    encode_ordinary(None, payload)
                };
                opened.flow.write_all(&frame).await.unwrap();
                opened.flow.flush().await.unwrap();
                let (n, from) = udp1.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, peer);
                assert_eq!(&buf[..n], payload.as_slice());
            }

            // Business traffic accounting MUST count only UDP payload bytes (5 + 2 + 0 + 2 + 0 + 2 + 2 + 2 = 15 B),
            // excluding sentinel, pad_len, dgram_len, and padding bytes.
            let snap = session::SessionManager::global().snapshot();
            let item = snap
                .active
                .iter()
                .chain(snap.closed.iter())
                .find(|c| c.flow.target_port == target1.port)
                .expect("tracked fixed UDP connection");
            assert_eq!(item.upload_bytes, 15);
            assert_eq!(item.download_bytes, 5);

            // Datagram #9 padded MUST be rejected by server (proves initial_rx_count = 1 handoff!).
            let illegal9 = encode_padded(None, b"bad9", &[0xcc; 4]);
            opened.flow.write_all(&illegal9).await.unwrap();
            opened.flow.flush().await.unwrap();
            let mut eof = [0u8; 1];
            let read = opened.flow.read(&mut eof).await;
            assert!(
                matches!(read, Ok(0) | Err(_)),
                "expected server to close carrier on 9th padded fixed datagram, got {read:?}"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(50), udp1.recv_from(&mut buf))
                    .await
                    .is_err(),
                "illegal 9th padded datagram must not reach upstream"
            );
        }

        // --- B. Fixed-target fast path (warm STANDBY) with > 8 KiB padded initial frame (10,518 B) ---
        {
            let standby = ClientCarrier::authenticate_standby(
                dial_wire().await,
                "local-wire",
                &uuid,
                &user,
                ClientEnvelope::new("wire.local"),
                0,
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
            .await
            .unwrap();
            let big_payload = vec![0x4d; 10_000];
            let big_frame = encode_padded(None, &big_payload, &[0xee; 512]);
            assert_eq!(big_frame.len(), 10_518);
            let open = OpenRequest {
                seq: 1,
                mode: Mode::UdpFixed,
                pad_len: 0,
                flags: 0,
                target: Some(target1.clone()),
            };
            let mut opened = standby
                .open(
                    open,
                    &big_frame,
                    None,
                    tokio::time::Instant::now() + Duration::from_secs(3),
                )
                .await
                .unwrap();
            let mut big_buf = vec![0u8; 12_000];
            let (n, peer) = udp1.recv_from(&mut big_buf).await.unwrap();
            assert_eq!(n, big_payload.len());
            assert_eq!(&big_buf[..n], big_payload.as_slice());
            udp1.send_to(b"big-ok", peer).await.unwrap();
            let mut reply_frame = [0u8; 8];
            opened.flow.read_exact(&mut reply_frame).await.unwrap();
            assert_eq!(&reply_frame, b"\x00\x06big-ok");
            opened.flow.shutdown().await.unwrap();
        }

        // --- C. Fixed-target pre-dial 9th padded frame rejected during setup ---
        {
            let mut standby = ClientCarrier::authenticate_standby(
                dial_wire().await,
                "local-wire",
                &uuid,
                &user,
                ClientEnvelope::new("wire.local"),
                0,
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
            .await
            .unwrap();
            let open = OpenRequest {
                seq: 1,
                mode: Mode::UdpFixed,
                pad_len: 0,
                flags: 0,
                target: Some(target1.clone()),
            };
            let mut wire = open.encode().unwrap();
            for _ in 0..8 {
                wire.extend_from_slice(&encode_ordinary(None, &[]));
            }
            wire.extend_from_slice(&encode_padded(None, b"p9", &[0xaa; 2]));
            standby.stream_mut().write_all(&wire).await.unwrap();
            standby.stream_mut().flush().await.unwrap();
            // Server must close carrier on protocol error (either during pre-dial validation or Association::recv).
            let mut resp = [0u8; RESPONSE_LEN];
            if standby.stream_mut().read_exact(&mut resp).await.is_ok() {
                // If OPEN_OK was sent before frame 9 arrived in pre-dial, frame 9 must still close the association without forwarding "p9".
                let mut tmp = [0u8; 64];
                loop {
                    match tokio::time::timeout(Duration::from_millis(50), udp1.recv_from(&mut tmp)).await {
                        Ok(Ok((n, _))) => assert_ne!(&tmp[..n], b"p9"),
                        _ => break,
                    }
                }
                let mut rest = Vec::new();
                let _ = standby.stream_mut().read_to_end(&mut rest).await;
            }
        }

        // --- D. Multi-target UDP (cold INITIAL_OPEN): target switching + empty padded + 9th padded rejected ---
        {
            let first_frame = encode_padded(Some(&target1), b"m1", &[0x11; 8]);
            let open = OpenRequest {
                seq: 1,
                mode: Mode::UdpMulti,
                pad_len: 0,
                flags: 0,
                target: None,
            };
            let mut opened = ClientCarrier::inline(
                dial_wire().await,
                "local-wire",
                &uuid,
                &user,
                ClientEnvelope::new("wire.local"),
                open,
                &first_frame,
                None,
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
            .await
            .unwrap();
            let mut buf = [0u8; 64];
            let (n, peer1) = udp1.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"m1");
            udp1.send_to(b"r1", peer1).await.unwrap();

            // Read multi-target ordinary reply (`00 02 || IPv4 TargetBlock(7) || "r1"`).
            let mut reply = [0u8; 11];
            opened.flow.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..2], &[0, 2]);
            assert_eq!(&reply[9..], b"r1");

            // Alternate targets #2..#8 across target2 and target1 (shared counter, never resets!).
            let seq = [
                (&target2, &b"m2"[..], false),
                (&target1, &b""[..], true),
                (&target2, &b"m4"[..], true),
                (&target1, &b"m5"[..], false),
                (&target2, &b"m6"[..], false),
                (&target1, &b"m7"[..], true),
                (&target2, &b"m8"[..], true),
            ];
            for (dst, payload, padded) in seq {
                let frame = if padded {
                    encode_padded(Some(dst), payload, &[0x77; 5])
                } else {
                    encode_ordinary(Some(dst), payload)
                };
                opened.flow.write_all(&frame).await.unwrap();
                opened.flow.flush().await.unwrap();
                let sock = if dst == &target1 { &udp1 } else { &udp2 };
                let (n, _) = sock.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], payload);
            }

            // #9 padded switching back to target1 MUST still be rejected!
            let illegal9 = encode_padded(Some(&target1), b"m9-bad", &[0x99; 2]);
            opened.flow.write_all(&illegal9).await.unwrap();
            opened.flow.flush().await.unwrap();
            let mut eof = [0u8; 1];
            let read = opened.flow.read(&mut eof).await;
            assert!(
                matches!(read, Ok(0) | Err(_)),
                "expected server to close carrier on 9th padded multi-target datagram, got {read:?}"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(50), udp1.recv_from(&mut buf))
                    .await
                    .is_err()
            );
        }

        stop.store(true, Ordering::Release);
        server.await.unwrap().unwrap();
    };
    tokio::time::timeout(Duration::from_secs(15), test)
        .await
        .unwrap();
}

#[tokio::test]
async fn shared_cable_physical_quota_is_stream_local_and_preserves_claims() {
    use cage_cable::{auth, crypto};
    tokio::time::timeout(Duration::from_secs(15), async {
        let cert = CertificateFiles::new();
        let (site, site_task) = start_mock_http_backend("ordinary").await;
        let addr = free_addr();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({
            "rules":["MATCH,DIRECT"],
            "inbounds":[{"name":"cable","type":"cage-cable","serviceId":"physical.test",
                "maxConnections":1,"access":["direct","cdn"],"users":[{"uuid":UUID,"psk":CABLE_PSK}]}],
            "ingress":[{"name":"edge","listen":addr,"tls":cert.tls(),"h3":{"enabled":true},
                "routes":[{"type":"http","path":{"type":"exact","value":"/api.v1.SyncService/Stream"},
                    "target":{"type":"inbound","name":"cable"}}],"fallback":format!("http://{site}")}]
        })).unwrap();
        config.validate().unwrap();
        let (stop, server) = start_server_with_config(config).await;
        let uuid = outbound::parse_uuid(UUID).unwrap();
        let key = crypto::user_key(&cage_cable::parse_psk(CABLE_PSK).unwrap(), &uuid);
        let ctx = crypto::cdn_ctx("physical.test", cage_cable::DEFAULT_PATH).unwrap();
        let now = auth::unix_now_secs();
        let request = |n| {
            let token = auth::encode_token(&uuid, &key, &ctx, [n; 16], auth::TokenMeta {
                mode: auth::Mode::Cdn, aes256_gcm: false, ts_or_stream_id: now,
            }, &[]).unwrap();
            http::Request::builder().method("POST")
                .uri(format!("https://localhost{}", cage_cable::DEFAULT_PATH))
                .header("content-type", "application/grpc")
                .header("authorization", auth::encode_bearer(&token)).body(()).unwrap()
        };
        let connect = || async {
            let tls = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"h2"]))
                .connect("localhost".try_into().unwrap(), TcpStream::connect(addr).await.unwrap()).await.unwrap();
            let (send, driver) = h2::client::handshake(tls).await.unwrap();
            (send, tokio::spawn(driver))
        };
        let (mut owner, driver) = connect().await;
        // Empty OPEN is intentionally malformed. PROTOCOL_ERROR proves we reached
        // the parser, whereas a quota denial must cancel before reading OPEN.
        for n in [1, 2] {
            let (response, _) = owner.send_request(request(n), true).unwrap();
            assert_eq!(response.await.unwrap_err().reason(), Some(h2::Reason::PROTOCOL_ERROR));
        }
        let (mut visitor, visitor_driver) = connect().await;
        let (response, _) = visitor.send_request(request(3), true).unwrap();
        assert_eq!(response.await.unwrap_err().reason(), Some(h2::Reason::CANCEL));
        assert_eq!(visitor.send_request(request(3), true).unwrap().0.await.unwrap().status(), 404);
        assert_eq!(send_h2_get(&mut visitor, "localhost", "/").await.0, 200);

        // A Direct WSS handshake on a different connection cannot commit
        // either the upgrade status or the proof when this inbound is full.
        let mut ws = tokio_rustls::TlsConnector::from(insecure_tls_client(&[b"http/1.1"]))
            .connect("localhost".try_into().unwrap(), TcpStream::connect(addr).await.unwrap()).await.unwrap();
        let exporter = ws.get_ref().1.export_keying_material([0; 32], crypto::EXPORTER_LABEL, None).unwrap();
        let context = crypto::direct_ws_ctx("physical.test", &exporter).unwrap();
        let token = auth::encode_token(&uuid, &key, &context, [5; 16], auth::TokenMeta {
            mode: auth::Mode::Direct, aes256_gcm: false, ts_or_stream_id: 1,
        }, &[]).unwrap();
        let upgrade = format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: {}\r\n\r\n",
            cage_cable::DEFAULT_PATH, auth::encode_bearer(&token)
        );
        ws.write_all(upgrade.as_bytes()).await.unwrap();
        ws.flush().await.unwrap();
        let mut response = Vec::new();
        let _ = ws.read_to_end(&mut response).await;
        assert!(response.is_empty(), "unexpected HTTP response: {response:?}");

        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(insecure_tls_client(&[b"h3"])).unwrap();
        let conn = endpoint.connect_with(quinn::ClientConfig::new(Arc::new(crypto)), addr, "localhost").unwrap().await.unwrap();
        let (mut h3_driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        let task = tokio::spawn(async move { let _ = std::future::poll_fn(|cx| h3_driver.poll_close(cx)).await; });
        let mut stream = send.send_request(request(4)).await.unwrap();
        let _ = stream.finish().await;
        let error = stream.recv_response().await.unwrap_err();
        assert!(matches!(error, h3::error::StreamError::RemoteTerminate {
            code: h3::error::Code::H3_REQUEST_CANCELLED, ..
        }), "{error:?}");
        for (req, status) in [(request(4), 404), (http::Request::get("https://localhost/").body(()).unwrap(), 200)] {
            let mut stream = send.send_request(req).await.unwrap();
            stream.finish().await.unwrap();
            assert_eq!(stream.recv_response().await.unwrap().status(), status);
        }
        driver.abort();
        visitor_driver.abort();
        task.abort();
        stop.store(true, Ordering::Release);
        let _ = server.await;
        site_task.abort();
    }).await.unwrap();
}
