//! Integration tests for the adaptive multi-protocol inbound: 4-protocol single-port multiplexing, HTTP/1.1/2/3 fallback, and active probing.
use super::*;
use bytes::Buf;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

fn tls_client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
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

async fn start_decoy_http() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut total = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    if n == 0 {
                        if total == 0 {
                            return;
                        }
                        break;
                    }
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") || total == buf.len() {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&buf[..total]);
                let first_line = req.lines().next().unwrap_or("");
                let has_proxy_auth =
                    req.lines()
                        .skip(1)
                        .take_while(|line| !line.is_empty())
                        .any(|line| {
                            line.split_once(':').is_some_and(|(name, _)| {
                                name.eq_ignore_ascii_case("proxy-authorization")
                            })
                        });
                if !first_line.contains("HTTP/1.")
                    || first_line.starts_with("CONNECT ")
                    || has_proxy_auth
                {
                    let body = b"bad request";
                    let res = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(res.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                let host = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                    .unwrap_or("host: missing")
                    .to_string();
                let body = format!("adaptive-decoy:{first_line}|{host}");
                let res = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(res.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

async fn start_adaptive(
    files: &CertificateFiles,
    fallback: Option<SocketAddr>,
    protocols: Option<serde_json::Value>,
) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    let mut entry = serde_json::json!({
        "name": "adaptive",
        "type": "adaptive",
        "listen": "127.0.0.1:0",
        "users": [{ "uuid": UUID, "password": PASSWORD }],
        "tls": files.tls(),
    });
    if let Some(addr) = fallback {
        entry["fallback"] = addr.to_string().into();
    }
    if let Some(protos) = protocols {
        entry["protocols"] = protos;
    }
    let mut config: ProxyConfig =
        serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[entry]}))
            .unwrap();
    start(&mut config).await
}

#[tokio::test]
async fn adaptive_all_four_default_protocols_share_single_port() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let files = CertificateFiles::new();
        let (decoy, decoy_task) = start_decoy_http().await;
        let (address, server) = start_adaptive(&files, Some(decoy), None).await;

        // 1. VLESS over direct TCP+TLS
        exercise(client_node("vless", address, true, false, "native")).await;

        // 2. Trojan over direct TCP+TLS
        exercise_with_half_close(trojan_node(address, "tcp"), true).await;

        // 3. TUIC over QUIC (native & quic)
        exercise(client_node("tuic", address, true, false, "native")).await;
        exercise(client_node("tuic", address, true, false, "quic")).await;

        // 4. Hysteria2 over QUIC
        exercise(hysteria2_node(address, false)).await;

        server.abort();
        let _ = server.await;
        decoy_task.abort();
        let _ = decoy_task.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn adaptive_fallback_http11_h2_h3_and_invalid_probes() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let files = CertificateFiles::new();
        let (decoy, decoy_task) = start_decoy_http().await;
        let (address, server) = start_adaptive(&files, Some(decoy), None).await;

        // 1. HTTP/1.1 TLS fallback
        {
            let tcp = TcpStream::connect(address).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(tls_client_config(&[b"http/1.1"]));
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
            tls.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
            assert!(
                text.contains("adaptive-decoy:GET /hello HTTP/1.1"),
                "{text}"
            );
        }

        // 2. Forged VLESS / Trojan probes on TCP HTTP/1.1 branch -> 400 fallback without hanging
        for probe in [
            [
                vec![0x00u8; 17],
                b"\x00\x01\x01\x7f\x00\x00\x01\x00\x50".to_vec(),
            ]
            .concat(),
            [
                vec![b'a'; 56],
                b"\r\n\x01\x01\x7f\x00\x00\x01\x00\x50\r\n".to_vec(),
            ]
            .concat(),
        ] {
            let tcp = TcpStream::connect(address).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(tls_client_config(&[b"http/1.1"]));
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(&probe).await.unwrap();
            tls.shutdown().await.unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "unexpected probe reply: {text}"
            );
        }

        // 3. HTTP/2 TLS fallback and subsequent CONNECT privilege-escalation lockout
        {
            let tcp = TcpStream::connect(address).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(tls_client_config(&[b"h2"]));
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri("https://localhost/h2")
                .body(())
                .unwrap();
            let (resp_fut, _) = send_req.send_request(req, true).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), 200);
            let mut body = resp.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("adaptive-decoy:GET /h2"), "{text}");

            // Subsequent CONNECT example.invalid:443 on the same connection must not upgrade to a tunnel.
            futures_util::future::poll_fn(|cx| send_req.poll_ready(cx))
                .await
                .unwrap();
            let connect = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri("example.invalid:443")
                .body(())
                .unwrap();
            let (connect_fut, _send_body) = send_req.send_request(connect, false).unwrap();
            let connect_resp = connect_fut.await.unwrap();
            assert_eq!(connect_resp.status(), 400);
        }

        // 3b. Unauthenticated CONNECT example.invalid:443 as first request on a new H2 connection -> immediate fallback (neither 200 nor hang)
        {
            let tcp = TcpStream::connect(address).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(tls_client_config(&[b"h2"]));
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            futures_util::future::poll_fn(|cx| send_req.poll_ready(cx))
                .await
                .unwrap();
            let connect = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri("example.invalid:443")
                .body(())
                .unwrap();
            let (connect_fut, _send_body) = send_req.send_request(connect, false).unwrap();
            let connect_resp = connect_fut.await.unwrap();
            assert_eq!(connect_resp.status(), 400);
        }

        // 4. Unsupported QUIC ALPN is rejected during the handshake
        let quic_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        {
            let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_client_config(&[
                b"unsupported",
            ]))
            .unwrap();
            let connecting = quic_ep
                .connect_with(
                    quinn::ClientConfig::new(Arc::new(quic_tls)),
                    address,
                    "localhost",
                )
                .unwrap();
            assert!(connecting.await.is_err());
        }

        // 5. QUIC H3 fallback (a forged TUIC unidirectional probe stream is ignored as an unknown H3 stream and locks the connection to fallback)
        {
            let quic_tls =
                quinn::crypto::rustls::QuicClientConfig::try_from(tls_client_config(&[b"h3"]))
                    .unwrap();
            let conn = quic_ep
                .connect_with(
                    quinn::ClientConfig::new(Arc::new(quic_tls)),
                    address,
                    "localhost",
                )
                .unwrap()
                .await
                .unwrap();
            // Send a forged TUIC uni probe `[0x05, 0x00, 0..48]`
            let mut uni = conn.open_uni().await.unwrap();
            let mut bogus_tuic = vec![0x05u8, 0x00u8];
            bogus_tuic.extend_from_slice(&[0x11u8; 48]);
            uni.write_all(&bogus_tuic).await.unwrap();
            uni.finish().unwrap();

            let (mut driver, mut send_req) =
                h3::client::new(h3_quinn::Connection::new(conn.clone()))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });

            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri("https://localhost/h3-after-probe")
                .body(())
                .unwrap();
            let mut stream = send_req.send_request(req).await.unwrap();
            stream.finish().await.unwrap();
            let resp = stream.recv_response().await.unwrap();
            assert_eq!(resp.status(), 200);
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                while chunk.has_remaining() {
                    let s = chunk.chunk();
                    body.extend_from_slice(s);
                    let len = s.len();
                    chunk.advance(len);
                }
            }
            let text = String::from_utf8_lossy(&body);
            assert!(
                text.contains("adaptive-decoy:GET /h3-after-probe"),
                "{text}"
            );

            // Subsequent POST /auth on the same H3 connection must not upgrade to a Hysteria2 tunnel.
            let auth_probe = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://localhost/auth")
                .header("hysteria-auth", "wrong-password")
                .header("hysteria-cc-rx", "0")
                .body(())
                .unwrap();
            let mut probe_stream = send_req.send_request(auth_probe).await.unwrap();
            probe_stream.finish().await.unwrap();
            let probe_resp = probe_stream.recv_response().await.unwrap();
            assert_ne!(probe_resp.status().as_u16(), 233);
        }

        // 6. Unauthenticated POST /auth on a new QUIC connection -> immediate fallback instead of 233
        {
            let quic_tls =
                quinn::crypto::rustls::QuicClientConfig::try_from(tls_client_config(&[b"h3"]))
                    .unwrap();
            let conn = quic_ep
                .connect_with(
                    quinn::ClientConfig::new(Arc::new(quic_tls)),
                    address,
                    "localhost",
                )
                .unwrap()
                .await
                .unwrap();
            let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let auth_probe = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://localhost/auth")
                .header("hysteria-auth", "wrong-password")
                .header("hysteria-cc-rx", "0")
                .body(())
                .unwrap();
            let mut stream = send_req.send_request(auth_probe).await.unwrap();
            stream.finish().await.unwrap();
            let resp = stream.recv_response().await.unwrap();
            assert_eq!(resp.status(), 200);
        }

        server.abort();
        let _ = server.await;
        decoy_task.abort();
        let _ = decoy_task.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn adaptive_protocol_subset_blocks_disabled_protocols() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let files = CertificateFiles::new();
        let (decoy, decoy_task) = start_decoy_http().await;
        let (address, server) =
            start_adaptive(&files, Some(decoy), Some(serde_json::json!(["trojan"]))).await;

        // Enabled protocol works normally
        exercise_with_half_close(trojan_node(address, "tcp"), true).await;
        // Disabled protocol cannot establish a proxy connection
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_target = Target {
            host: "127.0.0.1".into(),
            port: echo_listener.local_addr().unwrap().port(),
        };
        for disabled in [
            client_node("vless", address, true, false, "native"),
            client_node("tuic", address, true, false, "native"),
            hysteria2_node(address, false),
        ] {
            let config: ProxyConfig =
                serde_json::from_value(serde_json::json!({ "proxies": [disabled] })).unwrap();
            let outbound = Engine::new(&config).unwrap().proxy(0).unwrap();
            let res = outbound.connect_tcp(&echo_target, Exit::default()).await;
            if let Ok(mut s) = res {
                let mut buf = [0u8; 8];
                let _ = s.write_all(b"ping").await;
                let _ = s.shutdown().await;
                assert!(
                    matches!(s.read(&mut buf).await, Ok(0) | Err(_)),
                    "disabled protocol must not relay traffic"
                );
            }
        }

        server.abort();
        let _ = server.await;
        decoy_task.abort();
        let _ = decoy_task.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn adaptive_with_zero_rtt_supports_remaining_quic_protocols() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let files = CertificateFiles::new();
        let (decoy, decoy_task) = start_decoy_http().await;
        let mut tls = files.tls();
        tls["zeroRtt"] = true.into();
        let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"adaptive","type":"adaptive","listen":"127.0.0.1:0","users":[{"uuid":UUID,"password":PASSWORD}],"fallback":decoy.to_string(),"tls":tls}]}))
        .unwrap();
        let (address, server) = start(&mut config).await;

        // TUIC and Hysteria2 still share the same zeroRtt-enabled Adaptive port
        exercise(client_node("tuic", address, true, false, "native")).await;
        exercise(hysteria2_node(address, false)).await;

        server.abort();
        let _ = server.await;
        decoy_task.abort();
        let _ = decoy_task.await;
    })
    .await
    .unwrap();
}

fn digest_auth(challenge: &str, method: &str, uri: &str, nc: &str) -> String {
    use sha2::{Digest as _, Sha256};
    fn quoted<'a>(challenge: &'a str, name: &str) -> &'a str {
        challenge
            .split_once(&format!("{name}=\""))
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
    }
    fn sha(text: String) -> String {
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    let realm = quoted(challenge, "realm");
    let nonce = quoted(challenge, "nonce");
    let cnonce = "adaptive-cnonce";
    let a1 = sha(format!("{UUID}:{realm}:{PASSWORD}"));
    let a2 = sha(format!("{method}:{uri}"));
    let response = sha(format!("{a1}:{nonce}:{nc}:{cnonce}:auth:{a2}"));
    format!(
        "Digest username=\"{UUID}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm=SHA-256, qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{response}\""
    )
}

#[tokio::test]
async fn standalone_http_inbound_serves_h1_h2_and_h3_masque_with_digest() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let files = CertificateFiles::new();
        let (decoy, decoy_task) = start_decoy_http().await;

        // Invalid configs: missing TLS or zeroRtt: true must be rejected.
        let mut no_tls: ProxyConfig = serde_json::from_value(serde_json::json!({
            "inbounds": [{
                "name": "http-no-tls",
                "listen": "127.0.0.1:18443",
                "type": "http",
                "users": [{"uuid": UUID, "password": PASSWORD}]
            }]
        }))
        .unwrap();
        assert!(no_tls.validate().is_err());
        no_tls.inbounds[0].tls = serde_json::from_value::<engine::InboundConfig>(serde_json::json!({"name":"http","type":"http","users":[],"tls":files.tls()})).unwrap().tls;
        no_tls.inbounds[0].tls.as_mut().unwrap().zero_rtt = true;
        assert!(no_tls.validate().is_err());

        let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({
            "inbounds": [{
                "name": "http-escape",
                "listen": "127.0.0.1:0",
                "type": "http",
                "tls": files.tls(),
                "fallback": format!("http://{decoy}"),
                "users": [{"uuid": UUID, "password": PASSWORD}]
            }]
        }))
        .unwrap();
        let (addr, server) = start(&mut config).await;

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = echo.accept().await.unwrap();
                let mut buf = [0u8; 4];
                s.read_exact(&mut buf).await.unwrap();
                s.write_all(&buf).await.unwrap();
                s.shutdown().await.unwrap();
            }
        });
        let target = echo_addr.to_string();

        // H1 CONNECT: 407 challenge -> authenticated tunnel.
        let connector = tokio_rustls::TlsConnector::from(tls_client_config(&[b"http/1.1"]));
        let mut h1 = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        h1.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let (head, _) = http_proxy::server::read_http_head(&mut h1).await.unwrap();
        let head = std::str::from_utf8(&head).unwrap();
        assert!(head.starts_with("HTTP/1.1 407 "));
        let challenge = head
            .lines()
            .find_map(|l| l.strip_prefix("Proxy-Authenticate: "))
            .unwrap()
            .to_owned();

        let mut h1_authed = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let auth = digest_auth(&challenge, "CONNECT", &target, "00000001");
        h1_authed
            .write_all(
                format!(
                    "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\nping"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (head, body) = http_proxy::server::read_http_head(&mut h1_authed)
            .await
            .unwrap();
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        let mut got = body.to_vec();
        h1_authed.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ping");

        // H2 CONNECT tunnel.
        let h2_connector = tokio_rustls::TlsConnector::from(tls_client_config(&[b"h2"]));
        let h2_tls = h2_connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let (mut h2_client, h2_driver) = ::h2::client::handshake(h2_tls).await.unwrap();
        let h2_driver = tokio::spawn(h2_driver);
        let h2_auth = digest_auth(&challenge, "CONNECT", &target, "00000002");
        let (h2_res, mut h2_send) = h2_client
            .send_request(
                http::Request::builder()
                    .method("CONNECT")
                    .uri(&target)
                    .header(http::header::PROXY_AUTHORIZATION, h2_auth)
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        h2_send
            .send_data(bytes::Bytes::from_static(b"h2ok"), true)
            .unwrap();
        let h2_res = h2_res.await.unwrap();
        assert_eq!(h2_res.status(), http::StatusCode::OK);
        let mut h2_body = h2_res.into_body();
        let mut h2_got = Vec::new();
        while let Some(chunk) = h2_body.data().await {
            h2_got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(h2_got, b"h2ok");
        echo_task.await.unwrap();
        h2_driver.abort();

        // H3 MASQUE CONNECT-UDP -> real local UDP echo.
        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
            udp_echo.send_to(&buf[..n], peer).await.unwrap();
        });
        let qtls = tls_client_config(&[b"h3"]);
        let qcrypto = quinn::crypto::rustls::QuicClientConfig::try_from(qtls).unwrap();
        let mut qep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        qep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcrypto)));
        let qconn = qep.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut qdriver, mut qclient) = ::h3::client::builder()
            .enable_extended_connect(true)
            .build(h3_quinn::Connection::new(qconn))
            .await
            .unwrap();
        let qdriver = tokio::spawn(async move {
            std::future::poll_fn(|cx| qdriver.poll_close(cx)).await
        });
        let path = format!("/.well-known/masque/udp/127.0.0.1/{udp_port}/");
        let udp_auth = digest_auth(&challenge, "CONNECT", &path, "00000003");
        let mut udp_req = http::Request::builder()
            .method("CONNECT")
            .uri(format!("https://localhost{path}"))
            .header("capsule-protocol", "?1")
            .header(http::header::PROXY_AUTHORIZATION, udp_auth)
            .body(())
            .unwrap();
        udp_req
            .extensions_mut()
            .insert(::h3::ext::Protocol::CONNECT_UDP);
        let mut qstream = qclient.send_request(udp_req).await.unwrap();
        let qres = qstream.recv_response().await.unwrap();
        assert_eq!(qres.status(), http::StatusCode::OK);
        qstream
            .send_data(bytes::Bytes::from_static(b"\x00\x05\x00ping"))
            .await
            .unwrap();
        let mut qdata = qstream.recv_data().await.unwrap().unwrap();
        assert_eq!(
            qdata.copy_to_bytes(qdata.remaining()).as_ref(),
            b"\x00\x05\x00ping"
        );
        qstream.finish().await.unwrap();
        udp_task.await.unwrap();
        qdriver.abort();

        server.abort();
        let _ = server.await;
        decoy_task.abort();
        let _ = decoy_task.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn adaptive_opt_in_http_protocol_coexists_with_trojan_and_default_stays_silent() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let files = CertificateFiles::new();
        let (decoy, decoy_task) = start_decoy_http().await;

        // Default Adaptive (protocols omitted) MUST NOT enable Http / 407 oracle.
        let (default_addr, default_server) = start_adaptive(&files, Some(decoy), None).await;
        let connector = tokio_rustls::TlsConnector::from(tls_client_config(&[b"http/1.1"]));
        let mut probe = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(default_addr).await.unwrap(),
            )
            .await
            .unwrap();
        probe
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let (head, _) = http_proxy::server::read_http_head(&mut probe)
            .await
            .unwrap();
        assert!(
            head.starts_with(b"HTTP/1.1 400 "),
            "default adaptive should fall back, not 407"
        );
        default_server.abort();
        let _ = default_server.await;

        // Opt-in Adaptive with ["trojan", "http"] serves both Trojan and HTTP forward proxy on one port.
        let (addr, server) = start_adaptive(
            &files,
            Some(decoy),
            Some(serde_json::json!(["trojan", "http"])),
        )
        .await;
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.shutdown().await.unwrap();
        });
        let target = echo_addr.to_string();

        let h2_connector = tokio_rustls::TlsConnector::from(tls_client_config(&[b"h2"]));
        let h2_tls = h2_connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let (mut h2_client, h2_driver) = ::h2::client::handshake(h2_tls).await.unwrap();
        let h2_driver = tokio::spawn(h2_driver);
        let (challenge, _) = h2_client
            .send_request(
                http::Request::builder()
                    .method("CONNECT")
                    .uri(&target)
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        let challenge = challenge.await.unwrap();
        assert_eq!(
            challenge.status(),
            http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );
        let challenge_val = challenge.headers()[http::header::PROXY_AUTHENTICATE]
            .to_str()
            .unwrap()
            .to_owned();
        let auth = digest_auth(&challenge_val, "CONNECT", &target, "00000001");
        let (res, mut send) = h2_client
            .send_request(
                http::Request::builder()
                    .method("CONNECT")
                    .uri(&target)
                    .header(http::header::PROXY_AUTHORIZATION, auth)
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        send.send_data(bytes::Bytes::from_static(b"adpt"), true)
            .unwrap();
        let res = res.await.unwrap();
        assert_eq!(res.status(), http::StatusCode::OK);
        let mut body = res.into_body();
        let mut got = Vec::new();
        while let Some(chunk) = body.data().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, b"adpt");
        echo_task.await.unwrap();

        let fallback_request = || {
            http::Request::builder()
                .uri("https://localhost/fallback")
                .header(http::header::PROXY_AUTHORIZATION, "test-credential")
                .body(())
                .unwrap()
        };
        let (fallback, _) = h2_client.send_request(fallback_request(), true).unwrap();
        assert_eq!(fallback.await.unwrap().status(), http::StatusCode::OK);
        h2_driver.abort();

        let quic_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let quic_tls =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_client_config(&[b"h3"])).unwrap();
        let quic_conn = quic_endpoint
            .connect_with(
                quinn::ClientConfig::new(Arc::new(quic_tls)),
                addr,
                "localhost",
            )
            .unwrap()
            .await
            .unwrap();
        let (mut driver, mut h3_client) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .unwrap();
        let h3_driver = tokio::spawn(std::future::poll_fn(move |cx| driver.poll_close(cx)));
        let mut fallback = h3_client.send_request(fallback_request()).await.unwrap();
        fallback.finish().await.unwrap();
        assert_eq!(
            fallback.recv_response().await.unwrap().status(),
            http::StatusCode::OK
        );
        h3_driver.abort();

        // Trojan on the same Adaptive port still works.
        exercise_with_half_close(trojan_node(addr, "tcp"), true).await;

        server.abort();
        let _ = server.await;
        decoy_task.abort();
        let _ = decoy_task.await;
    })
    .await
    .unwrap();
}
