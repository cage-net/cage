use bytes::{Buf, Bytes};
use http::{Request, StatusCode, header};
use http_proxy::{
    Carrier, Client, Config, Credentials,
    server::{Listener, ServerConfig, User},
};
use inbound::Listener as _;
use outbound::{BoxStream, Exit, Outbound as _, Target};
use ring::digest::{SHA256, digest};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

const TARGET: &str = "example.com:443";
const TEST_USER: [u8; 16] = [
    0xf8, 0x1c, 0x4f, 0x7a, 0x3b, 0x5d, 0x4e, 0x9a, 0x8c, 0x21, 0x0a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
];
const TEST_PASSWORD: &str = "escape-hatch-secret-password";

async fn spawn_server(
    fallback: Option<String>,
) -> (
    SocketAddr,
    mpsc::Receiver<inbound::Accepted>,
    tokio::task::JoinHandle<()>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();

    let server_tls = tls::server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        &[b"h2".to_vec(), b"http/1.1".to_vec()],
        false,
        false,
    )
    .unwrap();
    let quic_tls = tls::server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        &[b"h3".to_vec()],
        true,
        false,
    )
    .unwrap();
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(quic_tls).unwrap();
    let mut quic_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    quic_config.transport_config(Arc::new(transport));

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quic_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();

    let listener = Listener::new(
        tcp,
        Some(endpoint),
        server_tls,
        vec![User {
            uuid: TEST_USER,
            password: TEST_PASSWORD.into(),
        }],
        ServerConfig {
            fallback,
            ..Default::default()
        },
    )
    .unwrap();
    let (tx, rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });
    (addr, rx, task)
}

async fn tls_connect(addr: SocketAddr, alpn: &[u8]) -> TlsStream<tokio::net::TcpStream> {
    let config = tls::client_config(&[alpn.to_vec()], true, false).unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(
            tls::server_name("localhost").unwrap(),
            tokio::net::TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap()
}

fn authorization(challenge: &str, method: &str, uri: &str, nc: &str) -> String {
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
        digest(&SHA256, text.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    let username = outbound::uri::format_uuid(TEST_USER);
    let realm = quoted(challenge, "realm");
    let nonce = quoted(challenge, "nonce");
    let cnonce = "client-nonce";
    let a1 = sha(format!("{username}:{realm}:{TEST_PASSWORD}"));
    let a2 = sha(format!("{method}:{uri}"));
    let response = sha(format!("{a1}:{nonce}:{nc}:{cnonce}:auth:{a2}"));
    format!(
        "Digest USERNAME=\"{username}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", ALGORITHM=SHA-256, qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{response}\""
    )
}

async fn echo_tunnel(mut request: inbound::Accepted, wait_for_fin: bool) {
    assert_eq!(request.request.protocol, inbound::InboundProtocol::Http);
    assert_eq!(
        request.request.user_id.as_deref(),
        Some(outbound::uri::format_uuid(TEST_USER).as_str())
    );
    assert_eq!(request.request.target.host, "example.com");
    assert_eq!(request.request.target.port, 443);
    request
        .request
        .responder
        .respond(&mut *request.stream, inbound::Outcome::Connected)
        .await
        .unwrap();
    let mut data = [0; 4];
    request.stream.read_exact(&mut data).await.unwrap();
    if wait_for_fin {
        let count = request.stream.read(&mut [0]).await.unwrap();
        assert_eq!(count, 0);
    }
    request.stream.write_all(&data).await.unwrap();
    request.stream.shutdown().await.unwrap();
}

#[tokio::test]
async fn http1_digest_challenge_tunnel_replay_and_fallback() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy.local_addr().unwrap();
        let decoy_task = tokio::spawn(async move {
            for path in ["/hello", "/again"] {
                let (mut s, _) = decoy.accept().await.unwrap();
                let (head, _) = http_proxy::server::read_http_head(&mut s).await.unwrap();
                let text = String::from_utf8_lossy(&head);
                assert!(text.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
                assert!(!text.to_ascii_lowercase().contains("proxy-authorization"));
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\ndecoy")
                    .await
                    .unwrap();
                s.shutdown().await.unwrap();
            }
        });

        let (addr, mut accepted, task) = spawn_server(Some(decoy_addr.to_string())).await;

        // Every origin request on the connection reaches the fallback without proxy credentials.
        let mut origin = tls_connect(addr, b"http/1.1").await;
        origin
            .write_all(concat!(
                "GET /hello HTTP/1.1\r\nHost: localhost\r\nProxy-Authorization: secret\r\n\r\n",
                "GET /again HTTP/1.1\r\nHost: localhost\r\nProxy-Authorization: secret\r\nConnection: close\r\n\r\n",
            ).as_bytes())
            .await
            .unwrap();
        let mut reply = Vec::new();
        origin.read_to_end(&mut reply).await.unwrap();
        let reply_str = String::from_utf8_lossy(&reply);
        assert_eq!(reply_str.matches("HTTP/1.1 200 OK").count(), 2, "{reply_str}");
        assert_eq!(reply_str.matches("\r\n\r\ndecoy").count(), 2, "{reply_str}");
        decoy_task.await.unwrap();

        // Unauthenticated CONNECT receives 407 challenge.
        let connect = format!("CONNECT {TARGET} HTTP/1.1\r\nHost: {TARGET}\r\n");
        let mut unauthenticated = tls_connect(addr, b"http/1.1").await;
        unauthenticated
            .write_all(format!("{connect}\r\n").as_bytes())
            .await
            .unwrap();
        let (head, _) = http_proxy::server::read_http_head(&mut unauthenticated)
            .await
            .unwrap();
        let head = std::str::from_utf8(&head).unwrap();
        assert!(head.starts_with("HTTP/1.1 407 "));
        assert!(accepted.try_recv().is_err());

        let challenge = head
            .lines()
            .find_map(|line| line.strip_prefix("Proxy-Authenticate: "))
            .unwrap();
        let auth = authorization(challenge, "CONNECT", TARGET, "00000001");

        // Authenticated CONNECT succeeds (including case-insensitive Digest param names).
        let mut stream = tls_connect(addr, b"http/1.1").await;
        let echo = tokio::spawn(async move {
            echo_tunnel(accepted.recv().await.unwrap(), false).await;
            accepted
        });
        stream
            .write_all(format!("{connect}Proxy-Authorization: {auth}\r\n\r\nping").as_bytes())
            .await
            .unwrap();
        let (head, body) = http_proxy::server::read_http_head(&mut stream)
            .await
            .unwrap();
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        let mut payload = body.to_vec();
        stream.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"ping");
        let mut accepted = echo.await.unwrap();

        // Replayed credential is rejected with 407.
        let mut replay = tls_connect(addr, b"http/1.1").await;
        replay
            .write_all(format!("{connect}Proxy-Authorization: {auth}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let (head, _) = http_proxy::server::read_http_head(&mut replay)
            .await
            .unwrap();
        assert!(head.starts_with(b"HTTP/1.1 407 "));
        assert!(accepted.try_recv().is_err());
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http2_connect_and_plain_http_forward() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (addr, mut accepted, task) = spawn_server(None).await;
        let (mut client, driver) = h2::client::handshake(tls_connect(addr, b"h2").await)
            .await
            .unwrap();
        let driver = tokio::spawn(driver);

        // Unauthenticated CONNECT -> 407.
        let connect_req = || Request::builder().method("CONNECT").uri(TARGET);
        let (challenge, _) = client
            .send_request(connect_req().body(()).unwrap(), true)
            .unwrap();
        let challenge = challenge.await.unwrap();
        assert_eq!(
            challenge.status(),
            StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );
        assert!(accepted.try_recv().is_err());
        let challenge = challenge.headers()[header::PROXY_AUTHENTICATE]
            .to_str()
            .unwrap();

        // Two concurrent CONNECT tunnels with out-of-order nc.
        let mut streams = Vec::new();
        for (nc, payload) in [("00000002", b"ping"), ("00000001", b"pong")] {
            let header = authorization(challenge, "CONNECT", TARGET, nc);
            let request = connect_req()
                .header(header::PROXY_AUTHORIZATION, header)
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(request, false).unwrap();
            send.send_data(Bytes::from_static(payload), true).unwrap();
            streams.push((response, payload));
        }
        let first = accepted.recv().await.unwrap();
        let second = accepted.recv().await.unwrap();
        let echo = tokio::spawn(async move {
            tokio::join!(echo_tunnel(first, false), echo_tunnel(second, false))
        });
        for (response, payload) in streams {
            let response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = response.into_body();
            let mut received = Vec::new();
            while let Some(chunk) = body.data().await {
                received.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(received, payload);
        }
        echo.await.unwrap();

        // Plain HTTP forward proxy request over H2.
        let http_uri = "http://example.com/hello";
        let auth = authorization(challenge, "GET", "/hello", "00000003");
        let req = Request::builder()
            .method("GET")
            .uri(http_uri)
            .header(header::PROXY_AUTHORIZATION, auth)
            .body(())
            .unwrap();
        let (http_res, _) = client.send_request(req, true).unwrap();
        let upstream = tokio::spawn(async move {
            let mut item = accepted.recv().await.unwrap();
            assert_eq!(item.request.target.host, "example.com");
            assert_eq!(item.request.target.port, 80);
            item.request
                .responder
                .respond(&mut *item.stream, inbound::Outcome::Connected)
                .await
                .unwrap();
            let (head, _) = http_proxy::server::read_http_head(&mut item.stream)
                .await
                .unwrap();
            let head = String::from_utf8_lossy(&head);
            assert!(head.starts_with("GET /hello HTTP/1.1\r\n"));
            assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
            item.stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            item.stream.shutdown().await.unwrap();
            accepted
        });
        let http_res = http_res.await.unwrap();
        assert_eq!(http_res.status(), StatusCode::OK);
        let mut body = http_res.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"ok");
        let _accepted = upstream.await.unwrap();

        task.abort();
        driver.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http3_connect_and_connect_udp_masque() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (addr, mut accepted, task) = spawn_server(None).await;
        let tls = tls::client_config(&[b"h3".to_vec()], true, false).unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls)).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let connection = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut driver, mut client) = h3::client::builder()
            .enable_extended_connect(true)
            .build(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let driver =
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

        let path = "/.well-known/masque/udp/example.com/443/";
        let masque_req = || {
            let mut request = Request::builder()
                .method("CONNECT")
                .uri(format!("https://localhost{path}"))
                .header("capsule-protocol", "?1")
                .body(())
                .unwrap();
            request
                .extensions_mut()
                .insert(h3::ext::Protocol::CONNECT_UDP);
            request
        };

        let mut handshake = client.send_request(masque_req()).await.unwrap();
        let challenge = handshake.recv_response().await.unwrap();
        assert_eq!(
            challenge.status(),
            StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );
        assert!(accepted.try_recv().is_err());
        let challenge = challenge.headers()[header::PROXY_AUTHENTICATE]
            .to_str()
            .unwrap();

        // Plain HTTP forward proxy over H3.
        let http_uri = "http://example.com/h3-hello";
        let http_auth = authorization(challenge, "GET", "/h3-hello", "00000001");
        let http_req = Request::builder()
            .method("GET")
            .uri(http_uri)
            .header(header::PROXY_AUTHORIZATION, http_auth)
            .body(())
            .unwrap();
        let mut http_stream = client.send_request(http_req).await.unwrap();
        http_stream.finish().await.unwrap();
        let http_upstream = tokio::spawn(async move {
            let mut item = accepted.recv().await.unwrap();
            assert_eq!(item.request.target.host, "example.com");
            assert_eq!(item.request.target.port, 80);
            item.request
                .responder
                .respond(&mut *item.stream, inbound::Outcome::Connected)
                .await
                .unwrap();
            let (head, _) = http_proxy::server::read_http_head(&mut item.stream)
                .await
                .unwrap();
            let head = String::from_utf8_lossy(&head);
            assert!(head.starts_with("GET /h3-hello HTTP/1.1\r\n"));
            item.stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nh3ok")
                .await
                .unwrap();
            item.stream.shutdown().await.unwrap();
            accepted
        });
        let http_res = http_stream.recv_response().await.unwrap();
        assert_eq!(http_res.status(), StatusCode::OK);
        let mut data = http_stream.recv_data().await.unwrap().unwrap();
        assert_eq!(data.copy_to_bytes(data.remaining()).as_ref(), b"h3ok");
        let mut accepted = http_upstream.await.unwrap();

        // MASQUE CONNECT-UDP capsule relay.
        let mut udp_req = masque_req();
        udp_req.headers_mut().insert(
            header::PROXY_AUTHORIZATION,
            authorization(challenge, "CONNECT", path, "00000002")
                .parse()
                .unwrap(),
        );
        let mut stream = client.send_request(udp_req).await.unwrap();
        let relay = tokio::spawn(async move {
            let item = accepted.recv().await.unwrap();
            let inbound::Kind::Datagrams(acceptor) = item.request.kind else {
                panic!("expected datagrams");
            };
            let ingress = acceptor
                .open(
                    item.stream,
                    inbound::DatagramContext {
                        listen: item.local,
                        peer: item.peer,
                        local: item.local,
                    },
                )
                .await
                .unwrap();
            let (target, payload) = ingress.recv_from().await.unwrap();
            assert_eq!(target.host, "example.com");
            assert_eq!(target.port, 443);
            ingress.send_to(&target, &payload).await.unwrap();
            accepted
        });
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["capsule-protocol"], "?1");
        stream
            .send_data(Bytes::from_static(b"\x00\x05\x00ping"))
            .await
            .unwrap();
        let mut data = stream.recv_data().await.unwrap().unwrap();
        assert_eq!(
            data.copy_to_bytes(data.remaining()).as_ref(),
            b"\x00\x05\x00ping"
        );
        stream.finish().await.unwrap();
        let _accepted = relay.await.unwrap();

        task.abort();
        driver.abort();
    })
    .await
    .unwrap();
}

fn outbound_config(addr: SocketAddr, carrier: Carrier, verify: bool) -> Config {
    Config {
        server: Target {
            host: addr.ip().to_string(),
            port: addr.port(),
        },
        carrier,
        tls: Some(transport::Tls {
            server_name: Some("localhost".into()),
            skip_cert_verify: !verify,
            ..Default::default()
        }),
        credentials: Some(Credentials {
            username: outbound::uri::format_uuid(TEST_USER),
            password: TEST_PASSWORD.into(),
        }),
        quic_version: None,
    }
}

#[tokio::test]
async fn outbound_tls_carriers_tunnel_and_reuse_authenticated_sessions() {
    struct TcpOnly;

    impl outbound::Outbound for TcpOnly {
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
            panic!("HTTP/3 must use the upstream UDP path")
        }
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        let (addr, mut accepted, task) = spawn_server(None).await;
        let target = Target {
            host: "example.com".into(),
            port: 443,
        };
        for carrier in [Carrier::H1, Carrier::H2, Carrier::H3] {
            let untrusted =
                Client::with_config(outbound_config(addr, carrier, true), None).unwrap();
            assert!(
                untrusted
                    .connect_tcp(&target, Exit::default())
                    .await
                    .is_err()
            );
            assert!(accepted.try_recv().is_err());

            let dialer = if carrier == Carrier::H3 {
                let upstream = Client::with_config(
                    outbound_config(addr, carrier, false),
                    Some(Arc::new(TcpOnly)),
                )
                .unwrap();
                assert!(matches!(
                    upstream.connect_tcp(&target, Exit::default()).await,
                    Err(outbound::Error::Unsupported),
                ));
                Some(Arc::new(outbound::Direct) as Arc<dyn outbound::Outbound>)
            } else {
                None
            };
            let client =
                Client::with_config(outbound_config(addr, carrier, false), dialer).unwrap();
            let peer = async {
                let first = accepted.recv().await.unwrap();
                let peer = first.peer;
                echo_tunnel(first, true).await;
                let second = accepted.recv().await.unwrap();
                if carrier != Carrier::H1 {
                    assert_eq!(second.peer, peer);
                }
                echo_tunnel(second, true).await;
            };
            let connect = async {
                for payload in [b"ping", b"pong"] {
                    let mut stream = client
                        .connect_tcp(&target, Exit::default())
                        .await
                        .unwrap_or_else(|error| panic!("{carrier:?}: {error}"));
                    stream.write_all(payload).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut response = Vec::new();
                    stream.read_to_end(&mut response).await.unwrap();
                    assert_eq!(response, payload, "{carrier:?}");
                }
            };
            tokio::join!(peer, connect);
        }
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_h3_connect_udp_handles_datagrams_and_capsules() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (addr, mut accepted, task) = spawn_server(None).await;
        let client = Client::with_config(outbound_config(addr, Carrier::H3, false), None).unwrap();
        let session = client.udp_session(Exit::default()).await.unwrap();
        let targets = [
            Target {
                host: "example.com".into(),
                port: 53,
            },
            Target {
                host: "2001:db8::1".into(),
                port: 443,
            },
        ];
        let exchange = async {
            for target in &targets {
                for payload in [vec![1; 8], vec![2; 4096]] {
                    session.send_to(target, &payload).await.unwrap();
                    assert_eq!(
                        session.recv_from().await.unwrap(),
                        (target.clone(), payload)
                    );
                }
            }
        };
        let echo = async {
            for expected in &targets {
                let item = accepted.recv().await.unwrap();
                assert_eq!(&item.request.target, expected);
                let inbound::Kind::Datagrams(acceptor) = item.request.kind else {
                    panic!("expected CONNECT-UDP");
                };
                let inbound = acceptor
                    .open(
                        item.stream,
                        inbound::DatagramContext {
                            listen: item.local,
                            peer: item.peer,
                            local: item.local,
                        },
                    )
                    .await
                    .unwrap();
                for _ in 0..2 {
                    let (target, payload) = inbound.recv_from().await.unwrap();
                    inbound.send_to(&target, &payload).await.unwrap();
                }
            }
        };
        tokio::join!(exchange, echo);
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_basic_challenge_requires_tls() {
    async fn accept(listener: &TcpListener, tls: Option<&TlsAcceptor>) -> BoxStream {
        let (stream, _) = listener.accept().await.unwrap();
        if let Some(tls) = tls {
            Box::new(tls.accept(stream).await.unwrap())
        } else {
            Box::new(stream)
        }
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = tls::server_config(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            &[b"http/1.1".to_vec()],
            false,
            false,
        )
        .unwrap();
        let tls = TlsAcceptor::from(Arc::new(tls));
        for use_tls in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut config = outbound_config(addr, Carrier::H1, false);
            config.credentials = Some(Credentials { username: "alice".into(), password: "secret".into() });
            if !use_tls {
                config.tls = None;
            }
            let client = Client::with_config(config, None).unwrap();
            let peer = async {
                let tls = use_tls.then_some(&tls);
                let mut first = accept(&listener, tls).await;
                let (head, _) = http_proxy::server::read_http_head(&mut first).await.unwrap();
                assert!(!String::from_utf8_lossy(&head).contains("Proxy-Authorization"));
                first
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                first.shutdown().await.unwrap();
                if use_tls {
                    let mut retry = accept(&listener, tls).await;
                    let (head, _) = http_proxy::server::read_http_head(&mut retry).await.unwrap();
                    assert!(String::from_utf8_lossy(&head).contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0"));
                    retry.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.unwrap();
                    retry.shutdown().await.unwrap();
                }
            };
            let connect = async {
                let target = Target { host: "example.com".into(), port: 443 };
                let result = client.connect_tcp(&target, Exit::default()).await;
                assert_eq!(result.is_ok(), use_tls);
            };
            tokio::join!(peer, connect);
        }
    })
    .await
    .unwrap();
}
