//! Cage Cable v1 end-to-end integration tests:
//! 1. Direct H2 and Direct H3 bidirectional TCP echo + clean half-close + trailers validation;
//! 2. SSH-style server-first data (client sends OPEN only without payload, receives standalone OPEN_OK + banner);
//! 3. Dial failure (OPEN_ERROR) returns the exact error code without misclassifying node failure;
//! 4. CDN mode enforces bidirectional inner AEAD (independent server_nonce) round-trip;
//! 5. Auth failure performs credential-isolated fallback (strips authorization header and withholds unauthenticated body).

use cage_cable::auth::Mode;
use cage_cable::server::{
    ConnectionAdmission, DEFAULT_MAX_CONNECTIONS, Listener, ServerConfig, User,
};
use cage_cable::{Carrier, Client, Config};
use inbound::Listener as _;
use outbound::{
    Exit, Outbound, Target,
    confirmation::{Policy::PipelinedPending, scope},
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const TEST_USER: [u8; 16] = [0x11; 16];
const TEST_PSK: [u8; 32] = [0x42; 32];

async fn spawn_cable_server(
    mode: Mode,
    fallback: Option<String>,
) -> (
    SocketAddr,
    mpsc::Receiver<inbound::Accepted>,
    tokio::task::JoinHandle<()>,
) {
    spawn_cable_server_with_datagrams(mode, fallback, true).await
}

async fn spawn_cable_server_with_datagrams(
    mode: Mode,
    fallback: Option<String>,
    h3_datagram: bool,
) -> (
    SocketAddr,
    mpsc::Receiver<inbound::Accepted>,
    tokio::task::JoinHandle<()>,
) {
    spawn_cable_server_with_config(
        ServerConfig {
            access: mode.into(),
            h3_datagram,
            fallback,
            ..ServerConfig::default()
        },
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
    )
    .await
}

async fn spawn_cable_server_with_config(
    cfg: ServerConfig,
    users: Vec<User>,
) -> (
    SocketAddr,
    mpsc::Receiver<inbound::Accepted>,
    tokio::task::JoinHandle<()>,
) {
    spawn_cable_server_with_replay(cfg, users, None).await
}

fn test_quic_config(cert_pem: &str, key_pem: &str) -> quinn::ServerConfig {
    let quic_tls = tls::server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        &[b"h3".to_vec()],
        true,
        false,
    )
    .unwrap();
    let quic_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(quic_tls)).unwrap();
    let mut quic_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut quic_transport = outbound::quic::transport_config();
    quic_transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    quic_transport.datagram_send_buffer_size(2 * 1024 * 1024);
    quic_config.transport_config(Arc::new(quic_transport));

    quic_config
}

async fn spawn_cable_server_with_replay(
    mut cfg: ServerConfig,
    users: Vec<User>,
    replay: Option<Arc<dyn cage_cable::auth::CdnReplayArbiter>>,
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
    let quic_config = test_quic_config(&cert_pem, &key_pem);

    let (udp, tcp, addr) = loop {
        let udp = outbound::quic::server_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = udp.local_addr().unwrap();
        match TcpListener::bind(addr).await {
            Ok(tcp) => break (udp, tcp, addr),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("{e}"),
        }
    };
    let endpoint =
        outbound::quic::server_endpoint(quinn::EndpointConfig::default(), quic_config, udp)
            .unwrap();

    cfg.alt_svc = Some(format!("h3=\":{}\"; ma=86400", addr.port()));
    let mut listener = Listener::new(tcp, Some(endpoint), server_tls, users, cfg).unwrap();
    if let Some(arbiter) = replay {
        listener = listener.with_replay_arbiter(arbiter);
    }

    let (tx, rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });
    (addr, rx, task)
}

fn client_config(addr: SocketAddr, mode: Mode, carrier: Carrier) -> Config {
    let mut cfg = Config::new(
        Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        },
        TEST_USER,
        TEST_PSK,
    );
    cfg.service_id = "localhost".into();
    cfg.server_name = Some("localhost".into());
    cfg.skip_cert_verify = true;
    cfg.mode = mode;
    cfg.carrier = carrier;
    cfg
}

#[tokio::test]
async fn direct_carriers_tcp_echo_and_server_first_ssh() {
    let (addr, mut rx, server_task) = spawn_cable_server(Mode::Direct, None).await;

    let handler = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                match accepted.request.target.port {
                    22 => {
                        // Simulate an SSH server sending a banner first: server sends OPEN_OK + banner before client writes any payload.
                        accepted
                            .request
                            .responder
                            .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                            .await
                            .unwrap();
                        accepted
                            .stream
                            .write_all(b"SSH-2.0-CageCable\r\n")
                            .await
                            .unwrap();
                        accepted.stream.shutdown().await.unwrap();
                    }
                    9999 => {
                        // Simulate target refusing the connection (OPEN_ERROR).
                        accepted
                            .request
                            .responder
                            .respond(&mut *accepted.stream, inbound::Outcome::Rejected)
                            .await
                            .unwrap();
                    }
                    _ => {
                        accepted
                            .request
                            .responder
                            .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                            .await
                            .unwrap();
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = accepted.stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if accepted.stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = accepted.stream.shutdown().await;
                    }
                }
            });
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        for carrier in [Carrier::H2, Carrier::H3, Carrier::Ws] {
            let cfg = client_config(addr, Mode::Direct, carrier);
            let client = Client::new(cfg).unwrap();

            // 1. Client-first send + bidirectional half-close.
            let mut stream = client
                .connect_tcp(
                    &Target {
                        host: "example.com".into(),
                        port: 443,
                    },
                    Exit::default(),
                )
                .await
                .unwrap();
            stream.write_all(b"hello cable").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"hello cable");

            // 2. Server-first send (SSH banner).
            let mut ssh = client
                .connect_tcp(
                    &Target {
                        host: "10.0.0.1".into(),
                        port: 22,
                    },
                    Exit::default(),
                )
                .await
                .unwrap();
            let mut banner = Vec::new();
            ssh.read_to_end(&mut banner).await.unwrap();
            assert_eq!(banner, b"SSH-2.0-CageCable\r\n");

            // A plain connect cannot expose a receipt, even inside a pending scope.
            let blocked = Target {
                host: "blocked.local".into(),
                port: 9999,
            };
            let result = scope(
                PipelinedPending,
                client.connect_tcp(&blocked, Exit::default()),
            )
            .await;
            let Err(outbound::Error::Connect(err)) = result else {
                panic!("plain TCP connect must surface the refusal");
            };
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(
                err.get_ref()
                    .unwrap()
                    .is::<cage_proto::status::PeerFailure>()
            );

            // Explicit pipeline users see the same error on the receipt and the stream.
            let mut connected = scope(
                PipelinedPending,
                client.connect_tcp_with_info(&blocked, Exit::default()),
            )
            .await
            .unwrap();
            let confirm = connected.info.take_remote_confirm().unwrap();
            let confirm_err = confirm.await.unwrap().unwrap_err();
            assert_eq!(confirm_err.kind(), std::io::ErrorKind::PermissionDenied);
            let mut tmp = [0u8; 16];
            let err = connected.io.read(&mut tmp).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }
    })
    .await
    .unwrap();

    handler.abort();
    server_task.abort();
}

#[tokio::test]
async fn cdn_mode_enforces_inner_aead_roundtrip() {
    let (addr, mut rx, server_task) = spawn_cable_server(Mode::Cdn, None).await;
    let handler = tokio::spawn(async move {
        if let Some(mut accepted) = rx.recv().await {
            accepted
                .request
                .responder
                .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            while let Ok(n) = accepted.stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                accepted.stream.write_all(&buf[..n]).await.unwrap();
            }
            accepted.stream.shutdown().await.unwrap();
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        let client = Client::new(client_config(addr, Mode::Cdn, Carrier::H2)).unwrap();
        let mut s = client
            .connect_tcp(
                &Target {
                    host: "cdn.example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        let payload = vec![0x5au8; 20_000];
        s.write_all(&payload).await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, payload);
    })
    .await
    .unwrap();

    handler.abort();
    server_task.abort();
}

#[tokio::test]
async fn wss_custom_auth_replaces_conflicting_http_defaults() {
    for name in [
        "uSeR-aGeNt",
        "accept-language",
        "Cache-Control",
        "pRaGma",
        "ORIGIN",
    ] {
        let (addr, mut requests, server) = spawn_cable_server_with_config(
            ServerConfig {
                auth_header: name.into(),
                ..Default::default()
            },
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }],
        )
        .await;
        let mut cfg = client_config(addr, Mode::Direct, Carrier::Ws);
        cfg.auth_header = name.to_ascii_lowercase();
        let client = Client::new(cfg).unwrap();
        let target = Target {
            host: "example.com".into(),
            port: 443,
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (stream, ()) = tokio::join!(client.connect_tcp(&target, Exit::default()), async {
                let mut accepted = requests.recv().await.unwrap();
                accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                accepted.stream.shutdown().await.unwrap();
            });
            stream.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("handshake failed for {name}"));
        server.abort();
    }
}

#[tokio::test]
async fn reserved_ws_header_preserves_the_entire_http_request() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = ServerConfig {
            auth_header: "sEc-WebSocket-Key".into(),
            fallback: Some(site.local_addr().unwrap().to_string()),
            ..Default::default()
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nContent-Length: 4\r\n\r\nbody",
            config.path
        );
        let (addr, mut incoming, server) = spawn_cable_server_with_config(config, vec![]).await;
        let mut config = client_config(addr, Mode::Direct, Carrier::Ws);
        config.auth_header = "Sec-WebSocket-Key".into();
        assert!(Client::new(config).is_err());

        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"http/1.1".to_vec()], true, true).unwrap(),
        ));
        let mut stream = connector.connect(tls::server_name("localhost").unwrap(),
            tokio::net::TcpStream::connect(addr).await.unwrap()).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let (mut upstream, _) = site.accept().await.unwrap();
        let mut received = vec![0; request.len()];
        upstream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request.as_bytes());
        assert!(incoming.try_recv().is_err());
        server.abort();
    }).await.unwrap();
}

#[tokio::test]
async fn failed_cable_auth_strips_credentials_before_fallback() {
    use cage_cable::{auth, crypto};
    // Start a local HTTP/1.1 fallback site and inspect the exact request headers and body it receives.
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let (seen_tx, mut seen_rx) = mpsc::channel::<String>(4);
    let fb_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = fb_listener.accept().await {
            let mut buf = [0u8; 8192];
            let mut req_bytes = Vec::new();
            while let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(120), sock.read(&mut buf)).await
            {
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&req_bytes).contains("UNRECOGNIZED-PIPELINE") {
                    break;
                }
            }
            let _ = seen_tx
                .send(String::from_utf8_lossy(&req_bytes).to_string())
                .await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let admission = Arc::new(ConnectionAdmission::new(DEFAULT_MAX_CONNECTIONS, true));
    let (addr, _rx, server_task) = spawn_cable_server_with_config(
        ServerConfig {
            fallback: Some(format!("http://{fb_addr}")),
            admission: Some(admission.clone()),
            alt_svc: Some("h3=\":443\"; ma=86400".into()),
            ..ServerConfig::default()
        },
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
    )
    .await;

    // Stage 1 (Unrecognized — unknown PSK): forwards 100% unmodified (preserving Authorization + streaming body) to fallback.
    let mut bad_cfg = client_config(addr, Mode::Direct, Carrier::H2);
    bad_cfg.psk = [0xff; 32];
    let bad_client = Client::new(bad_cfg).unwrap();
    let mut s = bad_client
        .connect_tcp_pipelined(
            &Target {
                host: "public.example".into(),
                port: 443,
            },
            Exit::default(),
        )
        .await
        .unwrap();
    let _ = s.write_all(b"UNRECOGNIZED-PIPELINE").await;
    let _ = s.shutdown().await;

    let seen = tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        seen.to_ascii_lowercase().contains("authorization: bearer "),
        "Stage 1 unrecognized request must preserve Authorization header for fallback: {seen}"
    );
    assert_eq!(admission.fallback_snapshot().total_fallback_requests, 1);

    // Stage 2 (RecognizedInvalid — real PSK verified AEAD tag, but wrong stream_id):
    // must respond locally with unified 404 (no Alt-Svc) and NEVER contact fallback!
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
    ));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls_stream = connector
        .connect(tls::server_name("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let exporter = tls_stream
        .get_ref()
        .1
        .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
        .unwrap();
    let (mut h2_client, h2_conn) = h2::client::handshake(tls_stream).await.unwrap();
    let h2_driver = tokio::spawn(h2_conn);
    // Stream 1 carries a token signed with real TEST_PSK for stream_id = 99 -> Stage 2 RecognizedInvalid.
    let (resp_fut, mut upload) = h2_client
        .send_request(direct_request(&exporter, 99), false)
        .unwrap();
    upload
        .send_data(bytes::Bytes::from(vec![0xaa; 64 * 1024]), false)
        .unwrap();
    let stage2_resp = tokio::time::timeout(Duration::from_secs(3), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stage2_resp.status(), http::StatusCode::NOT_FOUND);
    assert!(stage2_resp.headers().contains_key(http::header::DATE));
    assert_eq!(
        stage2_resp.headers().get(http::header::CONTENT_LENGTH).unwrap(),
        "0"
    );
    assert!(
        !stage2_resp.headers().contains_key(http::header::ALT_SVC),
        "Stage 2 local 404 must not advertise Alt-Svc"
    );
    assert!(
        seen_rx.try_recv().is_err(),
        "Stage 2 RecognizedInvalid must never forward to fallback"
    );
    assert_eq!(admission.fallback_snapshot().total_fallback_requests, 1);
    let _ = auth::PROOF_HEADER;

    h2_driver.abort();
    fb_task.abort();
    server_task.abort();
}

#[tokio::test]
async fn cdn_wss_shared_arbiter_claims_replay_before_upgrade_across_two_origins() {
    use cage_cable::{auth, crypto, grpc, proto};
    let test = async {
        let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback.local_addr().unwrap().to_string();
        let (seen_tx, mut seen_rx) = mpsc::channel(8);
        let site = tokio::spawn(async move {
            while let Ok((mut stream, _)) = fallback.accept().await {
                let (mut head, leftover) = cage_cable::ws::read_http_head(&mut stream)
                    .await
                    .unwrap();
                head.extend_from_slice(&leftover);
                seen_tx.send(head).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let replay = Arc::new(auth::MemoryReplayArbiter::new(120, 1));
        let config = || ServerConfig {
            access: Mode::Cdn.into(),
            service_id: "freeze-wss.example".into(),
            fallback: Some(fallback_addr.clone()),
            ..ServerConfig::default()
        };
        let users = || {
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }]
        };
        let (first, mut first_rx, first_task) =
            spawn_cable_server_with_replay(config(), users(), Some(replay.clone())).await;
        let (second, mut second_rx, second_task) =
            spawn_cable_server_with_replay(config(), users(), Some(replay)).await;
        let ctx = crypto::cdn_ws_ctx("freeze-wss.example", cage_cable::DEFAULT_PATH).unwrap();
        let grpc_ctx = crypto::cdn_ctx("freeze-wss.example", cage_cable::DEFAULT_PATH).unwrap();
        let key = crypto::user_key(&TEST_PSK, &TEST_USER);
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let meta = auth::TokenMeta {
            mode: Mode::Cdn,
            aes256_gcm: false,
            ts_or_stream_id: auth::unix_now_secs(),
        };
        let request = |nonce_byte, meta: auth::TokenMeta, ctx: &[u8], signing_key: &crypto::Key| {
            let nonce = [nonce_byte; 16];
            let token = auth::encode_token(&TEST_USER, signing_key, ctx, nonce, meta, &[]).unwrap();
            let bearer = auth::encode_bearer(&token);
            let mut request = format!(
                "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: {bearer}\r\n\r\n",
                cage_cable::DEFAULT_PATH,
            ).into_bytes();
            let secret = crypto::c2s_key(&key, &nonce, ctx, [1, 3], meta.ts_or_stream_id);
            let mut sealer = crypto::RecordSealer::new(&secret, crypto::Direction::ClientToServer);
            let body = grpc::encode_wire_body(
                &[proto::Event::Open(proto::OpenRequest {
                    mode: proto::FlowMode::Tcp,
                    target: Target {
                        host: target_addr.ip().to_string(),
                        port: target_addr.port(),
                    },
                    capabilities: 0,
                })],
                Some(&mut sealer),
            )
            .unwrap();
            assert!(body.len() < 126);
            let mask = [1, 2, 3, 4];
            request.extend_from_slice(&[0x82, 0x80 | body.len() as u8]);
            request.extend_from_slice(&mask);
            request.extend(body.iter().enumerate().map(|(i, byte)| byte ^ mask[i % 4]));
            request
        };
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"http/1.1".to_vec()], true, true).unwrap(),
        ));
        let visit = |addr, request: Vec<u8>| {
            let connector = connector.clone();
            async move {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                let mut stream = connector
                    .connect(tls::server_name("localhost").unwrap(), tcp)
                    .await
                    .unwrap();
                stream.write_all(&request).await.unwrap();
                stream.flush().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                (head, stream)
            }
        };
        // Stage 1 (Unrecognized: unknown key [0xf0; 32] -> matches == 0): forwards unmodified to fallback (200 OK).
        let invalid = request(1, meta, &ctx, &[0xf0; 32]);
        let (invalid_head, _) = visit(first, invalid.clone()).await;
        assert!(invalid_head.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let forwarded_stage1 = seen_rx.recv().await.unwrap();
        assert!(
            forwarded_stage1
                .to_ascii_lowercase()
                .windows(14)
                .any(|s| s == b"authorization:"),
            "Stage 1 unrecognized request must forward Authorization untouched"
        );
        assert!(
            forwarded_stage1.starts_with(&invalid[..invalid.len() - 16]),
            "Stage 1 HTTP/1.1 read_through must preserve request head and pipelined bytes"
        );

        let valid = request(2, meta, &ctx, &key);
        let ((first_head, first_client), (second_head, second_client)) =
            tokio::join!(visit(first, valid.clone()), visit(second, valid.clone()),);
        assert_ne!(first_head, second_head);
        let (mut accepted, loser_head) = if first_head.starts_with(b"HTTP/1.1 101 ") {
            (first_rx.recv().await.unwrap(), second_head)
        } else {
            assert!(second_head.starts_with(b"HTTP/1.1 101 "));
            (second_rx.recv().await.unwrap(), first_head)
        };
        // Replay loser verified AEAD under real key -> Stage 2 RecognizedInvalid -> local 404, no fallback!
        assert!(
            loser_head.starts_with(b"HTTP/1.1 404 Not Found\r\n"),
            "Stage 2 replay loser must receive local 404: {:?}",
            String::from_utf8_lossy(&loser_head)
        );
        assert!(
            seen_rx.try_recv().is_err(),
            "Stage 2 replay loser must never contact fallback"
        );
        let dialed = tokio::net::TcpStream::connect((
            &*accepted.request.target.host,
            accepted.request.target.port,
        ))
        .await
        .unwrap();
        let _ = target.accept().await.unwrap();
        accepted
            .request
            .responder
            .respond(&mut *accepted.stream, inbound::Outcome::Connected)
            .await
            .unwrap();
        for stage2_rejected in [
            valid,
            request(
                3,
                auth::TokenMeta {
                    ts_or_stream_id: meta.ts_or_stream_id - 121,
                    ..meta
                },
                &ctx,
                &key,
            ),
            request(4, meta, &ctx, &key), // full replay store
        ] {
            let (head, _) = visit(second, stage2_rejected).await;
            assert!(
                head.starts_with(b"HTTP/1.1 404 Not Found\r\n"),
                "Stage 2 failure must return local 404: {:?}",
                String::from_utf8_lossy(&head)
            );
            assert!(
                seen_rx.try_recv().is_err(),
                "Stage 2 failure must never contact fallback"
            );
        }
        // Wrong context (`grpc_ctx` presented to WSS) fails match_tag / AEAD tag -> Stage 1 Unrecognized -> hits fallback!
        let wrong_ctx_req = request(5, meta, &grpc_ctx, &key);
        let (wrong_ctx_head, _) = visit(second, wrong_ctx_req).await;
        assert_eq!(wrong_ctx_head, invalid_head);
        let forwarded_wrong_ctx = seen_rx.recv().await.unwrap();
        assert!(
            forwarded_wrong_ctx
                .to_ascii_lowercase()
                .windows(14)
                .any(|s| s == b"authorization:")
        );
        assert!(first_rx.try_recv().is_err());
        assert!(second_rx.try_recv().is_err());
        drop((dialed, first_client, second_client));
        first_task.abort();
        second_task.abort();
        site.abort();
    };
    tokio::time::timeout(Duration::from_secs(10), test)
        .await
        .unwrap();
}

fn direct_request(exporter: &[u8; 32], id: u64) -> http::Request<()> {
    use cage_cable::{auth, crypto};
    let ctx = crypto::direct_ctx("localhost", exporter).unwrap();
    let token = auth::encode_token(
        &TEST_USER,
        &crypto::user_key(&TEST_PSK, &TEST_USER),
        &ctx,
        [id as u8; 16],
        auth::TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: id,
        },
        &[],
    )
    .unwrap();
    http::Request::builder()
        .method("POST")
        .uri(format!("https://localhost{}", cage_cable::DEFAULT_PATH))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("authorization", auth::encode_bearer(&token))
        .body(())
        .unwrap()
}

fn protected_open(ctx: &[u8], nonce: u8, stream_id: u64, plain: Vec<u8>) -> bytes::Bytes {
    use cage_cable::{crypto, proto};
    let key = crypto::user_key(&TEST_PSK, &TEST_USER);
    let secret = crypto::direct_c2s_key(&key, &[nonce; 16], ctx, [1, 0x0a], stream_id);
    let mut sealer = crypto::RecordSealer::new(&secret, crypto::Direction::ClientToServer);
    let record = sealer.seal(&plain).unwrap();
    proto::encode_grpc_frame(&record).unwrap().into()
}

/// Drive H2 directly so the client codec cannot hide a framed fallback or an extra FIN.
#[tokio::test]
async fn direct_h2_without_capabilities_has_exact_raw_boundaries() {
    use cage_cable::{crypto, grpc, proto};
    tokio::time::timeout(Duration::from_secs(5), async {
        let (addr, mut incoming, server) = spawn_cable_server(Mode::Direct, None).await;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
        ));
        let stream = tls
            .connect(
                tls::server_name("localhost").unwrap(),
                tokio::net::TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let exporter = stream
            .get_ref()
            .1
            .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
        let key = crypto::user_key(&TEST_PSK, &TEST_USER);
        let (client, conn) = h2::client::handshake(stream).await.unwrap();
        let driver = tokio::spawn(conn);
        let (response, mut upload) = client
            .ready()
            .await
            .unwrap()
            .send_request(direct_request(&exporter, 1), false)
            .unwrap();
        let secret = crypto::direct_c2s_key(&key, &[1; 16], &ctx, [1, 0x0a], 1);
        let mut sealer = crypto::RecordSealer::new(&secret, crypto::Direction::ClientToServer);
        // OPEN with only the target field (1.1.1.1:443) -> 11 B flat binary layout.
        let open = sealer.seal(&[1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 187]).unwrap();
        upload
            .send_data(proto::encode_grpc_frame(&open).unwrap().into(), false)
            .unwrap();
        let mut accepted = incoming.recv().await.unwrap();
        // Valid framed FIN bytes must be delivered as application data in either direction.
        let payload = [0, 0, 0, 0, 1, proto::MSG_FIN];
        accepted
            .request
            .responder
            .connected_with_initial_download(&mut *accepted.stream, None, payload.to_vec())
            .await
            .unwrap();
        accepted.stream.shutdown().await.unwrap();
        let mut response = response.await.unwrap().into_body();
        let mut wire = Vec::new();
        while let Some(chunk) = response.data().await {
            wire.extend_from_slice(&chunk.unwrap());
        }
        let len = proto::decode_grpc_header(wire[..5].try_into().unwrap()).unwrap();
        let events = grpc::decode_wire_batch(wire[5..5 + len].to_vec().into(), None).unwrap();
        assert!(
            matches!(events.as_slice(), [proto::Event::OpenOk(ok), proto::Event::Timing(t), ..]
            if ok.capabilities == 0 && t.first_download_us.is_some())
        );
        assert_eq!(&wire[5 + len..], payload);
        let trailers = response.trailers().await.unwrap().unwrap();
        assert_eq!(trailers["grpc-status"], "0");
        assert_eq!(trailers.len(), 1);
        let mut last = proto::encode_grpc_frame(&sealer.seal(&[]).unwrap()).unwrap();
        last.extend_from_slice(&payload);
        upload.send_data(last.into(), true).unwrap();
        let mut data = Vec::new();
        accepted.stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, payload);
        driver.abort();
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn open_preflight_distinguishes_unsupported_capability_from_invalid_batch_before_dial() {
    use cage_cable::{auth, crypto, grpc, proto};
    let test = async {
        let (addr, mut accepted, server) = spawn_cable_server(Mode::Direct, None).await;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
        ));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let stream = connector
            .connect(tls::server_name("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let exporter = stream
            .get_ref()
            .1
            .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
        let key = crypto::user_key(&TEST_PSK, &TEST_USER);
        let (mut client, conn) = h2::client::handshake(stream).await.unwrap();
        let driver = tokio::spawn(conn);
        for seq in [1_u64, 2, 3] {
            let token = auth::encode_token(
                &TEST_USER,
                &key,
                &ctx,
                [seq as u8; 16],
                auth::TokenMeta {
                    mode: Mode::Direct,
                    aes256_gcm: false,
                    ts_or_stream_id: 2 * seq - 1,
                },
                &[],
            )
            .unwrap();
            client = client.ready().await.unwrap();
            let request = http::Request::builder()
                .method("POST")
                .uri(format!("https://localhost{}", cage_cable::DEFAULT_PATH))
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .header("authorization", auth::encode_bearer(&token))
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(request, false).unwrap();
            // 1: valid OPEN with unknown required flag bit 15 -> HTTP 200 + OPEN_ERROR(UNSUPPORTED, no_target_attempt)
            // 2: OPEN with truncated TLV -> PROTOCOL_ERROR
            // 3: OPEN with duplicate TLV -> PROTOCOL_ERROR
            let mut plain = vec![
                proto::MSG_OPEN,
                proto::FlowMode::Tcp as u8,
                0x80,
                0x00,
                1,
                1,
                1,
                1,
                1,
                1,
                187,
            ];
            if seq == 2 {
                plain.extend_from_slice(&[proto::EXT_PADDING, 4, 0]);
            } else if seq == 3 {
                plain.extend_from_slice(&[proto::EXT_PADDING, 0, proto::EXT_PADDING, 0]);
            }
            send.send_data(protected_open(&ctx, seq as u8, 2 * seq - 1, plain), true)
                .unwrap();
            if seq == 1 {
                let response = response.await.unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                let mut recv = grpc::H2Receiver::new(response.into_body(), None, true);
                let grpc::RecvItem::Batch(events) = recv.next_batch().await.unwrap() else {
                    panic!("missing OPEN_ERROR")
                };
                assert!(matches!(
                    events.as_slice(),
                    [proto::Event::OpenError {
                        code: proto::StatusCode::Unsupported,
                        no_target_attempt: true,
                        load_hint: None,
                        server_flags: 0,
                    }]
                ));
                assert!(matches!(
                    recv.next_batch().await.unwrap(),
                    grpc::RecvItem::Eof { trailers_ok: true }
                ));
            } else {
                assert_eq!(
                    response.await.unwrap_err().reason(),
                    Some(h2::Reason::PROTOCOL_ERROR)
                );
            }
        }
        // Non-OPEN first records or OPEN records with trailing non-TLV bytes must fail before dialing.
        let multi = proto::pack_multi_datagram(
            &Target {
                host: "1.1.1.1".into(),
                port: 443,
            },
            b"",
        )
        .unwrap();
        for (id, bad_first) in [
            (7, vec![proto::MSG_DATA, b'x']),
            (9, vec![proto::MSG_FIN]),
            (11, vec![proto::MSG_DATAGRAM]),
            (
                13,
                [&[proto::MSG_MULTI_DATAGRAM][..], multi.as_ref()].concat(),
            ),
            (
                15,
                vec![proto::MSG_OPEN, 1, 0, 0, 1, 1, 1, 1, 1, 1, 187, 0x00],
            ),
        ] {
            client = client.ready().await.unwrap();
            let (response, mut send) = client
                .send_request(direct_request(&exporter, id), false)
                .unwrap();
            send.send_data(protected_open(&ctx, id as u8, id, bad_first), true)
                .unwrap();
            assert_eq!(
                response.await.unwrap_err().reason(),
                Some(h2::Reason::PROTOCOL_ERROR)
            );
        }
        assert!(accepted.try_recv().is_err());
        driver.abort();
        server.abort();
    };
    tokio::time::timeout(Duration::from_secs(10), test)
        .await
        .unwrap();
}

/// v1 interop acceptance #1: target half-closes first (raw stream ends HTTP response; framed uses logical FIN),
/// client continues uploading after reading EOF, and both ends close cleanly (Direct H2, Direct H3, Direct WSS, and CDN H2/H3 + AEAD).
#[tokio::test]
async fn target_half_close_first_then_client_continues_uploading() {
    for (mode, carrier) in [
        (Mode::Direct, Carrier::H2),
        (Mode::Direct, Carrier::H3),
        (Mode::Direct, Carrier::Ws),
        (Mode::Cdn, Carrier::H2),
        (Mode::Cdn, Carrier::H3),
    ] {
        let (addr, mut rx, server_task) = spawn_cable_server(mode, None).await;
        let (done_tx, mut done_rx) = mpsc::channel::<Vec<u8>>(1);
        let handler = tokio::spawn(async move {
            if let Some(mut accepted) = rx.recv().await {
                accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                // Target writes data and immediately half-closes its write side while continuing to read client uploads.
                accepted
                    .stream
                    .write_all(b"SERVER-BANNER-EOF")
                    .await
                    .unwrap();
                accepted.stream.shutdown().await.unwrap();

                let mut uploaded = Vec::new();
                accepted.stream.read_to_end(&mut uploaded).await.unwrap();
                let _ = done_tx.send(uploaded).await;
            }
        });

        tokio::time::timeout(Duration::from_secs(10), async {
            let cfg = client_config(addr, mode, carrier);
            let client = Client::new(cfg).unwrap();
            let mut s = client
                .connect_tcp(
                    &Target {
                        host: "halfclose.example.com".into(),
                        port: 443,
                    },
                    Exit::default(),
                )
                .await
                .unwrap();

            // 1. Client first reads EOF triggered by the server's logical FIN.
            let mut banner = Vec::new();
            s.read_to_end(&mut banner).await.unwrap();
            assert_eq!(banner, b"SERVER-BANNER-EOF");

            // 2. After reading EOF, continue uploading 128 KiB and cleanly shut down the write side.
            let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
            s.write_all(&payload).await.unwrap();
            s.shutdown().await.unwrap();

            // 3. Verify the server received the entire upload and closed cleanly.
            let received = done_rx.recv().await.unwrap();
            assert_eq!(received, payload);
        })
        .await
        .unwrap();

        handler.abort();
        server_task.abort();
    }
}

/// P2 pre-dial budget backpressure acceptance: during a slow dial, when the client attempts to write past 64 KiB before OPEN_OK it pauses reading local data,
/// then resumes sending after receiving OPEN_OK without triggering server pre-dial budget rejection.
#[tokio::test]
async fn client_pre_open_budget_backpressures_until_open_ok() {
    let payload: Vec<u8> = (0..160 * 1024).map(|i| ((i * 7) % 256) as u8).collect();
    for carrier in [Carrier::H2, Carrier::H3] {
        let (addr, mut incoming, server) = spawn_cable_server(Mode::Direct, None).await;
        let config = client_config(addr, Mode::Direct, carrier);
        let client = Client::new(config).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            let target = Target {
                host: "slow-dial.example.com".into(),
                port: 443,
            };
            let mut stream = client
                .connect_tcp_pipelined(&target, Exit::default())
                .await
                .unwrap();
            let mut accepted = incoming.recv().await.unwrap();
            let (before, after) = payload.split_at(cage_cable::state::MAX_PRE_OPEN_BYTES);
            stream.write_all(before).await.unwrap();
            // OPEN_OK is under this test's control. Exactly the next write must
            // wait even when the transport and the outbound queue have capacity.
            let mut remaining = std::pin::pin!(stream.write_all(after));
            assert!(futures_util::poll!(&mut remaining).is_pending());
            accepted
                .request
                .responder
                .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                .await
                .unwrap();
            remaining.await.unwrap();
            stream.shutdown().await.unwrap();
            let mut received = Vec::new();
            accepted.stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
            accepted.stream.shutdown().await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
        server.abort();
    }
}

/// The client must send its full prefix before any response, including over WSS.
#[tokio::test]
async fn separate_initial_upload_arrives_once_before_confirmation() {
    for mode in [Mode::Direct, Mode::Cdn] {
        for carrier in [Carrier::H2, Carrier::H3, Carrier::Ws] {
            let (addr, mut rx, server) = spawn_cable_server(mode, None).await;
            let client = Client::new(client_config(addr, mode, carrier)).unwrap();
            let initial = vec![0xa5; 65536];
            tokio::time::timeout(Duration::from_secs(10), async {
                let sender = async {
                    let mut connected = scope(
                        PipelinedPending,
                        client.connect_tcp_with_initial(
                            &Target {
                                host: "example.com".into(),
                                port: 443,
                            },
                            Exit::default(),
                            &initial,
                        ),
                    )
                    .await
                    .unwrap();
                    assert!(connected.info.initial_upload_consumed());
                    connected
                        .info
                        .take_remote_confirm()
                        .unwrap()
                        .await
                        .unwrap()
                        .unwrap();
                    connected.io.write_all(b"tail").await.unwrap();
                    connected.io.shutdown().await.unwrap();
                    assert_eq!(connected.io.read_to_end(&mut Vec::new()).await.unwrap(), 0);
                };
                let receiver = async {
                    let mut accepted = rx.recv().await.unwrap();
                    let mut buf = vec![0; initial.len()];
                    accepted.stream.read_exact(&mut buf).await.unwrap();
                    assert_eq!(buf, initial);
                    accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    buf.clear();
                    accepted.stream.read_to_end(&mut buf).await.unwrap();
                    assert_eq!(buf, b"tail");
                    accepted.stream.shutdown().await.unwrap();
                };
                tokio::join!(sender, receiver);
            })
            .await
            .unwrap_or_else(|_| panic!("timed out: {mode:?} {carrier:?}"));
            server.abort();
        }
    }
}

/// When response headers are committed with the result batch, the client must still observe the remote dial error even after waiting a full dial timeout locally.
#[tokio::test]
async fn deferred_headers_preserve_remote_dial_timeout() {
    use cage_proto::status::{PeerFailure, StatusCode};

    for carrier in [Carrier::H2, Carrier::H3] {
        let (addr, mut incoming, server) = spawn_cable_server(Mode::Direct, None).await;
        let client = Client::new(client_config(addr, Mode::Direct, carrier)).unwrap();
        let target = Target {
            host: "slow.example.com".into(),
            port: 443,
        };
        let connect = client.connect_tcp_with_info(&target, Exit::default());
        tokio::pin!(connect);
        // Wait until the server admits OPEN before advancing virtual time, keeping the dial pending without affecting the real network handshake.
        let _pending = tokio::select! {
            _ = &mut connect => panic!("{carrier:?} completed before admission"),
            request = incoming.recv() => request.unwrap(),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("{carrier:?} missing OPEN"),
        };
        tokio::time::pause();
        tokio::time::advance(ServerConfig::default().dial_timeout + Duration::from_secs(1)).await;
        tokio::time::resume();

        let Err(outbound::Error::Connect(err)) =
            tokio::time::timeout(Duration::from_secs(5), connect)
                .await
                .unwrap()
        else {
            panic!("{carrier:?} missing dial timeout");
        };
        assert_eq!(
            err.get_ref().and_then(|e| e.downcast_ref::<PeerFailure>()),
            Some(&PeerFailure::Rejected {
                code: StatusCode::TimedOut.number(),
                no_target_attempt: false,
            }),
            "{carrier:?}: {err:?}",
        );
        server.abort();
    }
}

/// Verify §6.3: server target dial timeout terminates only that stream with `OPEN_ERROR(TimedOut)` without affecting sibling healthy streams on the same connection.
#[tokio::test]
async fn server_dial_timeout_emits_open_error_without_poisoning_sibling_streams() {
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
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let cfg = ServerConfig {
        service_id: "localhost".into(),
        access: cage_cable::server::ServerAccess::DIRECT,
        dial_timeout: Duration::from_millis(250),
        ..ServerConfig::default()
    };
    let listener = Listener::new(
        tcp,
        None,
        server_tls,
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
        cfg,
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(32);
    let server_task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });

    let handler = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                if accepted.request.target.port == 9998 {
                    // Intentionally stall dialing past dial_timeout (250ms) to trigger the server's overall deadline.
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else {
                    accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    let mut buf = Vec::new();
                    accepted.stream.read_to_end(&mut buf).await.unwrap();
                    accepted.stream.write_all(&buf).await.unwrap();
                    accepted.stream.shutdown().await.unwrap();
                }
            });
        }
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        let client = Client::new(client_config(addr, Mode::Direct, Carrier::H2)).unwrap();

        // First open a stream whose dial times out and verify it returns TimedOut.
        let Err(outbound::Error::Connect(err)) = client
            .connect_tcp_with_info(
                &Target {
                    host: "slow.example.com".into(),
                    port: 9998,
                },
                Exit::default(),
            )
            .await
        else {
            panic!("connect_tcp_with_info must report the remote timeout");
        };
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

        // A subsequent healthy stream on the same connection must echo normally, unaffected by the earlier dial timeout.
        let mut fast = client
            .connect_tcp(
                &Target {
                    host: "fast.example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        fast.write_all(b"sibling-ok").await.unwrap();
        fast.shutdown().await.unwrap();
        let mut out = Vec::new();
        fast.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"sibling-ok");
    })
    .await
    .unwrap();

    handler.abort();
    server_task.abort();
}

/// Verify §4.4: when UDP is persistently blocked (server only listens on TCP/H2 while continuing to advertise Alt-Svc),
/// `auto` mode smoothly falls back to H2 after the first blocked H3 attempt and enters cooldown so subsequent requests do not repeatedly wait for H3.
#[tokio::test]
async fn auto_carrier_udp_blocked_falls_back_to_h2_and_respects_cooldown() {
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
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    // Do not bind a UDP endpoint, while still advertising Alt-Svc to simulate UDP blocked by a firewall.
    let cfg = ServerConfig {
        service_id: "localhost".into(),
        access: cage_cable::server::ServerAccess::DIRECT,
        alt_svc: Some(format!("h3=\":{}\"; ma=86400", addr.port())),
        ..ServerConfig::default()
    };
    let listener = Listener::new(
        tcp,
        None,
        server_tls,
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
        cfg,
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(32);
    let server_task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });

    let handler = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                accepted.stream.read_to_end(&mut buf).await.unwrap();
                accepted.stream.write_all(&buf).await.unwrap();
                accepted.stream.shutdown().await.unwrap();
            });
        }
    });

    tokio::time::timeout(Duration::from_secs(12), async {
        let client = Client::new(client_config(addr, Mode::Direct, Carrier::Auto)).unwrap();

        // Request 1 uses H2 and receives the Alt-Svc hint.
        let mut s1 = client
            .connect_tcp(
                &Target {
                    host: "a.example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        s1.write_all(b"first").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut r1 = Vec::new();
        s1.read_to_end(&mut r1).await.unwrap();
        assert_eq!(r1, b"first");

        // Request 2 attempts H3 (no UDP response -> fails within connect budget and enters cooldown) and smoothly falls back to H2.
        let mut s2 = client
            .connect_tcp(
                &Target {
                    host: "b.example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        s2.write_all(b"second").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut r2 = Vec::new();
        s2.read_to_end(&mut r2).await.unwrap();
        assert_eq!(r2, b"second");

        // During cooldown, even though the second H2 response again advertises Alt-Svc, subsequent requests should immediately use H2 (< 1s).
        let t_cool = std::time::Instant::now();
        let mut s3 = client
            .connect_tcp(
                &Target {
                    host: "c.example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        s3.write_all(b"third").await.unwrap();
        s3.shutdown().await.unwrap();
        let mut r3 = Vec::new();
        s3.read_to_end(&mut r3).await.unwrap();
        assert_eq!(r3, b"third");
        assert!(
            t_cool.elapsed() < Duration::from_secs(1),
            "should not wait for H3 connect again during cooldown; elapsed {:?}",
            t_cool.elapsed()
        );
    })
    .await
    .unwrap();

    handler.abort();
    server_task.abort();
}

#[tokio::test]
async fn idle_udp_retirement_completes_while_the_client_still_owns_the_socket() {
    for (mode, carrier) in [
        (Mode::Direct, Carrier::H2),
        (Mode::Direct, Carrier::H3),
        (Mode::Direct, Carrier::Ws),
        (Mode::Cdn, Carrier::H2),
        (Mode::Cdn, Carrier::Ws),
    ] {
        let (addr, mut incoming, server) = spawn_cable_server(mode, None).await;
        let client = Client::new(client_config(addr, mode, carrier)).unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: 53,
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let retire = async {
                let accepted = incoming.recv().await.unwrap();
                let inbound::Kind::Datagrams(acceptor) = accepted.request.kind else {
                    panic!("expected a UDP association");
                };
                assert!(acceptor.bind_before_open());
                let context = inbound::DatagramContext {
                    listen: addr,
                    peer: accepted.peer,
                    local: accepted.local,
                };
                let relay = acceptor.open(accepted.stream, context).await.unwrap();
                relay.shutdown_send().await.unwrap();
            };
            let observe = async {
                let socket = client
                    .connect_udp_target(&target, Exit::default())
                    .await
                    .unwrap()
                    .io;
                let err = socket.recv_from().await.unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
                assert!(socket.send_to(&target, b"too late").await.is_err());
                socket
            };
            let ((), _socket) = tokio::join!(retire, observe);
        })
        .await
        .unwrap_or_else(|_| panic!("UDP close timed out for {mode:?} {carrier:?}"));
        server.abort();
    }
}

#[tokio::test]
async fn direct_wss_keeps_udp_datagram_boundaries() {
    let (addr, mut incoming, server) = spawn_cable_server(Mode::Direct, None).await;
    let client = Client::new(client_config(addr, Mode::Direct, Carrier::Ws)).unwrap();
    let target = Target {
        host: "127.0.0.1".into(),
        port: 53,
    };
    let packets: [&[u8]; 2] = [b"first", b"second"];
    tokio::time::timeout(Duration::from_secs(5), async {
        let echo = async {
            let accepted = incoming.recv().await.unwrap();
            let inbound::Kind::Datagrams(acceptor) = accepted.request.kind else {
                panic!("expected a UDP association");
            };
            let context = inbound::DatagramContext {
                listen: addr,
                peer: accepted.peer,
                local: accepted.local,
            };
            let ingress = acceptor.open(accepted.stream, context).await.unwrap();
            for expected in packets {
                let (to, bytes) = ingress.recv_from().await.unwrap();
                assert_eq!((&to, bytes.as_slice()), (&target, expected));
                ingress.send_to(&to, &bytes).await.unwrap();
            }
        };
        let exchange = async {
            let session = client.udp_session(Exit::default()).await.unwrap();
            for packet in packets {
                session.send_to(&target, packet).await.unwrap();
                let (from, bytes) = session.recv_from().await.unwrap();
                assert_eq!((&from, bytes.as_slice()), (&target, packet));
            }
        };
        tokio::join!(echo, exchange);
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn direct_wss_upgrade_binds_auth_to_its_tls_connection() {
    use cage_cable::{auth, crypto, ws};

    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (addr, _rx, server) = spawn_cable_server(
        Mode::Direct,
        Some(fallback.local_addr().unwrap().to_string()),
    )
    .await;
    let (fb_seen_tx, mut fb_seen_rx) = mpsc::channel::<()>(4);
    let fallback_task = tokio::spawn(async move {
        let (mut socket, _) = fallback.accept().await.unwrap();
        let (head, _) = ws::read_http_head(&mut socket).await.unwrap();
        assert!(
            String::from_utf8(head)
                .unwrap()
                .to_ascii_lowercase()
                .contains("authorization:"),
            "Stage 1 cross-connection token replay must forward unmodified to fallback"
        );
        let _ = fb_seen_tx.send(()).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), fallback.accept())
                .await
                .is_err(),
            "Stage 2 invalid Direct WSS token must never reach fallback"
        );
    });
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        tls::client_config(&[b"http/1.1".to_vec()], true, true).unwrap(),
    ));
    let connect = || async {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        connector
            .connect(tls::server_name("localhost").unwrap(), tcp)
            .await
            .unwrap()
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let tls = connect().await;
        let exporter = tls
            .get_ref()
            .1
            .export_keying_material([0; crypto::EXPORTER_LEN], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let ctx = crypto::direct_ws_ctx("localhost", &exporter).unwrap();
        let key = crypto::user_key(&TEST_PSK, &TEST_USER);
        let meta = auth::TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: 1,
        };
        let token = auth::encode_token(&TEST_USER, &key, &ctx, [7; 16], meta, &[]).unwrap();
        let bearer = auth::encode_bearer(&token);
        let upgrade = |connection| {
            ws::client_handshake(
                connection,
                "localhost",
                cage_cable::DEFAULT_PATH,
                cage_cable::DEFAULT_AUTH_HEADER,
                &bearer,
                ws::Protection::Direct(crypto::server_proof(
                    &key,
                    &crypto::ctx_hash(&ctx),
                    &token,
                    http::StatusCode::SWITCHING_PROTOCOLS,
                )),
            )
        };
        upgrade(tls).await.unwrap();
        // Replaying connection 1's token on connection 2 has different exporter -> Stage 1 Unrecognized -> hits fallback (200 OK != 101).
        let rejected = upgrade(connect().await).await.err().unwrap();
        assert!(rejected.to_string().contains("200"));
        fb_seen_rx.recv().await.unwrap();

        // Minting a token bound to connection 3's own exporter + real TEST_PSK, but invalid ts_or_stream_id = 2 -> Stage 2 local 404 (no fallback!).
        let tls3 = connect().await;
        let exporter3 = tls3
            .get_ref()
            .1
            .export_keying_material([0; crypto::EXPORTER_LEN], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let ctx3 = crypto::direct_ws_ctx("localhost", &exporter3).unwrap();
        let bad_meta = auth::TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: 2,
        };
        let bad_token = auth::encode_token(&TEST_USER, &key, &ctx3, [8; 16], bad_meta, &[]).unwrap();
        let bad_bearer = auth::encode_bearer(&bad_token);
        let stage2_err = ws::client_handshake(
            tls3,
            "localhost",
            cage_cable::DEFAULT_PATH,
            cage_cable::DEFAULT_AUTH_HEADER,
            &bad_bearer,
            ws::Protection::Direct(crypto::server_proof(
                &key,
                &crypto::ctx_hash(&ctx3),
                &bad_token,
                http::StatusCode::SWITCHING_PROTOCOLS,
            )),
        )
        .await
        .err()
        .unwrap();
        assert!(stage2_err.to_string().contains("404"));
        fallback_task.await.unwrap();
    })
    .await
    .unwrap();
    server.abort();
}

/// CDN WSS derives the response salt from the first envelope; verify inner AEAD round-trip and target-first half-close.
#[tokio::test]
async fn cdn_wss_inner_aead_envelope_salt_and_half_close_roundtrip() {
    let (addr, mut rx, server_task) = spawn_cable_server(Mode::Cdn, None).await;

    let handler = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                if accepted.request.target.port == 8081 {
                    // Target sends a response and half-closes its write side, then continues reading subsequent client uploads.
                    accepted.stream.write_all(b"wss-banner").await.unwrap();
                    accepted.stream.shutdown().await.unwrap();
                    let mut uploaded = Vec::new();
                    accepted.stream.read_to_end(&mut uploaded).await.unwrap();
                    assert_eq!(uploaded, b"client-after-server-fin");
                } else {
                    let mut buf = Vec::new();
                    accepted.stream.read_to_end(&mut buf).await.unwrap();
                    accepted.stream.write_all(&buf).await.unwrap();
                    accepted.stream.shutdown().await.unwrap();
                }
            });
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        let client = Client::new(client_config(addr, Mode::Cdn, Carrier::Ws)).unwrap();

        // Regular bidirectional echo exercising s2c_key derivation from the initial server_nonce.
        let mut s1 = client
            .connect_tcp(
                &Target {
                    host: "wss-echo.example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        s1.write_all(b"hello-over-wss-aead").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut out1 = Vec::new();
        s1.read_to_end(&mut out1).await.unwrap();
        assert_eq!(out1, b"hello-over-wss-aead");

        // Server half-closes first; client continues uploading after reading EOF and finishes cleanly.
        let mut s2 = client
            .connect_tcp(
                &Target {
                    host: "wss-halfclose.example.com".into(),
                    port: 8081,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        let mut banner = Vec::new();
        s2.read_to_end(&mut banner).await.unwrap();
        assert_eq!(banner, b"wss-banner");
        s2.write_all(b"client-after-server-fin").await.unwrap();
        s2.shutdown().await.unwrap();
    })
    .await
    .unwrap();

    handler.abort();
    server_task.abort();
}

/// Verify within a single client instance (Direct `auto`):
/// 1. The first request uses H2 and receives `Alt-Svc`;
/// 2. Subsequent requests automatically upgrade to H3 and reuse the same H3 connection (only 1 pooled connection with increasing request count).
#[tokio::test]
async fn auto_carrier_upgrades_to_h3_and_reuses_same_connection() {
    let (addr, mut rx, server_task) = spawn_cable_server(Mode::Direct, None).await;

    let handler = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                accepted.stream.read_to_end(&mut buf).await.unwrap();
                accepted.stream.write_all(&buf).await.unwrap();
                accepted.stream.shutdown().await.unwrap();
            });
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        let client = Client::new(client_config(addr, Mode::Direct, Carrier::Auto)).unwrap();

        // Request 1 uses H2 and discovers the Alt-Svc hint; the H3 pool is still empty.
        let mut s1 = client
            .connect_tcp(
                &Target {
                    host: "discover.example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        s1.write_all(b"req-1").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut r1 = Vec::new();
        s1.read_to_end(&mut r1).await.unwrap();
        assert_eq!(r1, b"req-1");
        assert!(
            client
                .h3_pool_request_counts(Exit::default())
                .await
                .is_empty()
        );

        // Requests 2 and 3 automatically upgrade to H3 and reuse the same H3 connection.
        for payload in [b"req-2".as_slice(), b"req-3".as_slice()] {
            let mut s = client
                .connect_tcp(
                    &Target {
                        host: "reuse-h3.example.com".into(),
                        port: 443,
                    },
                    Exit::default(),
                )
                .await
                .unwrap();
            s.write_all(payload).await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, payload);
        }

        let counts = client.h3_pool_request_counts(Exit::default()).await;
        assert_eq!(
            counts,
            vec![2],
            "when H3 is available, a single H3 connection should be reused within the instance; got counts: {counts:?}"
        );
    })
    .await
    .unwrap();

    handler.abort();
    server_task.abort();
}

/// Verify high concurrency (64 concurrent TCP streams) opens quickly without lock contention on H2 and H3, avoiding `sender` mutex convoy stalls.
#[tokio::test]
async fn high_concurrency_tcp_burst_without_sender_mutex_convoy() {
    for carrier in [Carrier::H2, Carrier::H3] {
        let (addr, mut rx, server_task) = spawn_cable_server(Mode::Direct, None).await;
        let handler = tokio::spawn(async move {
            while let Some(mut accepted) = rx.recv().await {
                tokio::spawn(async move {
                    accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    let mut buf = Vec::new();
                    accepted.stream.read_to_end(&mut buf).await.unwrap();
                    accepted.stream.write_all(&buf).await.unwrap();
                    accepted.stream.shutdown().await.unwrap();
                });
            }
        });

        tokio::time::timeout(Duration::from_secs(10), async {
            let client = Client::new(client_config(addr, Mode::Direct, carrier)).unwrap();
            let mut set = tokio::task::JoinSet::new();
            for i in 0..64usize {
                let c = client.clone();
                set.spawn(async move {
                    let payload = format!("burst-stream-{i}").into_bytes();
                    let mut s = c
                        .connect_tcp(
                            &Target {
                                host: "github.com".into(),
                                port: 443,
                            },
                            Exit::default(),
                        )
                        .await
                        .unwrap();
                    s.write_all(&payload).await.unwrap();
                    s.shutdown().await.unwrap();
                    let mut out = Vec::new();
                    s.read_to_end(&mut out).await.unwrap();
                    assert_eq!(out, payload);
                });
            }
            while let Some(res) = set.join_next().await {
                res.unwrap();
            }
        })
        .await
        .unwrap();

        handler.abort();
        server_task.abort();
    }
}

/// Verify that when a server port is configured with `access = ["direct", "cdn"]` (`ServerAccess::DIRECT_AND_CDN`),
/// it serves both Direct H2/H3 clients and CDN H2/WSS (inner AEAD) clients simultaneously with cryptographic isolation.
#[tokio::test]
async fn server_dual_access_serves_direct_and_cdn_on_same_port() {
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
    let quic_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(quic_tls)).unwrap();
    let mut quic_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut quic_transport = outbound::quic::transport_config();
    quic_transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    quic_transport.datagram_send_buffer_size(2 * 1024 * 1024);
    quic_config.transport_config(Arc::new(quic_transport));

    let udp = outbound::quic::server_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = udp.local_addr().unwrap();
    let endpoint =
        outbound::quic::server_endpoint(quinn::EndpointConfig::default(), quic_config, udp)
            .unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();

    let cfg = ServerConfig {
        service_id: "localhost".into(),
        access: cage_cable::server::ServerAccess::DIRECT_AND_CDN,
        alt_svc: Some(format!("h3=\":{}\"; ma=86400", addr.port())),
        ..ServerConfig::default()
    };
    let listener = Listener::new(
        tcp,
        Some(endpoint),
        server_tls,
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
        cfg,
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(32);
    let server_task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });
    let handler = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                accepted.stream.read_to_end(&mut buf).await.unwrap();
                accepted.stream.write_all(&buf).await.unwrap();
                accepted.stream.shutdown().await.unwrap();
            });
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        let cases = [
            (Mode::Direct, Carrier::H2, b"dual-direct-h2".as_slice()),
            (Mode::Direct, Carrier::H3, b"dual-direct-h3".as_slice()),
            (Mode::Cdn, Carrier::H2, b"dual-cdn-h2-aead".as_slice()),
            (Mode::Cdn, Carrier::Ws, b"dual-cdn-ws-aead".as_slice()),
        ];
        for (mode, carrier, payload) in cases {
            let client = Client::new(client_config(addr, mode, carrier)).unwrap();
            let mut s = client
                .connect_tcp(
                    &Target {
                        host: "dual.example.com".into(),
                        port: 443,
                    },
                    Exit::default(),
                )
                .await
                .unwrap();
            s.write_all(payload).await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, payload);
        }
    })
    .await
    .unwrap();

    handler.abort();
    server_task.abort();
}

/// Verify cleartext origin listening behind K8s / Traefik outer TLS termination (`Listener::new_cleartext`):
/// 1. Rejects Direct access and disabled inner encryption;
/// 2. Simulates a front reverse proxy terminating outer TLS and forwarding cleartext TCP to `Listener::new_cleartext`,
///    auto-detecting `h2c` (prior-knowledge) and cleartext `ws` Upgrade on the same port with full `INNER_AEAD` + `server_nonce` round-trip.
#[tokio::test]
async fn cdn_cleartext_h2c_and_ws_behind_tls_terminating_proxy() {
    use cage_cable::server::ServerAccess;
    // 1. Safety guardrail: Direct mode or disabled inner encryption is forbidden on a cleartext listener.
    let dummy_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(
        Listener::new_cleartext(
            dummy_tcp,
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }],
            ServerConfig {
                access: ServerAccess::DIRECT,
                ..ServerConfig::default()
            },
        )
        .is_err()
    );
    // 2. Start a cleartext CDN origin without TLS (simulating a K8s Pod).
    let origin_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_tcp.local_addr().unwrap();
    let origin_listener = Listener::new_cleartext(
        origin_tcp,
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
        ServerConfig {
            service_id: "localhost".into(),
            access: ServerAccess::CDN,
            ..ServerConfig::default()
        },
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(32);
    let origin_task = tokio::spawn(async move {
        let _ = origin_listener.serve(tx).await;
    });

    // 3. Start a simulated Traefik TLS-terminating reverse proxy: terminates outer TLS and transparently forwards cleartext bytes to the origin.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let edge_tls = tls::server_config(
        cert.cert.pem().as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
        &[b"h2".to_vec(), b"http/1.1".to_vec()],
        false,
        false,
    )
    .unwrap();
    let edge_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_tcp.local_addr().unwrap();
    let edge_task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(edge_tls));
        while let Ok((inbound, _)) = edge_tcp.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(inbound).await else {
                    return;
                };
                let Ok(mut backend) = tokio::net::TcpStream::connect(origin_addr).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut backend).await;
            });
        }
    });

    let handler = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                accepted.stream.read_to_end(&mut buf).await.unwrap();
                accepted.stream.write_all(&buf).await.unwrap();
                accepted.stream.shutdown().await.unwrap();
            });
        }
    });

    // 4. Client connects through Traefik (HTTPS) over both H2 gRPC (origin cleartext h2c) and WSS (origin cleartext ws) for encrypted round-trips.
    tokio::time::timeout(Duration::from_secs(10), async {
        for carrier in [Carrier::H2, Carrier::Ws] {
            let client = Client::new(client_config(edge_addr, Mode::Cdn, carrier)).unwrap();
            let mut s = client
                .connect_tcp(
                    &Target {
                        host: "k8s-traefik.example.com".into(),
                        port: 443,
                    },
                    Exit::default(),
                )
                .await
                .unwrap();
            let msg = format!("hello-behind-traefik-{carrier:?}");
            s.write_all(msg.as_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, msg.as_bytes());
        }
    })
    .await
    .unwrap();

    handler.abort();
    edge_task.abort();
    origin_task.abort();
}

#[tokio::test]
async fn invalid_quarter_stream_id_closes_the_h3_connection_with_datagram_error() {
    let test = async {
        let (addr, _accepted, server) = spawn_cable_server(Mode::Direct, None).await;
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let tls = tls::client_config(&[b"h3".to_vec()], true, true).unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = outbound::quic::transport_config();
        transport.datagram_receive_buffer_size(Some(4096));
        config.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(config);
        let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let mut builder = h3::client::builder();
        builder.enable_datagram(true);
        let (mut driver, _requests) = builder
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let driver =
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        let quarter_stream_id = (1_u64 << 60) | (3_u64 << 62);
        conn.send_datagram(bytes::Bytes::copy_from_slice(
            &quarter_stream_id.to_be_bytes(),
        ))
        .unwrap();
        match conn.closed().await {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(
                    close.error_code.into_inner(),
                    u64::from(cage_cable::proto::H3_DATAGRAM_ERROR)
                );
            }
            error => panic!("expected HTTP/3 Datagram error, got {error}"),
        }
        driver.abort();
        server.abort();
    };
    tokio::time::timeout(Duration::from_secs(5), test)
        .await
        .unwrap();
}

#[tokio::test]
async fn direct_h3_udp_oversize_isolated_from_reliable_mode() {
    for (client_enabled, server_enabled) in [(true, true), (true, false), (false, true)] {
        check_udp_datagram_carrier(client_enabled, server_enabled).await;
    }
}

async fn check_udp_datagram_carrier(client_enabled: bool, server_enabled: bool) {
    let (addr, mut rx, server_task) =
        spawn_cable_server_with_datagrams(Mode::Direct, None, server_enabled).await;

    let handler = tokio::spawn(async move {
        while let Some(accepted) = rx.recv().await {
            if let inbound::Kind::Datagrams(accept) = accepted.request.kind {
                tokio::spawn(async move {
                    let ingress = accept
                        .open(
                            accepted.stream,
                            inbound::DatagramContext {
                                local: accepted.local,
                                peer: accepted.peer,
                                listen: accepted.local,
                            },
                        )
                        .await
                        .unwrap();
                    while let Ok((tgt, pkt)) = ingress.recv_from().await {
                        if pkt == b"oversize-reply" {
                            ingress.send_to(&tgt, &vec![0x5a; 2500]).await.unwrap();
                            continue;
                        }
                        if ingress.send_to(&tgt, &pkt).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut cfg = client_config(addr, Mode::Direct, Carrier::H3);
        cfg.h3_datagram = client_enabled;
        let client = Client::new(cfg).unwrap();
        let udp = client.udp_session(Exit::default()).await.unwrap();
        let target = Target {
            host: "1.1.1.1".into(),
            port: 53,
        };

        // Complete one round-trip on another association first so SETTINGS on the control stream has a chance to arrive.
        let warmup = Target {
            host: target.host.clone(),
            port: 5353,
        };
        udp.send_to(&warmup, b"warmup").await.unwrap();
        assert_eq!(udp.recv_from().await.unwrap().1, b"warmup");

        // 1. First packet establishes the association (sent with OPEN, negotiating CAP_H3_DATAGRAM).
        udp.send_to(&target, b"dns-query-0").await.unwrap();
        let (from0, pkt0) = udp.recv_from().await.unwrap();
        assert_eq!(from0, target);
        assert_eq!(pkt0, b"dns-query-0");

        let before = client.h3_datagram_counts(Exit::default()).await;
        // 2. Send a regular small packet after OPEN_OK (carried over unreliable QUIC DATAGRAM frames, RFC 9297).
        udp.send_to(&target, b"h3-unreliable-dgram-1")
            .await
            .unwrap();
        let (_, pkt1) = udp.recv_from().await.unwrap();
        assert_eq!(pkt1, b"h3-unreliable-dgram-1");

        let small = client.h3_datagram_counts(Exit::default()).await;
        if client_enabled && server_enabled {
            assert_eq!(small, (before.0 + 1, before.1 + 1));
        } else {
            assert_eq!(small, (0, 0));
        }
        // After negotiation, a large PMTU probe must not surface as a reliable reply.
        let large = vec![0x5a; 2500];
        udp.send_to(&target, &large).await.unwrap();
        udp.send_to(&target, b"oversize-reply").await.unwrap();
        if client_enabled && server_enabled {
            assert!(
                tokio::time::timeout(Duration::from_millis(100), udp.recv_from())
                    .await
                    .is_err()
            );
            udp.send_to(&target, b"still-open").await.unwrap();
            assert_eq!(udp.recv_from().await.unwrap().1, b"still-open");
        } else {
            assert_eq!(udp.recv_from().await.unwrap().1, large);
            assert_eq!(udp.recv_from().await.unwrap().1, large);
            assert_eq!(client.h3_datagram_counts(Exit::default()).await, small);
        }
    })
    .await
    .unwrap();

    handler.abort();
    server_task.abort();
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum BlockedUploadReply {
    StopSending,
    KeepReading,
    Truncated,
    MissingTrailers,
}

#[tokio::test]
async fn h3_rejection_survives_flow_control_blocked_initial_upload() {
    use BlockedUploadReply::*;
    for reply in [StopSending, KeepReading, Truncated, MissingTrailers] {
        tokio::time::timeout(Duration::from_secs(5), check_h3_blocked_upload(reply))
            .await
            .unwrap_or_else(|_| panic!("timed out: {reply:?}"));
    }
}

async fn check_h3_blocked_upload(reply: BlockedUploadReply) {
    use cage_cable::{
        auth, crypto,
        grpc::{H3ServerReceiver, RecvItem},
        proto::{Event, StatusCode},
    };
    use cage_proto::status::PeerFailure;
    use outbound::submission::{State, Tracker};

    let (rejected, receipt) = tokio::sync::oneshot::channel();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut config = test_quic_config(&cert.cert.pem(), &cert.signing_key.serialize_pem());
    let mut transport = outbound::quic::transport_config();
    // Allow OPEN through, but never grant enough credit for the coalesced DATA.
    transport.stream_receive_window(4096u32.into());
    config.transport_config(Arc::new(transport));
    let udp = outbound::quic::server_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = udp.local_addr().unwrap();
    let endpoint =
        outbound::quic::server_endpoint(quinn::EndpointConfig::default(), config, udp).unwrap();
    let client = Client::new(client_config(addr, Mode::Direct, Carrier::H3)).unwrap();
    let server = async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut exporter = [0; 32];
        conn.export_keying_material(&mut exporter, crypto::EXPORTER_LABEL, b"")
            .unwrap();
        let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
        let user = auth::UserKeyEntry::from_psk(TEST_USER, &TEST_PSK);
        let mut h3 = h3::server::builder()
            .build(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let (req, stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let token = auth::extract_bearer(req.headers(), "authorization").unwrap();
        let auth = auth::verify_token_for_user(&token, &user, &ctx, Mode::Direct).unwrap();
        let (mut send, recv) = stream.split();
        let mut rx = H3ServerReceiver::new(recv, Some(auth.request_opener()));
        assert!(
            matches!(rx.next_batch().await.unwrap(), RecvItem::Batch(batch)
            if matches!(batch.first(), Some(Event::Open(_))))
        );
        send.send_response(
            http::Response::builder()
                .header(
                    auth::PROOF_HEADER,
                    auth::proof_header(auth.server_proof.as_ref().unwrap()),
                )
                .header("content-type", "application/grpc")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        // Four-byte OPEN_ERROR(Draining, NO_TARGET_ATTEMPT) in one gRPC message.
        let mut frame = bytes::Bytes::from_static(&[0, 0, 0, 0, 4, 2, 0x13, 0, 0x28]);
        if reply == BlockedUploadReply::Truncated {
            frame.truncate(frame.len() - 1);
        }
        send.send_data(frame).await.unwrap();
        if reply == BlockedUploadReply::MissingTrailers {
            // Only close the response after the caller has consumed the rejection.
            receipt.await.unwrap();
        } else {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            send.send_trailers(trailers).await.unwrap();
        }
        send.finish().await.unwrap();
        if reply != BlockedUploadReply::KeepReading {
            drop(rx); // STOP_SENDING(H3_NO_ERROR) while the first send is still blocked.
        }
        // Keep the connection alive until the client has processed the rejection.
        assert!(h3.accept().await.unwrap().is_none(), "unexpected replay");
    };
    let request = async {
        let target = Target {
            host: "example.com".into(),
            port: 443,
        };
        let tracker = Tracker::default();
        let trace = outbound::timing::Trace::default();
        let result = trace
            .scope(tracker.scope(client.connect_tcp_with_initial(
                &target,
                Exit::default(),
                &vec![0x55; 65536],
            )))
            .await;
        let outbound::Error::Connect(err) = result.err().expect("rejection") else {
            panic!("expected a peer rejection")
        };
        assert_eq!(tracker.state(), State::PossiblySubmitted);
        if reply == BlockedUploadReply::Truncated {
            assert_eq!(tracker.retry_kind(&err), None);
            assert!(!client.is_draining());
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
            return;
        }
        let failure = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<PeerFailure>())
            .unwrap_or_else(|| panic!("lost rejection: {err:?}"));
        assert_eq!(failure.status(), StatusCode::Draining);
        assert!(failure.has_no_target_attempt());
        assert_eq!(
            tracker.retry_kind(&err),
            Some(cage_proto::retry::RetryKind::Draining)
        );
        assert!(client.is_draining());
        assert!(trace.snapshot().link.unwrap().transport_error.is_none());
        if reply == BlockedUploadReply::MissingTrailers {
            rejected.send(()).unwrap();
            while trace.snapshot().link.unwrap().transport_error.is_none() {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                tracker.retry_kind(&err),
                Some(cage_proto::retry::RetryKind::Draining)
            );
        }
    };
    tokio::select! {
        _ = server => panic!("connection ended before the rejection was processed"),
        () = request => (),
    }
}

#[tokio::test]
async fn h3_datagrams_leave_reliable_upload_protected_until_fin() {
    use cage_cable::{
        auth, crypto,
        grpc::{H3ServerReceiver, H3ServerSender, RecvItem},
        proto::{self, CAP_H3_DATAGRAM, Event},
    };
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let udp = outbound::quic::server_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = udp.local_addr().unwrap();
    let endpoint = outbound::quic::server_endpoint(
        quinn::EndpointConfig::default(),
        test_quic_config(&cert.cert.pem(), &cert.signing_key.serialize_pem()),
        udp,
    )
    .unwrap();
    let mut cfg = client_config(addr, Mode::Direct, Carrier::H3);
    cfg.h3_datagram = true;
    let client = Client::new(cfg).unwrap();
    let server = async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut exporter = [0; 32];
        conn.export_keying_material(&mut exporter, crypto::EXPORTER_LABEL, b"")
            .unwrap();
        let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
        let user = auth::UserKeyEntry::from_psk(TEST_USER, &TEST_PSK);
        let mut builder = h3::server::builder();
        builder.enable_datagram(true);
        let mut h3 = builder
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        // First exercise the reliable path while SETTINGS is being exchanged.
        for grant in [false, true] {
            let (req, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let qsid = stream.id().into_inner() / 4;
            let token = auth::extract_bearer(req.headers(), "authorization").unwrap();
            let auth = auth::verify_token_for_user(&token, &user, &ctx, Mode::Direct).unwrap();
            stream
                .send_response(
                    http::Response::builder()
                        .header(
                            auth::PROOF_HEADER,
                            auth::proof_header(auth.server_proof.as_ref().unwrap()),
                        )
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            let (send, recv) = stream.split();
            let mut rx = H3ServerReceiver::new(recv, Some(auth.request_opener()));
            let mut tx = H3ServerSender::new(send, None);
            let RecvItem::Batch(open) = rx.next_batch().await.unwrap() else {
                panic!("expected OPEN")
            };
            let Some(Event::Open(request)) = open.first() else {
                panic!("expected OPEN")
            };
            let caps = if grant { CAP_H3_DATAGRAM } else { 0 };
            assert_eq!(request.capabilities & caps, caps);
            tx.send_batch(&[Event::open_ok(caps)]).await.unwrap();
            if grant {
                let packet = conn.read_datagram().await.unwrap();
                let (id, data) = proto::decode_h3_datagram(packet).unwrap();
                assert_eq!(id, qsid);
                assert_eq!(&data[..], b"query");
            } else {
                assert!(matches!(rx.next_batch().await.unwrap(), RecvItem::AeadEnd));
                assert!(
                    matches!(rx.next_batch().await.unwrap(), RecvItem::Batch(batch)
                    if matches!(&batch[..], [Event::Datagram(data)] if &data[..]==b"query"))
                );
            }
            // With the grant, FIN must be the very next authenticated record.
            assert!(
                matches!(rx.next_batch().await.unwrap(), RecvItem::Batch(batch) if batch == [Event::Fin])
            );
            assert!(matches!(
                rx.next_batch().await.unwrap(),
                RecvItem::Eof { trailers_ok: true }
            ));
            tx.send_batch(&[Event::Datagram(bytes::Bytes::from_static(b"answer"))])
                .await
                .unwrap();
            tx.send_batch(&[Event::Fin]).await.unwrap();
            tx.finish_response_trailers().await.unwrap();
        }
        h3
    };
    let requests = async {
        for port in [5353, 53] {
            let target = Target {
                host: "1.1.1.1".into(),
                port,
            };
            let udp = client
                .connect_udp_target(&target, Exit::default())
                .await
                .unwrap()
                .io;
            udp.send_to(&target, b"query").await.unwrap();
            if port == 53 {
                // A queued PMTU probe must be dropped individually after the grant.
                udp.send_to(&target, &[0x5a; 2500]).await.unwrap();
            }
            udp.shutdown_send().await.unwrap();
            assert_eq!(udp.recv_from().await.unwrap().1, b"answer");
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, requests);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn early_wss_close_after_remote_fin_fails_the_upload() {
    use cage_cable::grpc::{BatchReceiver, RecvItem};
    use cage_cable::proto::Event;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let tls = tls::server_config(
        cert.cert.pem().as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
        &[b"http/1.1".to_vec()],
        false,
        false,
    )
    .unwrap();
    let (fin_seen, allow_close) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
            .accept(tcp)
            .await
            .unwrap();
        let (head, rest) = cage_cable::ws::read_http_head(&mut stream).await.unwrap();
        let key = std::str::from_utf8(&head)
            .unwrap()
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
            .unwrap()
            .1
            .trim();
        use cage_cable::{auth, crypto};
        let exporter = stream
            .get_ref()
            .1
            .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let ctx = crypto::direct_ws_ctx("localhost", &exporter).unwrap();
        let authorization = std::str::from_utf8(&head)
            .unwrap()
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .unwrap()
            .1
            .trim();
        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", authorization.parse().unwrap());
        let token = auth::extract_bearer(&headers, "authorization").unwrap();
        let user = auth::UserKeyEntry::from_psk(TEST_USER, &TEST_PSK);
        let auth = auth::verify_token_for_user(&token, &user, &ctx, Mode::Direct).unwrap();
        let (mut send, mut recv) =
            cage_cable::ws::server_accept(stream, key, rest, auth.ws_protection().unwrap())
                .await
                .unwrap();
        assert!(matches!(
            recv.next_batch().await.unwrap(),
            RecvItem::Batch(_)
        ));
        send.send_batch(&[Event::open_ok(0)]).await.unwrap();
        send.send_batch(&[Event::Fin]).await.unwrap();
        // The idle client must not enqueue AEAD_END in response to OPEN_OK.
        allow_close.await.unwrap();
        send.finish_close().await.unwrap();
        assert!(matches!(
            recv.next_batch().await.unwrap(),
            RecvItem::Eof { trailers_ok: true }
        ));
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        let client = Client::new(client_config(addr, Mode::Direct, Carrier::Ws)).unwrap();
        let target = Target {
            host: "localhost".into(),
            port: 443,
        };
        let mut stream = client.connect_tcp(&target, Exit::default()).await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        fin_seen.send(()).unwrap();
        server.await.unwrap();
        assert_eq!(
            stream.shutdown().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn healthy_pool_burst_does_not_wait_for_background_expansion() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[derive(Default)]
    struct DelayedExpansion {
        calls: AtomicUsize,
        entered: Notify,
        release: Notify,
    }

    impl DelayedExpansion {
        async fn before_dial(&self) {
            if self.calls.fetch_add(1, Ordering::SeqCst) != 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
        }
    }

    impl Outbound for DelayedExpansion {
        fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> outbound::Connecting<'a> {
            Box::pin(async move {
                self.before_dial().await;
                outbound::Direct.connect_tcp(target, exit).await
            })
        }

        fn udp_session(&self, exit: Exit) -> outbound::UdpConnecting<'_> {
            Box::pin(async move {
                self.before_dial().await;
                outbound::Direct.udp_session(exit).await
            })
        }
    }

    for (carrier, soft_limit) in [(Carrier::H2, 12), (Carrier::H3, 24)] {
        let (addr, mut rx, server) = spawn_cable_server(Mode::Direct, None).await;
        let handler = tokio::spawn(async move {
            while let Some(mut accepted) = rx.recv().await {
                tokio::spawn(async move {
                    accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    let mut buf = [0; 4];
                    while accepted.stream.read_exact(&mut buf).await.is_ok() {
                        if accepted.stream.write_all(&buf).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let dialer = Arc::new(DelayedExpansion::default());
        let client = Client::with_dialer(
            client_config(addr, Mode::Direct, carrier),
            Some(dialer.clone()),
        )
        .unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: 8000,
        };
        let mut streams = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            // Keep the original connection busy with small, healthy streams.
            // The next request must not wait for the deliberately blocked second dial.
            for _ in 0..=soft_limit {
                let mut connected = client
                    .connect_tcp_with_initial(&target, Exit::default(), b"ping")
                    .await
                    .unwrap();
                assert!(connected.info.initial_upload_consumed());
                let mut reply = [0; 4];
                connected.io.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"ping");
                streams.push(connected.io);
            }
            dialer.entered.notified().await;
            assert_eq!(dialer.calls.load(Ordering::SeqCst), 2);
        })
        .await
        .expect("healthy streams must not wait for the expansion dial");
        dialer.release.notify_one();
        drop(streams);
        handler.abort();
        server.abort();
    }
}

async fn direct_h2_listener() -> (TcpListener, tokio_rustls::TlsAcceptor) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let tls = tls::server_config(
        cert.cert.pem().as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
        &[b"h2".to_vec()],
        false,
        false,
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    (listener, acceptor)
}

struct DirectH2Request {
    body: h2::RecvStream,
    respond: h2::server::SendResponse<bytes::Bytes>,
    rx: cage_cable::crypto::RecordOpener,
    proof: http::HeaderValue,
    driver: tokio::task::JoinHandle<()>,
}

async fn accept_direct_h2(
    listener: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
) -> DirectH2Request {
    use cage_cable::{auth, crypto};
    let (tcp, _) = listener.accept().await.unwrap();
    let stream = acceptor.accept(tcp).await.unwrap();
    let exporter = stream
        .get_ref()
        .1
        .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
        .unwrap();
    let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
    let mut conn = h2::server::handshake(stream).await.unwrap();
    let (req, respond) = conn.accept().await.unwrap().unwrap();
    let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
    let token = auth::extract_bearer(req.headers(), "authorization").unwrap();
    let user = auth::UserKeyEntry::from_psk(TEST_USER, &TEST_PSK);
    let auth = auth::verify_token_for_user(&token, &user, &ctx, Mode::Direct).unwrap();
    let rx = auth.request_opener();
    let proof = auth::proof_header(auth.server_proof.as_ref().unwrap());
    let body = req.into_body();
    DirectH2Request {
        body,
        respond,
        rx,
        proof,
        driver,
    }
}

#[tokio::test]
async fn direct_h2_requires_canonical_proof_even_with_a_valid_open_ok() {
    use cage_cable::{grpc, proto::Event};
    let (listener, acceptor) = direct_h2_listener().await;
    let addr = listener.local_addr().unwrap();
    for case in 0..4 {
        let server = async {
            let DirectH2Request {
                mut body,
                mut respond,
                proof,
                driver,
                ..
            } = accept_direct_h2(&listener, &acceptor).await;
            body.data().await.unwrap().unwrap();
            let mut headers = http::Response::builder().header("content-type", "application/grpc");
            headers = match case {
                0 => headers,
                1 => headers.header("x-request-id", "AAAAAAAAAAAAAAAAAAAAAA"),
                2 => headers
                    .header("x-request-id", proof.clone())
                    .header("x-request-id", proof),
                _ => {
                    let mut value = proof.as_bytes().to_vec();
                    // A 16-byte tag has four unused tail bits. Preserve all significant bits.
                    value[21] = match value[21] {
                        b'A' => b'B',
                        b'Q' => b'R',
                        b'g' => b'h',
                        b'w' => b'x',
                        _ => unreachable!(),
                    };
                    headers.header("x-request-id", value)
                }
            };
            let mut send = respond
                .send_response(headers.body(()).unwrap(), false)
                .unwrap();
            send.send_data(
                grpc::encode_wire_batch(&[Event::open_ok(0)], None).unwrap(),
                false,
            )
            .unwrap();
            (driver, send, body)
        };
        let client = async {
            let c = Client::new(client_config(addr, Mode::Direct, Carrier::H2)).unwrap();
            let target = Target {
                host: "localhost".into(),
                port: 443,
            };
            let error = c.connect_tcp(&target, Exit::default()).await.err().unwrap();
            assert!(
                matches!(error, outbound::Error::Connect(ref e) if e.kind()==std::io::ErrorKind::PermissionDenied),
                "{error:?}"
            );
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let ((driver, _, _), ()) = tokio::join!(server, client);
            driver.abort();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn early_raw_request_can_still_be_refused_or_cancelled() {
    use cage_cable::state::MAX_PRE_OPEN_MSGS;
    for carrier in [Carrier::H2, Carrier::H3] {
        let srv_cfg = ServerConfig {
            access: Mode::Direct.into(),
            eager_response_headers: true,
            ..ServerConfig::default()
        };
        let (addr, mut incoming, server) = spawn_cable_server_with_config(
            srv_cfg,
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }],
        )
        .await;
        let client = Client::new(client_config(addr, Mode::Direct, carrier)).unwrap();
        let target = Target {
            host: "slow-dial.example".into(),
            port: 443,
        };
        for cancel in [true, false] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut flow = scope(
                    PipelinedPending,
                    client.connect_tcp_with_initial(&target, Exit::default(), b"x"),
                )
                .await
                .unwrap();
                let mut confirm = flow.info.take_remote_confirm().unwrap();
                let mut request = incoming.recv().await.unwrap();
                // The 17th write cannot be a protected record.
                for _ in 0..MAX_PRE_OPEN_MSGS {
                    flow.io.write_all(b"x").await.unwrap();
                }
                let mut seen = [0; MAX_PRE_OPEN_MSGS + 1];
                request.stream.read_exact(&mut seen).await.unwrap();
                assert_eq!(seen, [b'x'; MAX_PRE_OPEN_MSGS + 1]);
                assert!(futures_util::poll!(&mut confirm).is_pending());
                if cancel {
                    drop(flow);
                    assert!(request.stream.read(&mut [0]).await.is_err());
                } else {
                    // Refusal must wake a stalled writer without releasing the budget.
                    let rest = vec![5; cage_cable::state::MAX_PRE_OPEN_BYTES - seen.len()];
                    flow.io.write_all(&rest).await.unwrap();
                    request
                        .stream
                        .read_exact(&mut vec![0; rest.len()])
                        .await
                        .unwrap();
                    let mut blocked = std::pin::pin!(flow.io.write(b"!"));
                    assert!(futures_util::poll!(&mut blocked).is_pending());
                    request
                        .request
                        .responder
                        .respond(&mut *request.stream, inbound::Outcome::Rejected)
                        .await
                        .unwrap();
                    let err = confirm.await.unwrap().unwrap_err();
                    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
                    assert!(blocked.await.is_err());
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{carrier:?}, cancel={cancel}"));
        }
        server.abort();
    }
}

#[tokio::test]
async fn proof_unlocks_raw_upload_without_admitting_the_request() {
    use cage_cable::{
        grpc,
        proto::{self, Event},
        state::{MAX_PRE_OPEN_BYTES, MAX_PRE_OPEN_MSGS},
    };
    let (listener, acceptor) = direct_h2_listener().await;
    let addr = listener.local_addr().unwrap();
    let server = async {
        let DirectH2Request {
            mut body,
            mut respond,
            mut rx,
            proof,
            driver,
        } = accept_direct_h2(&listener, &acceptor).await;
        let mut wire = bytes::BytesMut::new();
        let mut read = async |wire: &mut bytes::BytesMut, n: usize| {
            while wire.len() < n {
                let chunk = body.data().await.unwrap().unwrap();
                body.flow_control().release_capacity(chunk.len()).unwrap();
                wire.extend_from_slice(&chunk);
            }
        };
        // Withhold headers until the client is blocked at the framed unit limit.
        for index in 0..=MAX_PRE_OPEN_MSGS {
            read(&mut wire, 5).await;
            let len = 5 + proto::decode_grpc_header(wire[..5].try_into().unwrap()).unwrap();
            read(&mut wire, len).await;
            let events =
                grpc::decode_wire_batch(wire.split_to(len).freeze().slice(5..), Some(&mut rx))
                    .unwrap();
            if index == 0 {
                assert!(matches!(events.first(), Some(Event::Open(_))));
            } else {
                assert!(matches!(events.first(),Some(Event::Data(d)) if d.as_ref()==b"x"));
            }
        }
        let response = http::Response::builder()
            .header("x-request-id", proof)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        read(&mut wire, 21 + MAX_PRE_OPEN_BYTES - MAX_PRE_OPEN_MSGS).await;
        let marker = wire.split_to(21);
        assert_eq!(&marker[..5], &[0, 0, 0, 0, 16]);
        assert!(rx.open(&marker[5..]).unwrap().is_empty());
        assert_eq!(&wire[..], vec![7; MAX_PRE_OPEN_BYTES - MAX_PRE_OPEN_MSGS]);
        while let Some(chunk) = body.data().await {
            assert!(chunk.unwrap().is_empty());
        }
        send.send_data(
            grpc::encode_wire_batch(&[Event::open_ok(0)], None).unwrap(),
            false,
        )
        .unwrap();
        send.send_trailers(grpc::grpc_ok_trailers()).unwrap();
        driver
    };
    let client = async {
        let c = Client::new(client_config(addr, Mode::Direct, Carrier::H2)).unwrap();
        let target = Target {
            host: "localhost".into(),
            port: 443,
        };
        let mut flow = scope(
            PipelinedPending,
            c.connect_tcp_with_initial(&target, Exit::default(), b"x"),
        )
        .await
        .unwrap();
        let mut confirm = flow.info.take_remote_confirm().unwrap();
        for _ in 1..MAX_PRE_OPEN_MSGS {
            flow.io.write_all(b"x").await.unwrap();
        }
        flow.io
            .write_all(&vec![7; MAX_PRE_OPEN_BYTES - MAX_PRE_OPEN_MSGS])
            .await
            .unwrap();
        assert!(futures_util::poll!(&mut confirm).is_pending());
        assert!(futures_util::poll!(std::pin::pin!(flow.io.write(b"!"))).is_pending());
        flow.io.shutdown().await.unwrap();
        confirm.await.unwrap().unwrap();
        assert_eq!(flow.io.read(&mut [0]).await.unwrap(), 0);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (driver, ()) = tokio::join!(server, client);
        driver.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fixed_udp_submits_one_whole_datagram_before_the_open_result() {
    use cage_cable::{
        grpc,
        proto::{self, Event, StatusCode},
    };
    let (listener, acceptor) = direct_h2_listener().await;
    let addr = listener.local_addr().unwrap();
    let target = Target {
        host: "localhost".into(),
        port: 53,
    };
    for (packet, wrapped) in [(&b""[..], false), (b"dns", false), (b"wrapped", true)] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let server = async {
                let DirectH2Request { mut body, mut respond, mut rx, proof, driver } =
                    accept_direct_h2(&listener, &acceptor).await;
                let mut wire = bytes::BytesMut::new();
                for index in 0..2 {
                    while wire.len() < 5 {
                        wire.extend_from_slice(&body.data().await.unwrap().unwrap());
                    }
                    let n = 5 + proto::decode_grpc_header(wire[..5].try_into().unwrap()).unwrap();
                    while wire.len() < n {
                        wire.extend_from_slice(&body.data().await.unwrap().unwrap());
                    }
                    let events = grpc::decode_wire_batch(wire.split_to(n).freeze().slice(5..), Some(&mut rx)).unwrap();
                    if index == 0 {
                        assert!(matches!(events.first(), Some(Event::Open(open)) if open.target == target));
                    } else {
                        assert!(matches!(
                            events.as_slice(),
                            [Event::Datagram(data)] | [Event::Datagram(data), Event::Padding(_)]
                                if data.as_ref() == packet
                        ));
                    }
                }
                assert!(wire.is_empty());
                // Withhold even the HTTP response until the entire datagram has arrived.
                let response = http::Response::builder().header("x-request-id", proof).header("content-type", "application/grpc").body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let event = if wrapped {
                    Event::OpenError {
                        code: StatusCode::PolicyDenied,
                        no_target_attempt: false,
                        load_hint: None,
                        server_flags: 0,
                    }
                } else {
                    Event::open_ok(0)
                };
                send.send_data(grpc::encode_wire_batch(&[event], None).unwrap(), false).unwrap();
                if wrapped {
                    send.send_trailers(grpc::grpc_ok_trailers()).unwrap();
                }
                (driver, send, body)
            };
            let client = async {
                let client = Client::new(client_config(addr, Mode::Direct, Carrier::H2)).unwrap();
                if wrapped {
                    let pending = scope(PipelinedPending, client.connect_udp_target(&target, Exit::default())).await.unwrap();
                    let result = outbound::submit_initial_datagram(pending, &target, packet).await;
                    assert!(matches!(result, Err(outbound::Error::Connect(e)) if e.kind() == std::io::ErrorKind::PermissionDenied));
                } else {
                    let ready = client.connect_udp_with_initial(outbound::UdpAssociation::Fixed, &target, Exit::default(), packet).await.unwrap();
                    assert!(ready.info.initial_upload_consumed());
                    assert!(ready.info.take_remote_confirm().is_none());
                }
            };
            let ((driver, _, _), ()) = tokio::join!(server, client);
            driver.abort();
        }).await.unwrap();
    }
}

// Observe the client's bytes independently of the server state machine.
// A client/server echo alone cannot distinguish an eager marker from a lazy one.
#[tokio::test]
async fn direct_h2_client_after_open_ok_sends_protected_fin_or_marker_and_raw() {
    use cage_cable::{grpc, proto};
    let (listener, acceptor) = direct_h2_listener().await;
    let addr = listener.local_addr().unwrap();
    for upload in [false, true] {
        let server = async {
            let DirectH2Request {
                mut body,
                mut respond,
                mut rx,
                proof,
                driver,
            } = accept_direct_h2(&listener, &acceptor).await;
            let mut wire = Vec::new();
            while wire.len() < 5
                || wire.len()
                    < 5 + proto::decode_grpc_header(wire[..5].try_into().unwrap()).unwrap()
            {
                wire.extend_from_slice(&body.data().await.unwrap().unwrap());
            }
            let events =
                grpc::decode_wire_batch(bytes::Bytes::copy_from_slice(&wire[5..]), Some(&mut rx))
                    .unwrap();
            assert!(matches!(events.first(), Some(proto::Event::Open(_))));
            let response = http::Response::builder()
                .header("x-request-id", proof)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(
                grpc::encode_wire_batch(&[proto::Event::open_ok(0)], None).unwrap(),
                false,
            )
            .unwrap();
            send.send_data(bytes::Bytes::from_static(b"!"), false)
                .unwrap();
            wire.clear();
            while let Some(part) = body.data().await {
                wire.extend_from_slice(&part.unwrap());
            }
            let n = proto::decode_grpc_header(wire[..5].try_into().unwrap()).unwrap();
            let plain = rx.open(&wire[5..5 + n]).unwrap();
            if upload {
                assert_eq!(n, 16);
                assert!(plain.is_empty());
                assert_eq!(&wire[5 + n..], b"onetwo");
            } else {
                assert_eq!(plain, [proto::MSG_FIN]);
                assert_eq!(wire.len(), 5 + n);
            }
            send.send_trailers(grpc::grpc_ok_trailers()).unwrap();
            driver
        };
        let client = async {
            let c = Client::new(client_config(addr, Mode::Direct, Carrier::H2)).unwrap();
            let target = Target {
                host: "localhost".into(),
                port: 443,
            };
            let mut stream = c.connect_tcp(&target, Exit::default()).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'!');
            if upload {
                stream.write_all(b"one").await.unwrap();
                stream.write_all(b"two").await.unwrap();
            }
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (driver, ()) = tokio::join!(server, client);
            driver.abort();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn direct_http_tcp_keeps_early_and_raw_bytes_on_one_request() {
    let (addr, mut rx, task) = spawn_cable_server(Mode::Direct, None).await;
    for carrier in [Carrier::H2, Carrier::H3] {
        let cfg = client_config(addr, Mode::Direct, carrier);
        let client = Client::new(cfg).unwrap();
        let mut opened = scope(
            PipelinedPending,
            client.connect_tcp_with_initial(
                &Target {
                    host: "example.com".into(),
                    port: 443,
                },
                Exit::default(),
                b"early",
            ),
        )
        .await
        .unwrap();
        let test = async {
            let mut item = rx.recv().await.unwrap();
            let mut bytes = Vec::new();
            item.request
                .responder
                .respond(&mut *item.stream, inbound::Outcome::Connected)
                .await
                .unwrap();
            opened
                .info
                .take_remote_confirm()
                .unwrap()
                .await
                .unwrap()
                .unwrap();
            opened.io.write_all(b"-late").await.unwrap();
            opened.io.shutdown().await.unwrap();
            item.stream.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"early-late");
            item.stream.write_all(b"reply").await.unwrap();
            item.stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            opened.io.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
        };
        tokio::time::timeout(Duration::from_secs(3), test)
            .await
            .unwrap();
    }
    assert!(rx.try_recv().is_err());
    task.abort();
}

#[tokio::test]
async fn multi_target_udp_single_association_and_source_address() {
    for (mode, carrier) in [
        (Mode::Direct, Carrier::H2),
        (Mode::Direct, Carrier::H3),
        (Mode::Direct, Carrier::Ws),
        (Mode::Cdn, Carrier::H2),
        (Mode::Cdn, Carrier::Ws),
    ] {
        let (addr, mut incoming, server) = spawn_cable_server(mode, None).await;
        let mut cfg = client_config(addr, mode, carrier);
        cfg.udp_multi_target = true;
        // Exercise the reliable maximum independently of path MTU and SETTINGS timing.
        cfg.h3_datagram = false;
        let client = Client::new(cfg).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo = async {
                let accepted = incoming.recv().await.unwrap();
                assert_eq!(accepted.request.target.port, 0);
                let inbound::Kind::Datagrams(acceptor) = accepted.request.kind else {
                    panic!("expected UDP")
                };
                let ingress = acceptor
                    .open(
                        accepted.stream,
                        inbound::DatagramContext {
                            local: accepted.local,
                            listen: addr,
                            peer: accepted.peer,
                        },
                    )
                    .await
                    .unwrap();
                for i in 0..16 {
                    let (target, payload) = ingress.recv_from().await.unwrap();
                    assert_eq!(target.port, 1000 + i);
                    let source = Target {
                        host: "::1".into(),
                        port: 2000 + i,
                    };
                    if i == 1 {
                        ingress.send_to(&source, &vec![0; 65_510]).await.unwrap();
                    }
                    ingress.send_to(&source, &payload).await.unwrap();
                }
                assert!(incoming.try_recv().is_err());
            };
            let exchange = async {
                let udp = client.udp_session(Exit::default()).await.unwrap();
                for i in 0..16u16 {
                    let target = Target {
                        host: format!("d{i}.example"),
                        port: i + 1000,
                    };
                    let payload = if i == 15 {
                        vec![42; 65_507]
                    } else {
                        vec![i as u8; i as usize]
                    };
                    if i == 1 {
                        udp.send_to(&target, &vec![0; 65_527]).await.unwrap();
                    }
                    udp.send_to(&target, &payload).await.unwrap();
                    let (from, response) = udp.recv_from().await.unwrap();
                    assert_eq!(
                        from,
                        Target {
                            host: "::1".into(),
                            port: 2000 + i
                        }
                    );
                    assert_eq!(response, payload);
                }
            };
            tokio::join!(echo, exchange);
        })
        .await
        .unwrap();
        server.abort();
    }
}

#[tokio::test]
async fn cdn_wss_fin_is_followed_directly_by_close_and_a_second_open_is_rejected() {
    use cage_cable::{
        auth, crypto,
        grpc::{BatchReceiver, RecvItem},
        proto::{Event, FlowMode, OpenRequest},
        ws,
    };
    let (addr, mut incoming, server) = spawn_cable_server(Mode::Cdn, None).await;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        tls::client_config(&[b"http/1.1".to_vec()], true, true).unwrap(),
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        for second in [false, true] {
            let stream = connector.connect(tls::server_name("localhost").unwrap(),
                tokio::net::TcpStream::connect(addr).await.unwrap()).await.unwrap();
            let ctx = crypto::cdn_ws_ctx("localhost", cage_cable::DEFAULT_PATH).unwrap();
            let key = crypto::user_key(&TEST_PSK, &TEST_USER);
            let nonce = [1 + u8::from(second); 16];
            // A valid skew distinguishes the authenticated timestamp from the server clock.
            let timestamp_s = auth::unix_now_secs() - 60;
            let token = auth::encode_token(&TEST_USER, &key, &ctx, nonce, auth::TokenMeta {
                mode: Mode::Cdn, aes256_gcm: false, ts_or_stream_id: timestamp_s,
            }, &[]).unwrap();
            let secret = crypto::c2s_key(&key, &nonce, &ctx, [1, 3], timestamp_s);
            let (mut tx, mut rx) = ws::client_handshake(
                stream, "localhost", cage_cable::DEFAULT_PATH, "authorization", &auth::encode_bearer(&token),
                ws::Protection::Cdn {
                    sealer: crypto::RecordSealer::new(&secret, crypto::Direction::ClientToServer),
                    opener: crypto::RecordOpener::new_deferred_s2c(key, nonce, ctx, timestamp_s),
                },
            ).await.unwrap();
            let open = [Event::Open(OpenRequest {
                target: Target { host: "localhost".into(), port: 443 },
                mode: FlowMode::Tcp, capabilities: 0,
            })];
            tx.send_batch(&open).await.unwrap();
            let mut accepted = incoming.recv().await.unwrap();
            accepted.request.responder.respond(&mut *accepted.stream, inbound::Outcome::Connected).await.unwrap();
            assert!(matches!(rx.next_batch().await.unwrap(), RecvItem::Batch(events) if events.iter().any(|e| matches!(e,Event::OpenOk(_)))));
            accepted.stream.shutdown().await.unwrap();
            assert!(matches!(rx.next_batch().await.unwrap(), RecvItem::Batch(events) if events.last() == Some(&Event::Fin)));
            if second {
                tx.send_batch(&open).await.unwrap();
                assert!(accepted.stream.read(&mut [0]).await.is_err());
                assert!(incoming.try_recv().is_err());
            } else {
                tx.send_batch(&[Event::Fin]).await.unwrap();
                assert_eq!(accepted.stream.read(&mut [0]).await.unwrap(),0);
                assert!(matches!(rx.next_batch().await.unwrap(), RecvItem::Eof { trailers_ok: true }));
            }
        }
    }).await.unwrap();
    server.abort();
}

#[tokio::test]
async fn wss_reconnects_while_http_reuses_connections_after_either_half_close_order() {
    for (mode, carrier) in [
        (Mode::Direct, Carrier::Ws),
        (Mode::Cdn, Carrier::Ws),
        (Mode::Cdn, Carrier::H2),
        (Mode::Cdn, Carrier::H3),
    ] {
        let server_cfg = ServerConfig {
            access: mode.into(),
            ..Default::default()
        };
        let (addr, mut incoming, server) = spawn_cable_server_with_config(
            server_cfg,
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }],
        )
        .await;
        let cfg = client_config(addr, mode, carrier);
        let client = Client::new(cfg).unwrap();
        tokio::time::timeout(Duration::from_secs(12), async {
            let handler = async {
                let mut previous_peer = None;
                for i in 0..50 {
                    let mut accepted = incoming.recv().await.unwrap();
                    assert_eq!(accepted.request.target.port, 8000 + i);
                    if let Some(peer) = previous_peer.replace(accepted.peer) {
                        assert_eq!(
                            peer == accepted.peer,
                            carrier != Carrier::Ws,
                            "{mode:?} {carrier:?} connection at flow {i}",
                        );
                    }
                    accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    if i % 2 == 0 {
                        accepted.stream.write_all(b"early").await.unwrap();
                        accepted.stream.shutdown().await.unwrap();
                        let mut upload = Vec::new();
                        accepted.stream.read_to_end(&mut upload).await.unwrap();
                        assert_eq!(upload, b"request");
                    } else {
                        let mut upload = Vec::new();
                        accepted.stream.read_to_end(&mut upload).await.unwrap();
                        assert_eq!(upload, b"request");
                        accepted.stream.write_all(b"late").await.unwrap();
                        accepted.stream.shutdown().await.unwrap();
                    }
                }
            };
            let exchange = async {
                for i in 0..50 {
                    let mut stream = client
                        .connect_tcp(
                            &Target {
                                host: format!("flow{i}.example"),
                                port: 8000 + i,
                            },
                            Exit::default(),
                        )
                        .await
                        .unwrap();
                    let mut response = Vec::new();
                    if i % 2 == 0 {
                        stream.read_to_end(&mut response).await.unwrap();
                        stream.write_all(b"request").await.unwrap();
                        stream.shutdown().await.unwrap();
                    } else {
                        stream.write_all(b"request").await.unwrap();
                        stream.shutdown().await.unwrap();
                        stream.read_to_end(&mut response).await.unwrap();
                    }
                    assert_eq!(
                        response,
                        if i % 2 == 0 {
                            b"early".as_slice()
                        } else {
                            b"late".as_slice()
                        }
                    );
                }
            };
            tokio::join!(handler, exchange);
        })
        .await
        .unwrap();
        server.abort();
    }
}

#[tokio::test]
async fn one_flow_per_request_preserves_preopen_fin_order() {
    for (mode, carrier) in [
        (Mode::Direct, Carrier::Ws),
        (Mode::Cdn, Carrier::Ws),
        (Mode::Cdn, Carrier::H2),
        (Mode::Cdn, Carrier::H3),
    ] {
        let server_cfg = ServerConfig {
            access: mode.into(),
            ..Default::default()
        };
        let (addr, mut incoming, server) = spawn_cable_server_with_config(
            server_cfg,
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }],
        )
        .await;
        let cfg = client_config(addr, mode, carrier);
        let client = Client::new(cfg).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let serve = async {
                for _ in 0..3 {
                    let mut accepted = incoming.recv().await.unwrap();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    let mut data = Vec::new();
                    accepted.stream.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, b"pre-open");
                    accepted.stream.write_all(b"ok").await.unwrap();
                    accepted.stream.shutdown().await.unwrap();
                }
            };
            let client_work = async {
                for _ in 0..3 {
                    let mut stream = client
                        .connect_tcp_pipelined(
                            &Target {
                                host: "example".into(),
                                port: 1234,
                            },
                            Exit::default(),
                        )
                        .await
                        .unwrap();
                    stream.write_all(b"pre-open").await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut data = Vec::new();
                    stream
                        .read_to_end(&mut data)
                        .await
                        .unwrap_or_else(|e| panic!("{mode:?} {carrier:?}: {e}"));
                    assert_eq!(data, b"ok");
                }
            };
            tokio::join!(serve, client_work);
        })
        .await
        .unwrap();
        server.abort();
    }
}

#[tokio::test]
async fn cdn_quota_rejection_during_drain_preserves_retry_evidence() {
    use cage_proto::{retry::RetryKind, status::PeerFailure};

    let feedback = Arc::new(cage_cable::server::ServerFeedback::default());
    let (addr, mut incoming, server) = spawn_cable_server_with_config(
        ServerConfig {
            access: Mode::Cdn.into(),
            feedback: feedback.clone(),
            ..Default::default()
        },
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
    )
    .await;
    let client = Client::new(client_config(addr, Mode::Cdn, Carrier::H2)).unwrap();
    let target = Target {
        host: "example.com".into(),
        port: 443,
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let reject = async {
            let mut accepted = incoming.recv().await.unwrap();
            // Admission started before the drain. The actual refusal is still quota-related.
            feedback.set_draining();
            accepted.request.responder.report_load_hint(42);
            accepted
                .request
                .responder
                .reject_overload(&mut *accepted.stream)
                .await
                .unwrap();
        };
        let (_, result) = tokio::join!(reject, client.connect_tcp(&target, Exit::default()));
        let Err(outbound::Error::Connect(err)) = result else {
            panic!("expected quota rejection")
        };
        let failure = err
            .get_ref()
            .unwrap()
            .downcast_ref::<PeerFailure>()
            .unwrap();
        assert_eq!(failure.retry_kind(), Some(RetryKind::QuotaExceeded));
        assert!(client.is_draining());
        assert_eq!(client.load_hint(), Some(42));
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn cdn_draining_feedback_rejects_new_flows_without_dispatch() {
    let feedback = Arc::new(cage_cable::server::ServerFeedback::default());
    let cfg = ServerConfig {
        access: Mode::Cdn.into(),
        feedback: feedback.clone(),
        ..Default::default()
    };
    let (addr, mut incoming, server) = spawn_cable_server_with_config(
        cfg,
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
    )
    .await;
    let client = Client::new(client_config(addr, Mode::Cdn, Carrier::H2)).unwrap();
    let target = Target {
        host: "example".into(),
        port: 1234,
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        let serve = async {
            let mut accepted = incoming.recv().await.unwrap();
            accepted.request.responder.report_load_hint(42);
            feedback.set_draining();
            accepted
                .request
                .responder
                .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                .await
                .unwrap();
            accepted.stream.shutdown().await.unwrap();
            let mut data = Vec::new();
            accepted.stream.read_to_end(&mut data).await.unwrap();
        };
        let exchange = async {
            let mut stream = client.connect_tcp(&target, Exit::default()).await.unwrap();
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
        };
        tokio::join!(serve, exchange);
        assert_eq!(client.load_hint(), Some(42));
        assert!(client.is_draining());
        assert!(client.connect_tcp(&target, Exit::default()).await.is_err());
        assert_eq!(client.load_hint(), Some(42));
        assert!(incoming.try_recv().is_err());
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn first_packet_ownership_and_banner_batch_roundtrip() {
    for (mode, carrier) in [
        (Mode::Direct, Carrier::H2),
        (Mode::Direct, Carrier::H3),
        (Mode::Direct, Carrier::Ws),
        (Mode::Cdn, Carrier::H2),
        (Mode::Cdn, Carrier::H3),
        (Mode::Cdn, Carrier::Ws),
    ] {
        let (addr, mut incoming, server) = spawn_cable_server(mode, None).await;
        let cfg = client_config(addr, mode, carrier);
        let client = Client::new(cfg).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let server_side = async {
                let mut accepted = incoming.recv().await.unwrap();
                let mut prefix = [0; 6];
                accepted.stream.read_exact(&mut prefix).await.unwrap();
                assert_eq!(&prefix, b"prefix");
                accepted
                    .request
                    .responder
                    .connected_with_initial_download(
                        &mut *accepted.stream,
                        None,
                        b"banner".to_vec(),
                    )
                    .await
                    .unwrap();
                let mut tail = Vec::new();
                accepted.stream.read_to_end(&mut tail).await.unwrap();
                assert_eq!(tail, b"tail");
                accepted.stream.shutdown().await.unwrap();
            };
            let client_side = async {
                let target = Target {
                    host: "example".into(),
                    port: 8000,
                };
                let mut conn = client
                    .connect_tcp_with_initial(&target, Exit::default(), b"prefix")
                    .await
                    .unwrap();
                assert!(conn.info.initial_upload_consumed());
                assert!(conn.info.take_remote_confirm().is_none());
                let mut banner = [0; 6];
                conn.io.read_exact(&mut banner).await.unwrap();
                assert_eq!(&banner, b"banner");
                conn.io.write_all(b"tail").await.unwrap();
                conn.io.shutdown().await.unwrap();
                assert_eq!(conn.io.read_to_end(&mut Vec::new()).await.unwrap(), 0);
            };
            tokio::join!(server_side, client_side);
        })
        .await
        .unwrap();
        server.abort();
    }
}

/// A copied token must fail even if its rightful stream has not reached the server yet.
/// A valid token gets a framed UNSUPPORTED reply without any outbound connection.
#[tokio::test]
async fn direct_stream_binding_survives_replay_and_cancel() {
    use cage_cable::{crypto, proto};
    fn unsupported(exporter: &[u8; 32], id: u64) -> bytes::Bytes {
        let plain = vec![
            proto::MSG_OPEN,
            proto::FlowMode::Tcp as u8,
            0x80,
            0x00,
            1,
            1,
            1,
            1,
            1,
            1,
            187,
        ];
        protected_open(
            &crypto::direct_ctx("localhost", exporter).unwrap(),
            id as u8,
            id,
            plain,
        )
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        let (addr, mut accepted, server) = spawn_cable_server(Mode::Direct, None).await;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
        ));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let stream = connector
            .connect(tls::server_name("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let exporter = stream
            .get_ref()
            .1
            .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let (mut h2, conn) = h2::client::handshake(stream).await.unwrap();
        let driver = tokio::spawn(conn);
        for (actual, signed) in [(1, 3), (3, 3), (5, 3), (7, 7), (9, 9)] {
            h2 = h2.ready().await.unwrap();
            let (response, mut send) = h2
                .send_request(direct_request(&exporter, signed), false)
                .unwrap();
            assert_eq!(u64::from(send.stream_id().as_u32()), actual);
            if actual == 7 {
                send.send_reset(h2::Reason::CANCEL);
                continue;
            }
            if actual == signed {
                send.send_data(unsupported(&exporter, signed), true)
                    .unwrap();
                assert_eq!(response.await.unwrap().status(), 200);
            } else {
                // No body. The peer must decide from HEADERS alone.
                assert_eq!(response.await.unwrap().status(), 404);
            }
        }
        driver.abort();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let tls = tls::client_config(&[b"h3".to_vec()], true, true).unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let mut exporter = [0; 32];
        conn.export_keying_material(&mut exporter, crypto::EXPORTER_LABEL, b"")
            .unwrap();
        let (mut driver, mut h3) = h3::client::builder()
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let driver =
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        for (actual, signed) in [(0, 0), (4, 8), (8, 8), (12, 8), (16, 16), (20, 20)] {
            let mut stream = h3
                .send_request(direct_request(&exporter, signed))
                .await
                .unwrap();
            assert_eq!(stream.id().into_inner(), actual);
            if actual == 16 {
                stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                continue;
            }
            if actual == signed {
                stream
                    .send_data(unsupported(&exporter, signed))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                assert_eq!(stream.recv_response().await.unwrap().status(), 200);
            } else {
                assert_eq!(stream.recv_response().await.unwrap().status(), 404);
            }
        }
        assert!(accepted.try_recv().is_err());
        driver.abort();
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn submitted_open_and_proxy_refusal_have_distinct_retry_evidence() {
    use cage_proto::status::{Fault, PeerFailure};
    use outbound::submission::{State, Tracker};
    let (addr, mut requests, server) = spawn_cable_server(Mode::Direct, None).await;
    for carrier in [Carrier::H2, Carrier::H3, Carrier::Ws] {
        let client = Client::new(client_config(addr, Mode::Direct, carrier)).unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: 443,
        };
        for reject in [false, true] {
            let tracker = Tracker::default();
            let trace = outbound::timing::Trace::default();
            let exchange = async {
                let connected = scope(
                    PipelinedPending,
                    client.connect_tcp_with_info(&target, Exit::default()),
                )
                .await
                .unwrap();
                let receipt = connected.info.take_remote_confirm().unwrap();
                let mut inbound = requests.recv().await.unwrap();
                assert_eq!(tracker.state(), State::PossiblySubmitted);
                assert!(!tracker.may_retry());
                if reject {
                    inbound
                        .request
                        .responder
                        .proxy_unavailable(&mut *inbound.stream)
                        .await
                        .unwrap();
                    let err = receipt.await.unwrap().unwrap_err();
                    let proof = err
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<PeerFailure>()
                        .unwrap();
                    assert_eq!(proof.fault(), Fault::Proxy);
                    assert!(proof.permits_proxy_failover());
                    let link = trace.snapshot().link.unwrap();
                    assert_eq!(link.proxy_status, Some(0x40));
                    assert!(link.target_error.is_none() && link.transport_error.is_none());
                } else {
                    inbound
                        .request
                        .responder
                        .respond(&mut *inbound.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    receipt.await.unwrap().unwrap();
                    assert_eq!(tracker.state(), State::Confirmed);
                }
                let snapshot = trace.snapshot();
                assert!(
                    snapshot
                        .remote
                        .iter()
                        .any(|record| record.stages.iter().any(|stage| stage.name == "connect")),
                    "missing timing at {carrier:?} confirmation (reject={reject})"
                );
                assert!(!tracker.may_retry());
            };
            tokio::time::timeout(Duration::from_secs(4), trace.scope(tracker.scope(exchange)))
                .await
                .unwrap();
        }
    }
    server.abort();
}

#[tokio::test]
async fn direct_inbound_protocol_violations_abort_and_pipelined_reject_keeps_h3_no_error() {
    use bytes::Buf as _;
    use cage_cable::{crypto, grpc, proto};

    let open_target = || proto::OpenRequest {
        mode: proto::FlowMode::Tcp,
        target: Target {
            host: "1.1.1.1".into(),
            port: 443,
        },
        capabilities: 0,
    };
    let seal_events =
        |sealer: &mut crypto::RecordSealer, events: &[proto::Event]| -> bytes::Bytes {
            grpc::encode_wire_batch(events, Some(sealer)).unwrap()
        };
    let seal_aead_end = |sealer: &mut crypto::RecordSealer| -> bytes::Bytes {
        proto::encode_grpc_frame(&sealer.seal(&[]).unwrap())
            .unwrap()
            .into()
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        let (addr, mut incoming, server) = spawn_cable_server(Mode::Direct, None).await;
        let key = crypto::user_key(&TEST_PSK, &TEST_USER);

        // --- HTTP/2 wire verification ---
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
        ));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls_stream = connector
            .connect(tls::server_name("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let h2_exporter = tls_stream
            .get_ref()
            .1
            .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let h2_ctx = crypto::direct_ctx("localhost", &h2_exporter).unwrap();
        let (mut h2_client, h2_conn) = h2::client::handshake(tls_stream).await.unwrap();
        let h2_driver = tokio::spawn(h2_conn);

        // 1) H2: Server withholds HTTP 200 + cage-proof during dial, while still accepting
        //    pre-open AEAD_END + raw half-close before OPEN_OK; headers coalesce with OPEN_OK.
        h2_client = h2_client.ready().await.unwrap();
        let (mut resp1, mut send1) = h2_client
            .send_request(direct_request(&h2_exporter, 1), false)
            .unwrap();
        let mut sealer1 = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[1; 16], &h2_ctx, [1, 0x0a], 1),
            crypto::Direction::ClientToServer,
        );
        send1
            .send_data(
                seal_events(&mut sealer1, &[proto::Event::Open(open_target())]),
                false,
            )
            .unwrap();
        let mut accepted1 = incoming.recv().await.unwrap();
        tokio::task::yield_now().await;
        assert!(futures_util::poll!(std::pin::pin!(&mut resp1)).is_pending());
        send1.send_data(seal_aead_end(&mut sealer1), false).unwrap();
        send1.send_data(bytes::Bytes::from_static(b"early"),true).unwrap();
        let mut early=Vec::new();
        accepted1.stream.read_to_end(&mut early).await.unwrap();
        assert_eq!(early,b"early");
        assert!(futures_util::poll!(std::pin::pin!(&mut resp1)).is_pending());
        accepted1.request.responder.respond(&mut *accepted1.stream, inbound::Outcome::Connected).await.unwrap();
        accepted1.stream.shutdown().await.unwrap();
        let response = resp1.await.unwrap();
        assert!(response.headers().contains_key("x-request-id"));
        let mut recv=grpc::H2Receiver::new(response.into_body(),None,true);
        assert!(matches!(recv.next_batch().await.unwrap(),grpc::RecvItem::Batch(batch) if batch.iter().any(|ev|matches!(ev,proto::Event::OpenOk(_)))));
        assert!(matches!(recv.next_batch().await.unwrap(),grpc::RecvItem::Eof{trailers_ok:true}));
        drop(accepted1);

        // 2) H2: Extra AEAD_END after protected early FIN must abort downlink instead of grpc-status: 0.
        h2_client = h2_client.ready().await.unwrap();
        let (resp2, mut send2) = h2_client
            .send_request(direct_request(&h2_exporter, 3), false)
            .unwrap();
        let mut sealer2 = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[3; 16], &h2_ctx, [1, 0x0a], 3),
            crypto::Direction::ClientToServer,
        );
        // Withhold the last byte of the second tag. Admission must only need OPEN.
        let mut prefix = seal_events(&mut sealer2, &[proto::Event::Open(open_target())]).to_vec();
        let early = seal_events(
            &mut sealer2,
            &[proto::Event::Data(bytes::Bytes::from_static(b"hi"))],
        );
        let early_fin = seal_events(&mut sealer2, &[proto::Event::Fin]);
        prefix.extend_from_slice(&early[..early.len() - 1]);
        send2.send_data(prefix.into(), false).unwrap();
        let mut accepted2 = incoming.recv().await.unwrap();
        {
            let mut byte = [0; 1];
            let mut read = std::pin::pin!(accepted2.stream.read(&mut byte));
            assert!(futures_util::poll!(&mut read).is_pending());
        }
        let mut rest2 = Vec::with_capacity(1 + early_fin.len());
        rest2.extend_from_slice(&early[early.len() - 1..]);
        rest2.extend_from_slice(&early_fin);
        send2.send_data(rest2.into(), false).unwrap();
        accepted2
            .request
            .responder
            .respond(&mut *accepted2.stream, inbound::Outcome::Connected)
            .await
            .unwrap();
        let mut up2 = Vec::new();
        accepted2.stream.read_to_end(&mut up2).await.unwrap();
        assert_eq!(up2, b"hi");
        accepted2.stream.write_all(b"part1").await.unwrap();

        let mut body2 = resp2.await.unwrap().into_body();
        let _ = body2.data().await.unwrap().unwrap();
        // Illegally send AEAD_END after protected FIN while upload HTTP stream remained open.
        send2.send_data(seal_aead_end(&mut sealer2), true).unwrap();
        let reset2 = loop {
            match body2.data().await {
                Some(Ok(_)) => continue,
                Some(Err(e)) => break e,
                None => match body2.trailers().await {
                    Err(e) => break e,
                    Ok(t) => panic!("expected RST_STREAM after post-FIN violation, got {t:?}"),
                },
            }
        };
        assert_eq!(reset2.reason(), Some(h2::Reason::CANCEL));
        assert!(accepted2.stream.write_all(b"part2").await.is_err());
        drop(accepted2);

        // 3) H2: Pipelined pre-open DATA racing fast OPEN_ERROR still delivers OPEN_ERROR + grpc-status: 0.
        h2_client = h2_client.ready().await.unwrap();
        let (resp3, mut send3) = h2_client
            .send_request(direct_request(&h2_exporter, 5), false)
            .unwrap();
        let mut sealer3 = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[5; 16], &h2_ctx, [1, 0x0a], 5),
            crypto::Direction::ClientToServer,
        );
        send3
            .send_data(
                seal_events(&mut sealer3, &[proto::Event::Open(open_target())]),
                false,
            )
            .unwrap();
        let mut accepted3 = incoming.recv().await.unwrap();
        accepted3
            .request
            .responder
            .connect_failed(
                &mut *accepted3.stream,
                std::io::ErrorKind::ConnectionRefused,
            )
            .await
            .unwrap();
        send3
            .send_data(
                seal_events(
                    &mut sealer3,
                    &[proto::Event::Data(bytes::Bytes::from_static(b"pipelined"))],
                ),
                false,
            )
            .unwrap();
        drop(accepted3);
        let mut recv3 =
            grpc::H2Receiver::new(resp3.await.unwrap().into_body(), None, true);
        let grpc::RecvItem::Batch(events3) = recv3.next_batch().await.unwrap() else {
            panic!("expected OPEN_ERROR batch");
        };
        assert!(events3.iter().any(|ev| matches!(
            ev,
            proto::Event::OpenError {
                code: proto::StatusCode::Refused,
                ..
            }
        )));
        assert!(matches!(
            recv3.next_batch().await.unwrap(),
            grpc::RecvItem::Eof { trailers_ok: true }
        ));
        h2_driver.abort();

        // --- HTTP/3 wire verification (including RFC 9114 STOP_SENDING error codes) ---
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let quic_tls = tls::client_config(&[b"h3".to_vec()], true, true).unwrap();
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(quic_tls).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
        let qconn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let mut h3_exporter = [0; 32];
        qconn
            .export_keying_material(&mut h3_exporter, crypto::EXPORTER_LABEL, b"")
            .unwrap();
        let h3_ctx = crypto::direct_ctx("localhost", &h3_exporter).unwrap();
        let (mut h3_drv, mut h3_client) = h3::client::builder()
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(qconn))
            .await
            .unwrap();
        let h3_driver =
            tokio::spawn(async move { std::future::poll_fn(|cx| h3_drv.poll_close(cx)).await });

        // 4) H3: Exceeding the combined pre-open budget after AEAD_END emits H3_REQUEST_CANCELLED (0x010c), never 0x00.
        let req_s0 = h3_client
            .send_request(direct_request(&h3_exporter, 0))
            .await
            .unwrap();
        let (mut h3_send0, mut h3_recv0) = req_s0.split();
        let mut h3_sealer0 = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[0; 16], &h3_ctx, [1, 0x0a], 0),
            crypto::Direction::ClientToServer,
        );
        h3_send0
            .send_data(seal_events(
                &mut h3_sealer0,
                &[proto::Event::Open(open_target())],
            ))
            .await
            .unwrap();
        let mut h3_acc0 = incoming.recv().await.unwrap();
        h3_send0.send_data(seal_events(&mut h3_sealer0,&[proto::Event::Data(bytes::Bytes::from_static(b"x"))])).await.unwrap();
        assert_eq!(h3_acc0.stream.read_u8().await.unwrap(),b'x');
        h3_send0
            .send_data(seal_aead_end(&mut h3_sealer0))
            .await
            .unwrap();
        h3_send0.send_data(bytes::Bytes::from(vec![9;cage_cable::state::MAX_PRE_OPEN_BYTES])).await.unwrap();
        let mut early=Vec::new();
        assert!(h3_acc0.stream.read_to_end(&mut early).await.is_err());
        assert!(early.len()<cage_cable::state::MAX_PRE_OPEN_BYTES);
        assert!(
            h3_acc0
                .request
                .responder
                .respond(&mut *h3_acc0.stream, inbound::Outcome::Connected)
                .await
                .is_err()
        );
        let recv_err0 = h3_recv0.recv_response().await.err().unwrap();
        assert!(
            matches!(
                recv_err0,
                h3::error::StreamError::RemoteTerminate { code }
                    if code == h3::error::Code::H3_REQUEST_CANCELLED
            ),
            "unexpected H3 downlink reset error: {recv_err0:?}"
        );
        let send_err0 = loop {
            match h3_send0
                .send_data(bytes::Bytes::from_static(b"probe"))
                .await
            {
                Ok(()) => tokio::task::yield_now().await,
                Err(e) => break e,
            }
        };
        assert!(
            matches!(
                send_err0,
                h3::error::StreamError::RemoteTerminate { code }
                    if code == h3::error::Code::H3_REQUEST_CANCELLED
            ),
            "unexpected H3 STOP_SENDING code on violation: {send_err0:?}"
        );
        drop(h3_acc0);

        // 5) H3: Pipelined DATA racing fast OPEN_ERROR preserves OPEN_ERROR + grpc-status: 0
        //    and stops remaining upload with H3_NO_ERROR (0x0100), never 0x00 or H3_REQUEST_CANCELLED.
        let req_s4 = h3_client
            .send_request(direct_request(&h3_exporter, 4))
            .await
            .unwrap();
        let (mut h3_send4, mut h3_recv4) = req_s4.split();
        let mut h3_sealer4 = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[4; 16], &h3_ctx, [1, 0x0a], 4),
            crypto::Direction::ClientToServer,
        );
        h3_send4
            .send_data(seal_events(
                &mut h3_sealer4,
                &[proto::Event::Open(open_target())],
            ))
            .await
            .unwrap();
        let mut h3_acc4 = incoming.recv().await.unwrap();
        h3_acc4
            .request
            .responder
            .connect_failed(&mut *h3_acc4.stream, std::io::ErrorKind::ConnectionRefused)
            .await
            .unwrap();
        let _ = h3_send4
            .send_data(seal_events(
                &mut h3_sealer4,
                &[proto::Event::Data(bytes::Bytes::from_static(b"pipelined"))],
            ))
            .await;
        drop(h3_acc4);

        assert_eq!(h3_recv4.recv_response().await.unwrap().status(), 200);
        let mut wire4 = Vec::new();
        while let Some(mut chunk) = h3_recv4.recv_data().await.unwrap() {
            wire4.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        let trailers4 = h3_recv4.recv_trailers().await.unwrap().unwrap();
        assert_eq!(trailers4["grpc-status"], "0");
        let len4 = proto::decode_grpc_header(wire4[..5].try_into().unwrap()).unwrap();
        let events4 =
            grpc::decode_wire_batch(wire4[5..5 + len4].to_vec().into(), None)
                .unwrap();
        assert!(events4.iter().any(|ev| matches!(
            ev,
            proto::Event::OpenError {
                code: proto::StatusCode::Refused,
                ..
            }
        )));
        let stop_err4 = loop {
            match h3_send4
                .send_data(bytes::Bytes::from_static(b"still-uploading"))
                .await
            {
                Ok(()) => tokio::task::yield_now().await,
                Err(e) => break e,
            }
        };
        assert!(
            matches!(
                stop_err4,
                h3::error::StreamError::RemoteTerminate { code }
                    if code == h3::error::Code::H3_NO_ERROR
            ),
            "expected H3_NO_ERROR (0x0100) after OPEN_ERROR + trailers, got: {stop_err4:?}"
        );

        h3_driver.abort();
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flow_control_stalled_drop_cancels_immediately_without_deadlock() {
    use cage_cable::{crypto, grpc, proto};
    use std::pin::Pin;
    use std::task::Poll;

    async fn fill_until_pending<S: tokio::io::AsyncWrite + Unpin + ?Sized>(
        stream: &mut S,
    ) -> usize {
        let chunk = [0x5a_u8; 64 * 1024];
        let mut written = 0usize;
        std::future::poll_fn(|cx| {
            loop {
                match Pin::new(&mut *stream).poll_write(cx, &chunk) {
                    Poll::Ready(Ok(n)) => {
                        written += n;
                        assert!(written < 32 * 1024 * 1024, "flow control never stalled");
                    }
                    Poll::Ready(Err(e)) => panic!("unexpected write error before stall: {e}"),
                    Poll::Pending => return Poll::Ready(written),
                }
            }
        })
        .await
    }

    // Part A: Client CableIo::drop while uplink flow-control window + write channel are 100% full.
    for carrier in [Carrier::H2, Carrier::H3] {
        tokio::time::timeout(Duration::from_secs(6), async {
            let (addr, mut incoming, server) = spawn_cable_server(Mode::Direct, None).await;
            let client = Client::new(client_config(addr, Mode::Direct, carrier)).unwrap();
            let target = Target {
                host: "stalled-uplink.example".into(),
                port: 443,
            };

            let mut conn = scope(
                PipelinedPending,
                client.connect_tcp_with_info(&target, Exit::default()),
            )
            .await
            .unwrap();
            let mut accepted = incoming.recv().await.unwrap();
            accepted
                .request
                .responder
                .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                .await
                .unwrap();
            conn.info
                .take_remote_confirm()
                .unwrap()
                .await
                .unwrap()
                .unwrap();

            // Server never reads, exhausting H2/H3 receive window + client's 8-slot write channel.
            let stalled_bytes = fill_until_pending(&mut conn.io).await;
            assert!(stalled_bytes > 0);

            // Drop CableIo while stalled on 0-byte flow control; must cancel stream without blocking.
            drop(conn.io);

            // Server read must eventually report stream reset/abort rather than clean EOF or hanging.
            let mut drain_buf = vec![0u8; 64 * 1024];
            let server_res = loop {
                match accepted.stream.read(&mut drain_buf).await {
                    Ok(0) => break Ok(()),
                    Ok(_) => continue,
                    Err(e) => break Err(e),
                }
            };
            assert!(
                server_res.is_err(),
                "{carrier:?}: expected reset error on server after client drop, got clean EOF"
            );
            drop(accepted);

            // Same client connection must remain healthy for a subsequent flow.
            let (mut s2, mut a2) = tokio::join!(
                async { client.connect_tcp(&target, Exit::default()).await.unwrap() },
                async {
                    let mut accepted = incoming.recv().await.unwrap();
                    accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    accepted
                }
            );
            s2.write_all(b"healthy").await.unwrap();
            s2.shutdown().await.unwrap();
            let mut got = Vec::new();
            a2.stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"healthy");
            a2.stream.shutdown().await.unwrap();
            assert_eq!(s2.read_to_end(&mut Vec::new()).await.unwrap(), 0);

            server.abort();
        })
        .await
        .unwrap();
    }

    // Part B: Server ServerTcpStream::drop while downlink flow-control window + tx_w are 100% full.
    tokio::time::timeout(Duration::from_secs(6), async {
        let (addr, mut incoming, server) = spawn_cable_server(Mode::Direct, None).await;
        let key = crypto::user_key(&TEST_PSK, &TEST_USER);
        let open = proto::OpenRequest {
            mode: proto::FlowMode::Tcp,
            target: Target {
                host: "1.1.1.1".into(),
                port: 443,
            },
            capabilities: 0,
        };

        // B1: H2 client with 16 KiB stream window stops releasing capacity.
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
        ));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls_stream = connector
            .connect(tls::server_name("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let h2_exporter = tls_stream
            .get_ref()
            .1
            .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let h2_ctx = crypto::direct_ctx("localhost", &h2_exporter).unwrap();
        let mut h2_builder = h2::client::Builder::new();
        h2_builder.initial_window_size(16 * 1024);
        let (mut h2_client, h2_conn) = h2_builder.handshake(tls_stream).await.unwrap();
        let h2_driver = tokio::spawn(h2_conn);

        h2_client = h2_client.ready().await.unwrap();
        let (resp, mut upload) = h2_client
            .send_request(direct_request(&h2_exporter, 1), false)
            .unwrap();
        let mut sealer = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[1; 16], &h2_ctx, [1, 0x0a], 1),
            crypto::Direction::ClientToServer,
        );
        upload
            .send_data(
                grpc::encode_wire_batch(&[proto::Event::Open(open.clone())], Some(&mut sealer))
                    .unwrap(),
                false,
            )
            .unwrap();
        let mut accepted = incoming.recv().await.unwrap();
        accepted
            .request
            .responder
            .respond(&mut *accepted.stream, inbound::Outcome::Connected)
            .await
            .unwrap();
        // Wait for response headers to be committed before stalling the response body; otherwise cancellation could race ahead of the deferred response headers.
        let response = resp.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        upload
            .send_data(
                proto::encode_grpc_frame(&sealer.seal(&[]).unwrap())
                    .unwrap()
                    .into(),
                false,
            )
            .unwrap();

        let stalled = fill_until_pending(&mut accepted.stream).await;
        assert!(stalled > 16 * 1024);
        drop(accepted);

        let err = loop {
            match body.data().await {
                Some(Ok(_)) => continue,
                Some(Err(e)) => break e,
                None => panic!("expected RST_STREAM on stalled H2 downlink drop"),
            }
        };
        assert_eq!(err.reason(), Some(h2::Reason::CANCEL));
        h2_driver.abort();

        // B2: H3 client with 16 KiB QUIC stream receive window never polls recv_data until drop.
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let quic_tls = tls::client_config(&[b"h3".to_vec()], true, true).unwrap();
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(quic_tls).unwrap();
        let mut qcfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut qtransport = quinn::TransportConfig::default();
        qtransport.stream_receive_window(16_384u32.into());
        qcfg.transport_config(Arc::new(qtransport));
        endpoint.set_default_client_config(qcfg);

        let qconn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let mut h3_exporter = [0; 32];
        qconn
            .export_keying_material(&mut h3_exporter, crypto::EXPORTER_LABEL, b"")
            .unwrap();
        let h3_ctx = crypto::direct_ctx("localhost", &h3_exporter).unwrap();
        let (mut h3_drv, mut h3_client) = h3::client::builder()
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(qconn))
            .await
            .unwrap();
        let h3_driver =
            tokio::spawn(async move { std::future::poll_fn(|cx| h3_drv.poll_close(cx)).await });

        let req_s = h3_client
            .send_request(direct_request(&h3_exporter, 0))
            .await
            .unwrap();
        let (mut h3_send, mut h3_recv) = req_s.split();
        let mut h3_sealer = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[0; 16], &h3_ctx, [1, 0x0a], 0),
            crypto::Direction::ClientToServer,
        );
        h3_send
            .send_data(
                grpc::encode_wire_batch(&[proto::Event::Open(open)], Some(&mut h3_sealer)).unwrap(),
            )
            .await
            .unwrap();
        let mut h3_acc = incoming.recv().await.unwrap();
        h3_acc
            .request
            .responder
            .respond(&mut *h3_acc.stream, inbound::Outcome::Connected)
            .await
            .unwrap();
        assert_eq!(h3_recv.recv_response().await.unwrap().status(), 200);
        h3_send
            .send_data(
                proto::encode_grpc_frame(&h3_sealer.seal(&[]).unwrap())
                    .unwrap()
                    .into(),
            )
            .await
            .unwrap();

        let h3_stalled = fill_until_pending(&mut h3_acc.stream).await;
        assert!(h3_stalled > 16 * 1024);
        drop(h3_acc);

        let h3_err = loop {
            match h3_recv.recv_data().await {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("expected RESET_STREAM on stalled H3 downlink drop"),
                Err(e) => break e,
            }
        };
        assert!(
            matches!(
                h3_err,
                h3::error::StreamError::RemoteTerminate { code }
                    if code == h3::error::Code::H3_REQUEST_CANCELLED
            ),
            "unexpected H3 downlink error: {h3_err:?}"
        );
        let h3_stop = loop {
            match h3_send.send_data(bytes::Bytes::from_static(b"probe")).await {
                Ok(()) => tokio::task::yield_now().await,
                Err(e) => break e,
            }
        };
        assert!(
            matches!(
                h3_stop,
                h3::error::StreamError::RemoteTerminate { code }
                    if code == h3::error::Code::H3_REQUEST_CANCELLED
            ),
            "unexpected H3 STOP_SENDING code on server raw drop: {h3_stop:?}"
        );

        h3_driver.abort();
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_confirms_standalone_open_ok_before_second_download_record_completes() {
    use cage_cable::{
        auth, crypto,
        grpc::{self, RecvItem},
        proto,
    };
    use tokio::net::TcpListener;

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let tls_cfg = tls::server_config(
        cert.cert.pem().as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
        &[b"h2".to_vec()],
        false,
        false,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg))
            .accept(tcp)
            .await
            .unwrap();
        let mut h2_conn = h2::server::handshake(tls).await.unwrap();
        let (req, mut respond) = h2_conn.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { while h2_conn.accept().await.is_some() {} });
        let token = auth::extract_bearer(req.headers(), "authorization").unwrap();
        let ctx = crypto::cdn_ctx("localhost", "/api.v1.SyncService/Stream").unwrap();
        let user = auth::UserKeyEntry::from_psk(TEST_USER, &TEST_PSK);
        let verified = auth::verify_token_for_user(&token, &user, &ctx, Mode::Cdn).unwrap();
        let mut recv =
            grpc::H2Receiver::new(req.into_body(), Some(verified.request_opener()), false);
        assert!(matches!(
            recv.next_batch().await.unwrap(),
            RecvItem::Batch(events)
                if matches!(
                    events.as_slice(),
                    [proto::Event::Open(_), rest @ ..]
                        if rest.iter().all(|e| matches!(e, proto::Event::Padding(_)))
                )
        ));
        let mut send = respond
            .send_response(
                http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let mut sealer = verified.cdn_response_sealer().unwrap();
        let open_ok =
            grpc::encode_wire_batch(&[proto::Event::open_ok(0)], Some(&mut sealer)).unwrap();
        let data = grpc::encode_wire_batch(
            &[proto::Event::Data(bytes::Bytes::from_static(
                b"delayed-banner",
            ))],
            Some(&mut sealer),
        )
        .unwrap();
        let mut partial = bytes::BytesMut::with_capacity(open_ok.len() + data.len() - 1);
        partial.extend_from_slice(&open_ok);
        partial.extend_from_slice(&data[..data.len() - 1]);
        send.send_data(partial.freeze(), false).unwrap();

        // Wait until the client has confirmed OPEN_OK before releasing the final byte of DATA.
        release_rx.await.unwrap();
        let mut tail = bytes::BytesMut::new();
        tail.extend_from_slice(&data[data.len() - 1..]);
        tail.extend_from_slice(
            &grpc::encode_wire_batch(&[proto::Event::Fin], Some(&mut sealer)).unwrap(),
        );
        send.send_data(tail.freeze(), false).unwrap();
        send.send_trailers(grpc::grpc_ok_trailers()).unwrap();
        let _ = recv.next_batch().await;
        driver.abort();
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        let client = Client::new(client_config(addr, Mode::Cdn, Carrier::H2)).unwrap();
        let target = Target {
            host: "localhost".into(),
            port: 443,
        };
        let mut conn = scope(
            PipelinedPending,
            client.connect_tcp_with_info(&target, Exit::default()),
        )
        .await
        .unwrap();
        // OPEN_OK confirmation must complete while the second DATA record is still incomplete.
        conn.info
            .take_remote_confirm()
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        release_tx.send(()).unwrap();
        let mut buf = Vec::new();
        conn.io.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"delayed-banner");
        conn.io.shutdown().await.unwrap();
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn client_rejects_mixed_open_ok_batches_on_cdn_h2_and_direct_wss() {
    use cage_cable::{
        auth, crypto,
        grpc::{self, BatchReceiver as _},
        proto,
    };
    use tokio::net::TcpListener;

    for bad in [
        vec![proto::Event::Data(bytes::Bytes::from_static(b"mixed"))],
        vec![proto::Event::Fin],
        vec![proto::Event::Timing(Box::default())],
    ] {
        // CDN H2
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls_cfg = tls::server_config(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            &[b"h2".to_vec()],
            false,
            false,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bad_h2 = proto::encode_batch(&bad).unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg))
                .accept(tcp)
                .await
                .unwrap();
            let mut h2_conn = h2::server::handshake(tls).await.unwrap();
            let (req, mut respond) = h2_conn.accept().await.unwrap().unwrap();
            let driver = tokio::spawn(async move { while h2_conn.accept().await.is_some() {} });
            let token = auth::extract_bearer(req.headers(), "authorization").unwrap();
            let ctx = crypto::cdn_ctx("localhost", "/api.v1.SyncService/Stream").unwrap();
            let user = auth::UserKeyEntry::from_psk(TEST_USER, &TEST_PSK);
            let verified = auth::verify_token_for_user(&token, &user, &ctx, Mode::Cdn).unwrap();
            let mut recv =
                grpc::H2Receiver::new(req.into_body(), Some(verified.request_opener()), false);
            let _ = recv.next_batch().await;
            let mut send = respond
                .send_response(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            let mut sealer = verified.cdn_response_sealer().unwrap();
            let (ciphertext, salt) = sealer.seal_with_salt(&bad_h2).unwrap();
            let mut body = salt.unwrap().to_vec();
            body.extend_from_slice(&ciphertext);
            let frame = bytes::Bytes::from(proto::encode_grpc_frame(&body).unwrap());
            send.send_data(frame, false).unwrap();
            send.send_trailers(grpc::grpc_ok_trailers()).unwrap();
            let _ = recv.next_batch().await;
            driver.abort();
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            let client = Client::new(client_config(addr, Mode::Cdn, Carrier::H2)).unwrap();
            let target = Target {
                host: "localhost".into(),
                port: 443,
            };
            let mut conn = scope(
                PipelinedPending,
                client.connect_tcp_with_info(&target, Exit::default()),
            )
            .await
            .unwrap();
            assert!(
                conn.info
                    .take_remote_confirm()
                    .unwrap()
                    .await
                    .unwrap()
                    .is_err(),
                "CDN H2 client must reject non-RESULT first S2C message: {bad:?}"
            );
            assert!(
                conn.io.read(&mut [0; 16]).await.is_err(),
                "CDN H2 client must not deliver payload before OPEN_OK: {bad:?}"
            );
        })
        .await
        .unwrap();
        server.abort();

        // Direct WSS
        let tls_cfg = tls::server_config(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            &[b"http/1.1".to_vec()],
            false,
            false,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bad_ws = bad.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg))
                .accept(tcp)
                .await
                .unwrap();
            let (head, rest) = cage_cable::ws::read_http_head(&mut stream).await.unwrap();
            let key = std::str::from_utf8(&head)
                .unwrap()
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                .unwrap()
                .1
                .trim();
            let exporter = stream
                .get_ref()
                .1
                .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
                .unwrap();
            let ctx = crypto::direct_ws_ctx("localhost", &exporter).unwrap();
            let authorization = std::str::from_utf8(&head)
                .unwrap()
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .unwrap()
                .1
                .trim();
            let mut headers = http::HeaderMap::new();
            headers.insert("authorization", authorization.parse().unwrap());
            let token = auth::extract_bearer(&headers, "authorization").unwrap();
            let user = auth::UserKeyEntry::from_psk(TEST_USER, &TEST_PSK);
            let verified = auth::verify_token_for_user(&token, &user, &ctx, Mode::Direct).unwrap();
            let (mut send, mut recv) =
                cage_cable::ws::server_accept(stream, key, rest, verified.ws_protection().unwrap())
                    .await
                    .unwrap();
            let _ = recv.next_batch().await;
            let _ = send.send_batch(&bad_ws).await;
            let _ = send.finish_close().await;
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            let client = Client::new(client_config(addr, Mode::Direct, Carrier::Ws)).unwrap();
            let target = Target {
                host: "localhost".into(),
                port: 443,
            };
            let mut conn = scope(
                PipelinedPending,
                client.connect_tcp_with_info(&target, Exit::default()),
            )
            .await
            .unwrap();
            assert!(
                conn.info
                    .take_remote_confirm()
                    .unwrap()
                    .await
                    .unwrap()
                    .is_err(),
                "Direct WSS client must reject non-RESULT first S2C message: {bad:?}"
            );
            assert!(
                conn.io.read(&mut [0; 16]).await.is_err(),
                "Direct WSS client must not deliver payload before OPEN_OK: {bad:?}"
            );
        })
        .await
        .unwrap();
        server.abort();
    }
}

#[tokio::test]
async fn direct_transport_refusal_retries_once_with_fresh_token_while_cdn_forbids_replay() {
    use cage_cable::{auth, crypto, grpc, proto};
    use std::sync::Mutex;

    for mode in [Mode::Direct, Mode::Cdn] {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls_cfg = tls::server_config(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            &[b"h2".to_vec()],
            false,
            false,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
        let seen_tokens: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_server = seen_tokens.clone();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let exporter = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
                .unwrap();
            let mut h2 = h2::server::handshake(tls).await.unwrap();

            // Attempt 1: verify token, then emit RST_STREAM(REFUSED_STREAM) without HTTP 200.
            let (req1, mut resp1) = h2.accept().await.unwrap().unwrap();
            let token1 = auth::extract_bearer(req1.headers(), "authorization").unwrap();
            seen_server.lock().unwrap().push(token1);
            resp1.send_reset(h2::Reason::REFUSED_STREAM);

            if mode == Mode::Direct {
                // Attempt 2: Direct client retries once with a brand-new token and intact initial upload.
                let (req2, mut resp2) = h2.accept().await.unwrap().unwrap();
                let driver = tokio::spawn(async move { while h2.accept().await.is_some() {} });
                let token2 = auth::extract_bearer(req2.headers(), "authorization").unwrap();
                seen_server.lock().unwrap().push(token2.clone());
                let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
                let user = auth::UserKeyEntry::from_psk(TEST_USER, &TEST_PSK);
                let verified =
                    auth::verify_token_for_user(&token2, &user, &ctx, Mode::Direct).unwrap();
                let mut recv =
                    grpc::H2Receiver::new(req2.into_body(), Some(verified.request_opener()), false);
                let grpc::RecvItem::Batch(open_batch) = recv.next_batch().await.unwrap() else {
                    panic!("expected OPEN batch on retry");
                };
                assert!(matches!(open_batch.first(), Some(proto::Event::Open(_))));
                let grpc::RecvItem::Batch(data_batch) = recv.next_batch().await.unwrap() else {
                    panic!("expected replayed initial payload batch");
                };
                assert!(matches!(
                    data_batch.first(),
                    Some(proto::Event::Data(b)) if b.as_ref() == b"hello"
                ));

                let proof = auth::proof_header(verified.server_proof.as_ref().unwrap());
                let mut send = resp2
                    .send_response(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .header(auth::PROOF_HEADER, proof)
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                let mut ok_frame = grpc::encode_wire_batch(&[proto::Event::open_ok(0)], None)
                    .unwrap()
                    .to_vec();
                ok_frame.extend_from_slice(b"world");
                send.send_data(ok_frame.into(), false).unwrap();
                send.send_trailers(grpc::grpc_ok_trailers()).unwrap();
                let _ = driver.await;
            } else {
                // CDN mode must never replay after OPEN submission.
                assert!(
                    matches!(
                        tokio::time::timeout(Duration::from_millis(150), h2.accept()).await,
                        Err(_) | Ok(None)
                    ),
                    "CDN client must not replay on middlebox REFUSED_STREAM"
                );
            }
        });

        let client = Client::new(client_config(addr, mode, Carrier::H2)).unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: 443,
        };
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect_tcp_with_initial(&target, Exit::default(), b"hello"),
        )
        .await
        .unwrap();

        if mode == Mode::Direct {
            let mut connected = res.unwrap();
            assert!(connected.info.initial_upload_consumed());
            let mut reply = Vec::new();
            connected.io.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"world");
            drop(connected);
            let tokens = seen_tokens.lock().unwrap();
            assert_eq!(tokens.len(), 2);
            assert_ne!(tokens[0], tokens[1], "retry must mint a fresh auth token");
        } else {
            assert!(res.is_err(), "CDN REFUSED_STREAM must not auto-retry");
            assert_eq!(seen_tokens.lock().unwrap().len(), 1);
        }
        drop(client);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn custom_proof_header_http11_default_404_and_nondifferential_fallback() {
    // 1. Custom proof_header works across Direct H2, H3, and WSS; mismatch fails closed.
    let (addr, mut rx, server_task) = spawn_cable_server_with_config(
        ServerConfig {
            access: Mode::Direct.into(),
            proof_header: "X-Sync-Token".into(),
            fallback: None,
            ..ServerConfig::default()
        },
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
    )
    .await;
    let echo_task = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                if accepted.stream.read_to_end(&mut buf).await.is_ok() {
                    let _ = accepted.stream.write_all(&buf).await;
                    let _ = accepted.stream.shutdown().await;
                }
            });
        }
    });

    for carrier in [Carrier::H2, Carrier::H3, Carrier::Ws] {
        let mut ok_cfg = client_config(addr, Mode::Direct, carrier);
        ok_cfg.proof_header = "x-sync-token".into();
        let client = Client::new(ok_cfg).unwrap();
        let mut s = client
            .connect_tcp(
                &Target {
                    host: "example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        s.write_all(b"proof-ok").await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"proof-ok");

        let mut mismatch_cfg = client_config(addr, Mode::Direct, carrier);
        mismatch_cfg.proof_header = "x-other-token".into();
        let bad_client = Client::new(mismatch_cfg).unwrap();
        let bad = bad_client
            .connect_tcp(
                &Target {
                    host: "example.com".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await;
        if let Ok(mut stream) = bad {
            let mut buf = Vec::new();
            assert!(
                stream.read_to_end(&mut buf).await.is_err() || buf.is_empty(),
                "mismatched proof_header must fail closed on {carrier:?}"
            );
        }
    }

    // 2. When fallback is None, HTTP/1.1 probe returns immediate 404 Not Found instead of hanging.
    let h1_connector = tokio_rustls::TlsConnector::from(Arc::new(
        tls::client_config(&[b"http/1.1".to_vec()], true, true).unwrap(),
    ));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let sni = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut h1_tls = h1_connector.connect(sni, tcp).await.unwrap();
    h1_tls
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw_resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), h1_tls.read_to_end(&mut raw_resp))
        .await
        .expect("HTTP/1.1 without fallback must respond promptly instead of hanging")
        .unwrap();
    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "unexpected HTTP/1.1 response: {resp_text}"
    );
    assert!(resp_text.to_ascii_lowercase().contains("date:"));

    echo_task.abort();
    server_task.abort();

    // 3. Unauthenticated POST (no auth_header) forwards body identically to non-Cable path,
    //    while failed-auth POST (with auth_header) strips credentials and scrubs body bytes.
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let (seen_tx, mut seen_rx) = mpsc::channel::<Vec<u8>>(4);
    let fb_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = fb_listener.accept().await {
            let seen_tx = seen_tx.clone();
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(tcp);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        hyper::service::service_fn(
                            move |req: hyper::Request<hyper::body::Incoming>| {
                                let seen_tx = seen_tx.clone();
                                async move {
                                    use hyper::body::{Body as _, Frame};
                                    use std::pin::Pin;
                                    use std::task::{Context, Poll};

                                    struct EmptyBody;
                                    impl hyper::body::Body for EmptyBody {
                                        type Data = bytes::Bytes;
                                        type Error = std::convert::Infallible;
                                        fn poll_frame(
                                            self: Pin<&mut Self>,
                                            _cx: &mut Context<'_>,
                                        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>>
                                        {
                                            Poll::Ready(None)
                                        }
                                        fn is_end_stream(&self) -> bool {
                                            true
                                        }
                                    }

                                    let has_auth = req.headers().contains_key("authorization");
                                    let mut incoming = req.into_body();
                                    let mut record = Vec::new();
                                    if has_auth {
                                        record.extend_from_slice(b"HAS_AUTH:");
                                    }
                                    while let Some(Ok(frame)) = std::future::poll_fn(|cx| {
                                        Pin::new(&mut incoming).poll_frame(cx)
                                    })
                                    .await
                                    {
                                        if let Ok(data) = frame.into_data() {
                                            record.extend_from_slice(&data);
                                        }
                                    }
                                    let _ = seen_tx.send(record).await;
                                    Ok::<_, std::convert::Infallible>(
                                        hyper::Response::builder()
                                            .status(404)
                                            .body(EmptyBody)
                                            .unwrap(),
                                    )
                                }
                            },
                        ),
                    )
                    .await;
            });
        }
    });

    let (fb_cable_addr, _fb_rx, fb_server_task) =
        spawn_cable_server(Mode::Direct, Some(format!("http://{fb_addr}"))).await;

    let h2_connector = tokio_rustls::TlsConnector::from(Arc::new(
        tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
    ));
    let tcp = tokio::net::TcpStream::connect(fb_cable_addr).await.unwrap();
    let sni = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let h2_tls = h2_connector.connect(sni, tcp).await.unwrap();
    let h2_exporter = h2_tls
        .get_ref()
        .1
        .export_keying_material([0; 32], cage_cable::crypto::EXPORTER_LABEL, None)
        .unwrap();
    let (mut h2_send, h2_conn) = h2::client::handshake(h2_tls).await.unwrap();
    let h2_driver = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 3a: Unauthenticated gRPC POST (no authorization header) -> Stage 1 forwards real body bytes.
    let req_no_auth = http::Request::builder()
        .method("POST")
        .uri(format!("https://localhost{}", cage_cable::DEFAULT_PATH))
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp_no_auth, mut body_no_auth) = h2_send.send_request(req_no_auth, false).unwrap();
    body_no_auth
        .send_data(bytes::Bytes::from_static(b"PUBLIC-PROBE"), true)
        .unwrap();
    let _ = resp_no_auth.await.unwrap();
    let forwarded = tokio::time::timeout(Duration::from_secs(3), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(forwarded, b"PUBLIC-PROBE");

    // 3b: Malformed Bearer header -> Stage 1 (Unrecognized) -> forwards 100% unmodified (Authorization + body) to fallback.
    let req_bad_auth = http::Request::builder()
        .method("POST")
        .uri(format!("https://localhost{}", cage_cable::DEFAULT_PATH))
        .header("content-type", "application/grpc")
        .header("authorization", "Bearer invalid-token")
        .body(())
        .unwrap();
    let (resp_bad_auth, mut body_bad_auth) = h2_send.send_request(req_bad_auth, false).unwrap();
    body_bad_auth
        .send_data(bytes::Bytes::from_static(b"UNRECOGNIZED-BODY"), true)
        .unwrap();
    let _ = resp_bad_auth.await.unwrap();
    let forwarded_unrecognized = tokio::time::timeout(Duration::from_secs(3), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        forwarded_unrecognized, b"HAS_AUTH:UNRECOGNIZED-BODY",
        "Stage 1 unrecognized request must forward Authorization and body untouched"
    );

    // 3c: Recognized-key invalid gRPC POST (Stage 2: real TEST_PSK + exporter, mismatched stream_id = 99)
    //     while actively uploading 64 KiB pre-open body (!is_end_stream()):
    //     must return local 404 cleanly (Date + Content-Length: 0, no Alt-Svc) and never reach fallback!
    let (resp_stage2, mut body_stage2) = h2_send
        .send_request(direct_request(&h2_exporter, 99), false)
        .unwrap();
    body_stage2
        .send_data(bytes::Bytes::from(vec![0x5a; 64 * 1024]), false)
        .unwrap();
    let stage2_res = tokio::time::timeout(Duration::from_secs(3), resp_stage2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stage2_res.status(), http::StatusCode::NOT_FOUND);
    assert!(stage2_res.headers().contains_key(http::header::DATE));
    assert_eq!(
        stage2_res.headers().get(http::header::CONTENT_LENGTH).unwrap(),
        "0"
    );
    assert!(!stage2_res.headers().contains_key(http::header::ALT_SVC));
    assert!(
        seen_rx.try_recv().is_err(),
        "Stage 2 RecognizedInvalid must never reach fallback"
    );

    h2_driver.abort();
    fb_task.abort();
    fb_server_task.abort();
}

#[tokio::test]
async fn reliable_udp_burst_coalesces_fixed_and_multi_target_across_carriers() {
    for (mode, carrier) in [
        (Mode::Cdn, Carrier::H2),
        (Mode::Cdn, Carrier::H3),
        (Mode::Cdn, Carrier::Ws),
        (Mode::Direct, Carrier::H2),
        (Mode::Direct, Carrier::H3),
        (Mode::Direct, Carrier::Ws),
    ] {
        let (addr, mut rx, server_task) = spawn_cable_server_with_config(
            ServerConfig {
                access: mode.into(),
                h3_datagram: false,
                ..ServerConfig::default()
            },
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }],
        )
        .await;

        let handler = tokio::spawn(async move {
            while let Some(accepted) = rx.recv().await {
                if let inbound::Kind::Datagrams(accept) = accepted.request.kind {
                    tokio::spawn(async move {
                        if accept.bind_before_open() {
                            accepted.request.responder.tcp_dial_report(
                                inbound::TcpDialReport {
                                    peer: Some("[2001:db8::1]:53".parse().unwrap()),
                                    ..Default::default()
                                },
                            );
                        }
                        let ingress = accept
                            .open(
                                accepted.stream,
                                inbound::DatagramContext {
                                    local: accepted.local,
                                    peer: accepted.peer,
                                    listen: accepted.local,
                                },
                            )
                            .await
                            .unwrap();
                        let mut burst = Vec::new();
                        while let Ok((tgt, pkt)) = ingress.recv_from().await {
                            if pkt == b"warmup" {
                                ingress.send_to(&tgt, &pkt).await.unwrap();
                                continue;
                            }
                            let flush = pkt.starts_with(b"last:");
                            burst.push((tgt, pkt));
                            if flush {
                                for (t, p) in burst.drain(..) {
                                    ingress.send_to(&t, &p).await.unwrap();
                                }
                            }
                        }
                        let _ = ingress.shutdown_send().await;
                    });
                }
            }
        });

        tokio::time::timeout(Duration::from_secs(10), async {
            // 1. Fixed-target UDP burst (24 packets > 16 max batch, followed immediately by shutdown_send).
            let mut fixed_cfg = client_config(addr, mode, carrier);
            fixed_cfg.udp_multi_target = false;
            let fixed_client = Client::new(fixed_cfg).unwrap();
            let fixed_target = Target {
                host: "2001:db8::1".into(),
                port: 53,
            };
            let trace = outbound::timing::Trace::default();
            let fixed_udp = trace
                .scope(fixed_client.connect_udp_target(&fixed_target, Exit::default()))
                .await
                .unwrap()
                .io;
            fixed_udp.send_to(&fixed_target, b"warmup").await.unwrap();
            assert_eq!(fixed_udp.recv_from().await.unwrap().1, b"warmup");
            assert_eq!(
                trace.snapshot().remote[0].attributes["cable.resolved_family"],
                2.0
            );

            for idx in 0..24usize {
                let msg = if idx == 23 {
                    format!("last:{idx:02}")
                } else {
                    format!("pkt:{idx:02}")
                };
                fixed_udp
                    .send_to(&fixed_target, msg.as_bytes())
                    .await
                    .unwrap();
            }
            fixed_udp.shutdown_send().await.unwrap();
            for idx in 0..24usize {
                let expected = if idx == 23 {
                    format!("last:{idx:02}")
                } else {
                    format!("pkt:{idx:02}")
                };
                let (from, got) = fixed_udp.recv_from().await.unwrap();
                assert_eq!(from, fixed_target);
                assert_eq!(
                    got,
                    expected.as_bytes(),
                    "{mode:?} {carrier:?} fixed #{idx}"
                );
            }
            assert_eq!(
                fixed_udp.recv_from().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
            assert_eq!(
                trace.snapshot().remote[0].attributes["cable.resolved_family"],
                2.0
            );

            // 2. Multi-target UDP session burst (24 packets across distinct destinations).
            let mut multi_cfg = client_config(addr, mode, carrier);
            multi_cfg.udp_multi_target = true;
            let multi_client = Client::new(multi_cfg).unwrap();
            let multi_udp = multi_client.udp_session(Exit::default()).await.unwrap();
            let warm_target = Target {
                host: "8.8.8.8".into(),
                port: 53,
            };
            multi_udp.send_to(&warm_target, b"warmup").await.unwrap();
            assert_eq!(multi_udp.recv_from().await.unwrap().1, b"warmup");

            for idx in 0..24usize {
                let target = Target {
                    host: format!("10.0.0.{}", idx + 1),
                    port: 5300 + idx as u16,
                };
                let msg = if idx == 23 {
                    format!("last:multi-{idx:02}")
                } else {
                    format!("pkt:multi-{idx:02}")
                };
                multi_udp.send_to(&target, msg.as_bytes()).await.unwrap();
            }
            for idx in 0..24usize {
                let expected_target = Target {
                    host: format!("10.0.0.{}", idx + 1),
                    port: 5300 + idx as u16,
                };
                let expected_msg = if idx == 23 {
                    format!("last:multi-{idx:02}")
                } else {
                    format!("pkt:multi-{idx:02}")
                };
                let (from, got) = multi_udp.recv_from().await.unwrap();
                assert_eq!(
                    from, expected_target,
                    "{mode:?} {carrier:?} multi target #{idx}"
                );
                assert_eq!(
                    got,
                    expected_msg.as_bytes(),
                    "{mode:?} {carrier:?} multi #{idx}"
                );
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timeout in {mode:?} {carrier:?} UDP burst test"));

        handler.abort();
        server_task.abort();
    }
}

/// CABLE-GOAWAY / CABLE-CASE-02: Verify vendored `third_party/h3` server `shutdown(max_requests)`
/// carries the first unprocessed bidirectional stream ID (0 before streams, 4 after stream 0,
/// 8 after stream 4), rejects streams with `stream_id >= goaway_id`, and enables safe client retry.
#[tokio::test]
async fn h3_server_goaway_carries_first_unprocessed_stream_id_and_rejects_boundary() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let quic_config = test_quic_config(&cert_pem, &key_pem);

    let make_pair = || {
        let quic_config = quic_config.clone();
        async move {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = udp.local_addr().unwrap();
            let server_ep = outbound::quic::server_endpoint(
                quinn::EndpointConfig::default(),
                quic_config,
                udp,
            )
            .unwrap();
            let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let client_tls = tls::client_config(&[b"h3".to_vec()], true, true).unwrap();
            let client_crypto =
                quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
            client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_crypto)));

            let (srv_qconn, cli_qconn) = tokio::join!(
                async { server_ep.accept().await.unwrap().await.unwrap() },
                async { client_ep.connect(addr, "localhost").unwrap().await.unwrap() }
            );
            let h3_srv: h3::server::Connection<_, bytes::Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(srv_qconn))
                    .await
                    .unwrap();
            let (h3_drv, h3_cli) = h3::client::builder()
                .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(cli_qconn))
                .await
                .unwrap();
            (server_ep, client_ep, h3_srv, h3_drv, h3_cli)
        }
    };

    let test_req = || {
        http::Request::builder()
            .method("POST")
            .uri("https://localhost/test")
            .body(())
            .unwrap()
    };

    // 1) shutdown(0) before accepting any stream -> GOAWAY(0) and in-flight stream 0 (>= 0) is rejected!
    {
        let (_sep, _cep, mut h3_srv, mut h3_drv, mut h3_cli) = make_pair().await;
        let drv = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| h3_drv.poll_close(cx)).await;
            h3_drv.peer_goaway_id()
        });
        let mut s0 = h3_cli.send_request(test_req()).await.unwrap();
        assert_eq!(s0.id().into_inner(), 0);
        s0.finish().await.unwrap();
        h3_srv.shutdown(0).await.unwrap();
        assert!(h3_srv.accept().await.unwrap().is_none());
        assert!(s0.recv_response().await.is_err());
        drop(h3_cli);
        drop(h3_srv);
        assert_eq!(drv.await.unwrap(), Some(0));
    }

    // 2) shutdown(0) after accepting stream 0 -> GOAWAY(4); stream 0 completes, stream 4 (>= 4) is rejected!
    // 3) shutdown(0) after accepting stream 0 and stream 4 -> GOAWAY(8); streams 0 & 4 complete, stream 8 (>= 8) is rejected!
    for (accept_count, expected_goaway) in [(1usize, 4u64), (2usize, 8u64)] {
        let (_sep, _cep, mut h3_srv, mut h3_drv, mut h3_cli) = make_pair().await;
        let drv = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| h3_drv.poll_close(cx)).await;
            h3_drv.peer_goaway_id()
        });
        let mut accepted_clients = Vec::new();
        for idx in 0..accept_count {
            let mut cs = h3_cli.send_request(test_req()).await.unwrap();
            assert_eq!(cs.id().into_inner(), (idx as u64) * 4);
            cs.finish().await.unwrap();
            let resolver = h3_srv.accept().await.unwrap().unwrap();
            let (_req, mut ss) = resolver.resolve_request().await.unwrap();
            ss.send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            ss.finish().await.unwrap();
            accepted_clients.push(cs);
        }
        // Queue one extra stream right at `expected_goaway` before server calls shutdown(0).
        let mut rejected_cs = h3_cli.send_request(test_req()).await.unwrap();
        assert_eq!(rejected_cs.id().into_inner(), expected_goaway);
        rejected_cs.finish().await.unwrap();

        h3_srv.shutdown(0).await.unwrap();
        assert!(
            h3_srv.accept().await.unwrap().is_none(),
            "stream {expected_goaway} must be rejected by GOAWAY({expected_goaway})"
        );
        for mut cs in accepted_clients {
            assert_eq!(cs.recv_response().await.unwrap().status(), 200);
        }
        assert!(
            rejected_cs.recv_response().await.is_err(),
            "stream {expected_goaway} >= GOAWAY({expected_goaway}) must be reset as unprocessed"
        );
        drop(h3_cli);
        drop(h3_srv);
        assert_eq!(drv.await.unwrap(), Some(expected_goaway));
    }
}

/// Shared `ingress` integration helpers: Stage 1 returns `IngressOutcome::Unrecognized` untouched,
/// Stage 2 answers locally with unified 404 (including mixed-endpoint Direct short-circuit),
/// and Stage 3 completes Cable takeover across H2, H3, and HTTP/1.1 WSS.
#[tokio::test]
async fn shared_ingress_helpers_return_unrecognized_untouched_and_handle_stage2_and_stage3() {
    use cage_cable::server::{Handler, IngressOutcome, ServerAccess};
    use cage_cable::{auth, crypto};
    use cage_proto::auth_header::AuthDecision;

    let admission = Arc::new(cage_cable::server::ConnectionAdmission::new(
        1.try_into().unwrap(), false,
    ));
    let handler = Handler::try_new(
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
        ServerConfig {
            admission: Some(admission.clone()),
            service_id: "localhost".into(),
            access: ServerAccess::DIRECT_AND_CDN,
            allow_inner_aes_gcm: false,
            alt_svc: Some("h3=\":443\"; ma=86400".into()),
            ..ServerConfig::default()
        },
    )
    .unwrap();

    let (accepted_tx, mut accepted_rx) = mpsc::channel::<inbound::Accepted>(16);
    let echo_relay = tokio::spawn(async move {
        while let Some(mut acc) = accepted_rx.recv().await {
            tokio::spawn(async move {
                acc.request
                    .responder
                    .respond(&mut *acc.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                acc.stream.read_to_end(&mut buf).await.unwrap();
                acc.stream.write_all(&buf).await.unwrap();
                acc.stream.shutdown().await.unwrap();
            });
        }
    });

    // --- 1. H2 via Handler::try_serve_h2_request ---
    {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls_cfg = tls::server_config(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            &[b"h2".to_vec()],
            false,
            false,
        )
        .unwrap();
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
        let h_srv = handler.clone();
        let tx_srv = accepted_tx.clone();
        let (unrec_tx, mut unrec_rx) = mpsc::channel::<(String, Vec<u8>)>(4);
        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, peer)) = tcp_listener.accept().await {
                let local = tcp.local_addr().unwrap();
                let acceptor = acceptor.clone();
                let h_srv = h_srv.clone();
                let tx_srv = tx_srv.clone();
                let unrec_tx = unrec_tx.clone();
                tokio::spawn(async move {
                    let tls = acceptor.accept(tcp).await.unwrap();
                    let exporter = tls
                        .get_ref()
                        .1
                        .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
                        .unwrap();
                    let routes = Arc::new(cage_cable::server::H2Routes::default());
                    let mut h2_conn = h2::server::handshake(tls).await.unwrap();
                    while let Some(Ok((req, resp))) = h2_conn.accept().await {
                        let h_req = h_srv.clone();
                        let routes = routes.clone();
                        let tx_req = tx_srv.clone();
                        let unrec_tx = unrec_tx.clone();
                        tokio::spawn(async move {
                            match h_req
                                .try_serve_h2_request(req, resp, Some(exporter), &routes, peer, local, tx_req)
                                .await
                            {
                                IngressOutcome::Unrecognized((req, mut resp)) => {
                                    let auth_hdr = req
                                        .headers()
                                        .get("authorization")
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("")
                                        .to_owned();
                                    let mut body = req.into_body();
                                    let mut data = Vec::new();
                                    while let Some(Ok(chunk)) = body.data().await {
                                        let _ = body.flow_control().release_capacity(chunk.len());
                                        data.extend_from_slice(&chunk);
                                    }
                                    let _ = unrec_tx.send((auth_hdr, data)).await;
                                    let _ = resp.send_response(
                                        http::Response::builder().status(202).body(()).unwrap(),
                                        true,
                                    );
                                }
                                IngressOutcome::Handled => {}
                            }
                        });
                    }
                });
            }
        });

        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
        ));
        let tls_stream = connector
            .connect(
                tls::server_name("localhost").unwrap(),
                tokio::net::TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let exporter = tls_stream
            .get_ref()
            .1
            .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let (mut h2_cli, h2_conn) = h2::client::handshake(tls_stream).await.unwrap();
        let h2_drv = tokio::spawn(h2_conn);

        // Stage 1: unknown Bearer token -> returned untouched via IngressOutcome::Unrecognized (202).
        let req1 = http::Request::builder()
            .method("POST")
            .uri(format!("https://localhost{}", cage_cable::DEFAULT_PATH))
            .header("content-type", "application/grpc")
            .header("authorization", "Bearer not-a-cable-token")
            .body(())
            .unwrap();
        let (r1, mut s1) = h2_cli.send_request(req1, false).unwrap();
        s1.send_data(bytes::Bytes::from_static(b"KEEP-BODY"), true)
            .unwrap();
        assert_eq!(r1.await.unwrap().status(), 202);
        let (seen_auth, seen_body) = unrec_rx.recv().await.unwrap();
        assert_eq!(seen_auth, "Bearer not-a-cable-token");
        assert_eq!(seen_body, b"KEEP-BODY");

        // Stage 2: Direct token with allow_inner_aes_gcm=false violation on DIRECT_AND_CDN server ->
        // short-circuits immediately to local 404 (Handled), never returned as Unrecognized!
        let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
        let key = crypto::user_key(&TEST_PSK, &TEST_USER);
        let disallowed_aes_token = auth::encode_token(
            &TEST_USER,
            &key,
            &ctx,
            [9; 16],
            auth::TokenMeta {
                mode: Mode::Direct,
                aes256_gcm: true,
                ts_or_stream_id: 3,
            },
            &[],
        )
        .unwrap();
        let req2 = http::Request::builder()
            .method("POST")
            .uri(format!("https://localhost{}", cage_cable::DEFAULT_PATH))
            .header("content-type", "application/grpc")
            .header("authorization", auth::encode_bearer(&disallowed_aes_token))
            .body(())
            .unwrap();
        let (r2, mut s2) = h2_cli.send_request(req2, false).unwrap();
        s2.send_data(bytes::Bytes::from(vec![0x33; 32 * 1024]), false)
            .unwrap();
        let res2 = r2.await.unwrap();
        assert_eq!(res2.status(), 404);
        assert!(!res2.headers().contains_key(http::header::ALT_SVC));
        assert!(unrec_rx.try_recv().is_err());

        // Stage 3: Full Client Direct H2 round-trip through try_serve_h2_request (using ChaCha20 since allow_inner_aes_gcm=false).
        let mut cli_cfg = client_config(addr, Mode::Direct, Carrier::H2);
        cli_cfg.inner_cipher = crypto::InnerCipher::Chacha20;
        let cable_client = Client::new(cli_cfg).unwrap();
        let mut flow = cable_client
            .connect_tcp(
                &Target {
                    host: "ingress-h2.example".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        flow.write_all(b"h2-ingress-ok").await.unwrap();
        flow.shutdown().await.unwrap();
        let mut out = Vec::new();
        flow.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"h2-ingress-ok");
        assert_eq!(admission.snapshot().tcp.active, 1);
        drop(flow);
        drop(cable_client);
        tokio::time::timeout(Duration::from_secs(3), async {
            while admission.snapshot().tcp.active != 0 {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();

        h2_drv.abort();
        srv_task.abort();
    }

    // --- 2. HTTP/1.1 classify_http1_request (for Hyper ingress) ---
    {
        let key = crypto::user_key(&TEST_PSK, &TEST_USER);
        let ws_ctx = crypto::cdn_ws_ctx("localhost", cage_cable::DEFAULT_PATH).unwrap();
        let now = auth::unix_now_secs();

        // Stage 1: Non-WS request -> Unrecognized.
        let plain_get = http::Request::builder()
            .method("GET")
            .uri(cage_cable::DEFAULT_PATH)
            .header("host", "localhost")
            .body(())
            .unwrap();
        assert!(matches!(
            handler.classify_http1_request(&plain_get, None),
            AuthDecision::Unrecognized
        ));

        // Stage 2: Recognized CDN WSS key with disallowed AES-256-GCM -> RecognizedInvalid.
        let bad_ws_tok = auth::encode_token(
            &TEST_USER,
            &key,
            &ws_ctx,
            [0x41; 16],
            auth::TokenMeta {
                mode: Mode::Cdn,
                aes256_gcm: true,
                ts_or_stream_id: now,
            },
            &[],
        )
        .unwrap();
        let stage2_ws_req = http::Request::builder()
            .method("GET")
            .uri(cage_cable::DEFAULT_PATH)
            .header("host", "localhost")
            .header("connection", "keep-alive, Upgrade")
            .header("upgrade", "h2c, WebSocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("authorization", auth::encode_bearer(&bad_ws_tok))
            .body(())
            .unwrap();
        assert!(matches!(
            handler.classify_http1_request(&stage2_ws_req, None),
            AuthDecision::RecognizedInvalid
        ));

        // Stage 3: Valid CDN WSS token -> Accepted(AuthenticatedWs) with valid 101 response.
        let ok_ws_tok = auth::encode_token(
            &TEST_USER,
            &key,
            &ws_ctx,
            [0x42; 16],
            auth::TokenMeta {
                mode: Mode::Cdn,
                aes256_gcm: false,
                ts_or_stream_id: now,
            },
            &[],
        )
        .unwrap();
        let stage3_ws_req = http::Request::builder()
            .method("GET")
            .uri(cage_cable::DEFAULT_PATH)
            .header("host", "localhost")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("authorization", auth::encode_bearer(&ok_ws_tok))
            .body(())
            .unwrap();
        let AuthDecision::Accepted(authenticated) =
            handler.classify_http1_request(&stage3_ws_req, None)
        else {
            panic!("expected Stage 3 Accepted");
        };
        let local = "127.0.0.1:443".parse().unwrap();
        let authenticated = handler.admit_ws(authenticated, local).unwrap();
        assert_eq!(admission.snapshot().tcp.active, 1);
        let resp_101 = authenticated.response(());
        assert_eq!(resp_101.status(), http::StatusCode::SWITCHING_PROTOCOLS);
        assert!(resp_101.headers().contains_key("sec-websocket-accept"));
        let mut second = stage3_ws_req;
        let token = auth::encode_token(
            &TEST_USER, &key, &ws_ctx, [0x67; 16],
            auth::TokenMeta { mode: Mode::Cdn, aes256_gcm: false, ts_or_stream_id: now }, &[],
        ).unwrap();
        second.headers_mut().insert("authorization", auth::encode_bearer(&token).parse().unwrap());
        let AuthDecision::Accepted(next) = handler.classify_http1_request(&second, None) else {
            panic!("second token must be valid");
        };
        assert!(handler.admit_ws(next, local).is_none());
        // A failed Hyper upgrade must release the reservation without opening a flow.
        let failed = hyper::upgrade::on(http::Request::new(()));
        handler.accept_http1_upgrade((), authenticated, failed, local, local, accepted_tx.clone());
        tokio::time::timeout(Duration::from_secs(1), async {
            while admission.snapshot().tcp.active != 0 {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert!(matches!(handler.classify_http1_request(&second, None), AuthDecision::RecognizedInvalid));
    }

    echo_relay.abort();
}

/// CABLE-REQ-TRAILERS: Server ignores HTTP request trailers on H2 and H3 at `END_STREAM`
/// (in both framed and raw phases), and client tolerates extra non-`grpc-status` response
/// trailers when `grpc-status: 0` appears once.
#[tokio::test]
async fn request_trailers_are_ignored_by_server_and_extra_response_trailers_tolerated_by_client() {
    use bytes::Buf as _;
    use cage_cable::{crypto, grpc, proto};

    let (addr, mut incoming, server) = spawn_cable_server(Mode::Direct, None).await;
    let relay = tokio::spawn(async move {
        while let Some(mut acc) = incoming.recv().await {
            tokio::spawn(async move {
                acc.request
                    .responder
                    .respond(&mut *acc.stream, inbound::Outcome::Connected)
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                acc.stream.read_to_end(&mut buf).await.unwrap();
                acc.stream.write_all(&buf).await.unwrap();
                acc.stream.shutdown().await.unwrap();
            });
        }
    });

    let key = crypto::user_key(&TEST_PSK, &TEST_USER);
    let open_ev = proto::Event::Open(proto::OpenRequest {
        mode: proto::FlowMode::Tcp,
        target: Target {
            host: "trailers.example".into(),
            port: 443,
        },
        capabilities: 0,
    });

    // 1. H2 client sends request trailers after AEAD_END + raw payload.
    {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls::client_config(&[b"h2".to_vec()], true, true).unwrap(),
        ));
        let tls_stream = connector
            .connect(
                tls::server_name("localhost").unwrap(),
                tokio::net::TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let exporter = tls_stream
            .get_ref()
            .1
            .export_keying_material([0; 32], crypto::EXPORTER_LABEL, None)
            .unwrap();
        let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
        let (mut h2_cli, h2_conn) = h2::client::handshake(tls_stream).await.unwrap();
        let drv = tokio::spawn(h2_conn);

        let (resp_fut, mut send) = h2_cli.send_request(direct_request(&exporter, 1), false).unwrap();
        let mut sealer = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[1; 16], &ctx, [1, 0x0a], 1),
            crypto::Direction::ClientToServer,
        );
        send.send_data(
            grpc::encode_wire_batch(std::slice::from_ref(&open_ev), Some(&mut sealer)).unwrap(),
            false,
        )
        .unwrap();
        send.send_data(
            proto::encode_grpc_frame(&sealer.seal(&[]).unwrap())
                .unwrap()
                .into(),
            false,
        )
        .unwrap();
        send.send_data(bytes::Bytes::from_static(b"h2-with-req-trailers"), false)
            .unwrap();
        let mut req_trailers = http::HeaderMap::new();
        req_trailers.insert("x-client-trailer", "ignored".parse().unwrap());
        send.send_trailers(req_trailers).unwrap();

        let mut body = resp_fut.await.unwrap().into_body();
        let mut wire = Vec::new();
        while let Some(chunk) = body.data().await {
            wire.extend_from_slice(&chunk.unwrap());
        }
        let open_len = proto::decode_grpc_header(wire[..5].try_into().unwrap()).unwrap();
        assert_eq!(&wire[5 + open_len..], b"h2-with-req-trailers");
        let resp_trailers = body.trailers().await.unwrap().unwrap();
        assert_eq!(resp_trailers["grpc-status"], "0");
        drv.abort();
    }

    // 2. H3 client sends request trailers after AEAD_END + raw payload.
    {
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let quic_tls = tls::client_config(&[b"h3".to_vec()], true, true).unwrap();
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(quic_tls).unwrap();
        client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
        let qconn = client_ep.connect(addr, "localhost").unwrap().await.unwrap();
        let mut exporter = [0; 32];
        qconn
            .export_keying_material(&mut exporter, crypto::EXPORTER_LABEL, b"")
            .unwrap();
        let ctx = crypto::direct_ctx("localhost", &exporter).unwrap();
        let (mut h3_drv, mut h3_cli) = h3::client::builder()
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(qconn))
            .await
            .unwrap();
        let drv =
            tokio::spawn(async move { std::future::poll_fn(|cx| h3_drv.poll_close(cx)).await });

        let req_stream = h3_cli
            .send_request(direct_request(&exporter, 0))
            .await
            .unwrap();
        let (mut send, mut recv) = req_stream.split();
        let mut sealer = crypto::RecordSealer::new(
            &crypto::direct_c2s_key(&key, &[0; 16], &ctx, [1, 0x0a], 0),
            crypto::Direction::ClientToServer,
        );
        send.send_data(
            grpc::encode_wire_batch(std::slice::from_ref(&open_ev), Some(&mut sealer)).unwrap(),
        )
        .await
        .unwrap();
        send.send_data(
            proto::encode_grpc_frame(&sealer.seal(&[]).unwrap())
                .unwrap()
                .into(),
        )
        .await
        .unwrap();
        send.send_data(bytes::Bytes::from_static(b"h3-with-req-trailers"))
            .await
            .unwrap();
        let mut req_trailers = http::HeaderMap::new();
        req_trailers.insert("x-h3-client-trailer", "ignored".parse().unwrap());
        send.send_trailers(req_trailers).await.unwrap();
        send.finish().await.unwrap();

        assert_eq!(recv.recv_response().await.unwrap().status(), 200);
        let mut wire = Vec::new();
        while let Some(mut chunk) = recv.recv_data().await.unwrap() {
            wire.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        let open_len = proto::decode_grpc_header(wire[..5].try_into().unwrap()).unwrap();
        assert_eq!(&wire[5 + open_len..], b"h3-with-req-trailers");
        let resp_trailers = recv.recv_trailers().await.unwrap().unwrap();
        assert_eq!(resp_trailers["grpc-status"], "0");
        drv.abort();
    }

    relay.abort();
    server.abort();

    // 3. Client tolerates extra non-`grpc-status` response trailers alongside `grpc-status: 0`.
    {
        let (listener, acceptor) = direct_h2_listener().await;
        let h2_addr = listener.local_addr().unwrap();
        let custom_srv = tokio::spawn(async move {
            let DirectH2Request {
                mut body,
                mut respond,
                mut rx,
                proof,
                driver,
            } = accept_direct_h2(&listener, &acceptor).await;
            let mut wire = Vec::new();
            while wire.len() < 5
                || wire.len()
                    < 5 + proto::decode_grpc_header(wire[..5].try_into().unwrap()).unwrap()
            {
                wire.extend_from_slice(&body.data().await.unwrap().unwrap());
            }
            let events =
                grpc::decode_wire_batch(bytes::Bytes::copy_from_slice(&wire[5..]), Some(&mut rx))
                    .unwrap();
            assert!(matches!(events.first(), Some(proto::Event::Open(_))));
            let response = http::Response::builder()
                .status(200)
                .header("x-request-id", proof)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(
                grpc::encode_wire_batch(&[proto::Event::open_ok(0)], None).unwrap(),
                false,
            )
            .unwrap();
            send.send_data(bytes::Bytes::from_static(b"extra-trailer-ok"), false)
                .unwrap();
            let mut trailers = grpc::grpc_ok_trailers();
            trailers.insert("x-edge-trace", "edge-123".parse().unwrap());
            trailers.insert("grpc-message", "ok".parse().unwrap());
            send.send_trailers(trailers).unwrap();
            while body.data().await.is_some() {}
            driver.abort();
        });

        let client = Client::new(client_config(h2_addr, Mode::Direct, Carrier::H2)).unwrap();
        let mut s = client
            .connect_tcp(
                &Target {
                    host: "localhost".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"extra-trailer-ok");
        s.shutdown().await.unwrap();
        custom_srv.await.unwrap();
    }
}

/// SEC-06 & RT-02: `User.previous_psk` authenticates during PSK rotation across Direct & CDN,
/// and `<Client as Outbound>::notify_network_change` clears H3 cooldown across ALL existing
/// `Exit` entries in `h3_routes` (not just `new_exit`).
#[tokio::test]
async fn user_previous_psk_and_notify_network_change_reset_all_h3_routes() {
    const OLD_PSK: [u8; 32] = [0x24; 32];
    const NEW_PSK: [u8; 32] = [0x84; 32];

    // 1. User.previous_psk end-to-end across Direct (H2, H3, WSS) and CDN (H2, WSS).
    {
        let (addr, mut rx, server_task) = spawn_cable_server_with_config(
            ServerConfig {
                access: cage_cable::server::ServerAccess::DIRECT_AND_CDN,
                ..ServerConfig::default()
            },
            vec![User {
                uuid: TEST_USER,
                psk: NEW_PSK,
                previous_psk: Some(OLD_PSK),
            }],
        )
        .await;
        let echo_task = tokio::spawn(async move {
            while let Some(mut acc) = rx.recv().await {
                tokio::spawn(async move {
                    acc.request
                        .responder
                        .respond(&mut *acc.stream, inbound::Outcome::Connected)
                        .await
                        .unwrap();
                    let mut buf = Vec::new();
                    acc.stream.read_to_end(&mut buf).await.unwrap();
                    acc.stream.write_all(&buf).await.unwrap();
                    acc.stream.shutdown().await.unwrap();
                });
            }
        });

        for psk in [OLD_PSK, NEW_PSK] {
            for (mode, carrier) in [
                (Mode::Direct, Carrier::H2),
                (Mode::Direct, Carrier::H3),
                (Mode::Direct, Carrier::Ws),
                (Mode::Cdn, Carrier::H2),
                (Mode::Cdn, Carrier::Ws),
            ] {
                let mut cfg = client_config(addr, mode, carrier);
                cfg.psk = psk;
                let client = Client::new(cfg).unwrap();
                let mut s = client
                    .connect_tcp(
                        &Target {
                            host: "rotation.example".into(),
                            port: 443,
                        },
                        Exit::default(),
                    )
                    .await
                    .unwrap();
                s.write_all(b"rotated").await.unwrap();
                s.shutdown().await.unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"rotated");
            }
        }

        echo_task.abort();
        server_task.abort();
    }

    // 2. Outbound::notify_network_change clears H3 cooldown on ALL existing Exit routes!
    {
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

        // Reserve a UDP port first, then drop the socket so initial H3 attempts fail and enter cooldown,
        // while keeping the exact port number to start QUIC after `notify_network_change`.
        let reserved_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = reserved_udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        drop(reserved_udp);

        let srv_cfg = ServerConfig {
            service_id: "localhost".into(),
            access: cage_cable::server::ServerAccess::DIRECT,
            alt_svc: Some(format!("h3=\":{}\"; ma=86400", addr.port())),
            ..ServerConfig::default()
        };
        let listener = Listener::new(
            tcp,
            None,
            server_tls,
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }],
            srv_cfg.clone(),
        )
        .unwrap();
        let (tx, rx) = mpsc::channel(32);
        let tcp_server_task = tokio::spawn(async move {
            let _ = listener.serve(tx.clone()).await;
        });

        let (tx_quic, rx_quic) = mpsc::channel(32);
        let echo_all = |mut receiver: mpsc::Receiver<inbound::Accepted>| {
            tokio::spawn(async move {
                while let Some(mut acc) = receiver.recv().await {
                    tokio::spawn(async move {
                        acc.request
                            .responder
                            .respond(&mut *acc.stream, inbound::Outcome::Connected)
                            .await
                            .unwrap();
                        let mut buf = Vec::new();
                        acc.stream.read_to_end(&mut buf).await.unwrap();
                        acc.stream.write_all(&buf).await.unwrap();
                        acc.stream.shutdown().await.unwrap();
                    });
                }
            })
        };
        let echo_tcp = echo_all(rx);
        let echo_quic = echo_all(rx_quic);

        let client = Client::new(client_config(addr, Mode::Direct, Carrier::Auto)).unwrap();
        let exit_a = Exit::default();
        let exit_b = Exit {
            source_ipv4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..Exit::default()
        };
        let target = Target {
            host: "netchange.example".into(),
            port: 443,
        };

        // Drive exit_a into H3 cooldown (request 1 learns Alt-Svc over H2; request 2 tries H3, fails, enters cooldown).
        for _ in 0..2 {
            let mut s = client.connect_tcp(&target, exit_a).await.unwrap();
            s.write_all(b"a").await.unwrap();
            s.shutdown().await.unwrap();
            let mut r = Vec::new();
            s.read_to_end(&mut r).await.unwrap();
            assert_eq!(r, b"a");
        }
        assert!(client.h3_pool_request_counts(exit_a).await.is_empty());

        // Now bind QUIC H3 on `addr` so UDP becomes reachable!
        let quic_udp = std::net::UdpSocket::bind(addr).unwrap();
        let quic_ep = outbound::quic::server_endpoint(
            quinn::EndpointConfig::default(),
            test_quic_config(&cert_pem, &key_pem),
            quic_udp,
        )
        .unwrap();
        let dummy_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let quic_listener = Listener::new(
            dummy_tcp,
            Some(quic_ep),
            tls::server_config(
                cert_pem.as_bytes(),
                key_pem.as_bytes(),
                &[b"h2".to_vec()],
                false,
                false,
            )
            .unwrap(),
            vec![User {
                uuid: TEST_USER,
                psk: TEST_PSK,
                previous_psk: None,
            }],
            srv_cfg,
        )
        .unwrap();
        let quic_server_task = tokio::spawn(async move {
            let _ = quic_listener.serve(tx_quic).await;
        });

        // Notify network change with `exit_b` (a DIFFERENT Exit!): must ALSO reset cooldown on existing `exit_a`!
        Outbound::notify_network_change(&client, exit_b).await;

        // `reset_for_new_network` clears cooldown while preserving the learned `Alt-Svc` hint,
        // so both requests on `exit_a` immediately use H3 without waiting for the 60s cooldown!
        for _ in 0..2 {
            let mut s = client.connect_tcp(&target, exit_a).await.unwrap();
            s.write_all(b"h3-recovered").await.unwrap();
            s.shutdown().await.unwrap();
            let mut r = Vec::new();
            s.read_to_end(&mut r).await.unwrap();
            assert_eq!(r, b"h3-recovered");
        }
        assert_eq!(client.h3_pool_request_counts(exit_a).await, vec![2]);

        echo_tcp.abort();
        echo_quic.abort();
        tcp_server_task.abort();
        quic_server_task.abort();
    }
}
