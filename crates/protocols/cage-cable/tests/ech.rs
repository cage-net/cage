#![cfg(feature = "ech")]
//! End-to-end Cage Cable ECH integration tests covering H2, H3, and WSS handshakes,
//! stale-config retry, Direct exporter authentication, enforcing ECH when `auto` falls
//! back from H3 to H2, and failure behavior when the server rejects ECH.

use cage_cable::auth::Mode;
use cage_cable::server::{Listener, ServerConfig, User};
use cage_cable::{Carrier, Client, Config};
use inbound::Listener as _;
use outbound::{Exit, Outbound, Target};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const TEST_USER: [u8; 16] = [0x11; 16];
const TEST_PSK: [u8; 32] = [0x42; 32];
const PUBLIC_NAME: &str = "public.cable.test";
const INNER_NAME: &str = "inner.cable.test";

struct EchFixture {
    server_ech: transport::ech::ServerConfig,
    inner_cert_pem: String,
    inner_key_pem: String,
    active_list: String,
    stale_list: String,
}

impl EchFixture {
    fn new(tag: &str) -> Self {
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("Cage Cable ECH Test CA {tag}"));
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        transport::ech::register_test_root_der(ca.der());
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let sign = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec![name.into()])
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap();
            (cert.pem(), key.serialize_pem())
        };
        let (public_pem, public_key) = sign(PUBLIC_NAME);
        let (inner_cert_pem, inner_key_pem) = sign(INNER_NAME);

        let old_secret = [0x61; 32];
        let new_secret = [0x72; 32];
        let old_cfg = transport::ech::marshal_test_config(1, &old_secret, PUBLIC_NAME, INNER_NAME.len());
        let new_cfg = transport::ech::marshal_test_config(2, &new_secret, PUBLIC_NAME, INNER_NAME.len());

        let server_ech = transport::ech::ServerConfig::new(
            &[transport::ech::ServerKey {
                config: &new_cfg,
                private_key: &new_secret,
                retry: true,
            }],
            transport::ech::Certificate::from_pem(public_pem.as_bytes(), public_key.as_bytes())
                .unwrap(),
            transport::ech::ServerCertificate::Static(
                transport::ech::Certificate::from_pem(
                    inner_cert_pem.as_bytes(),
                    inner_key_pem.as_bytes(),
                )
                .unwrap(),
            ),
        )
        .unwrap();

        Self {
            server_ech,
            inner_cert_pem,
            inner_key_pem,
            active_list: transport::ech::encode_test_config_list(&new_cfg),
            stale_list: transport::ech::encode_test_config_list(&old_cfg),
        }
    }
}

async fn spawn_ech_cable_server(
    fixture: &EchFixture,
    enable_quic: bool,
) -> (
    SocketAddr,
    mpsc::Receiver<inbound::Accepted>,
    tokio::task::JoinHandle<()>,
) {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let endpoint = if enable_quic {
        let quic_crypto = transport::quic_fingerprint::ServerConfig::with_ech(
            &fixture.server_ech,
            &[b"h3".to_vec()],
        )
        .unwrap();
        let mut quic_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut tcfg = quinn::TransportConfig::default();
        tcfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        tcfg.datagram_send_buffer_size(2 * 1024 * 1024);
        quic_config.transport_config(Arc::new(tcfg));
        Some(
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(quic_config),
                udp,
                Arc::new(quinn::TokioRuntime),
            )
            .unwrap(),
        )
    } else {
        drop(udp);
        None
    };

    let tcp = TcpListener::bind(addr).await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let cfg = ServerConfig {
        service_id: INNER_NAME.into(),
        access: Mode::Direct.into(),
        alt_svc: Some(format!("h3=\":{}\"; ma=86400", addr.port())),
        ..ServerConfig::default()
    };
    let listener = Listener::new_ech(
        tcp,
        endpoint,
        &fixture.server_ech,
        vec![User {
            uuid: TEST_USER,
            psk: TEST_PSK,
            previous_psk: None,
        }],
        cfg,
    )
    .unwrap();
    let (tx, rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });
    (addr, rx, task)
}

async fn spawn_echo_target() -> (Target, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (
        Target {
            host: addr.ip().to_string(),
            port: addr.port(),
        },
        task,
    )
}

fn spawn_relay(mut rx: mpsc::Receiver<inbound::Accepted>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                let target = accepted.request.target.clone();
                let Ok(mut upstream) =
                    tokio::net::TcpStream::connect((target.host.as_str(), target.port)).await
                else {
                    let _ = accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Failed)
                        .await;
                    return;
                };
                if accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut *accepted.stream, &mut upstream).await;
            });
        }
    })
}

fn client_config(addr: SocketAddr, carrier: Carrier, ech_list: String) -> Config {
    let mut cfg = Config::new(
        Target {
            host: addr.ip().to_string(),
            port: addr.port(),
        },
        TEST_USER,
        TEST_PSK,
    );
    cfg.service_id = INNER_NAME.into();
    cfg.server_name = Some(INNER_NAME.into());
    cfg.carrier = carrier;
    cfg.ech_config_list = Some(ech_list);
    cfg
}

#[tokio::test]
async fn cable_ech_h2_h3_wss_handshake_retry_and_direct_auth() {
    let fixture = EchFixture::new("carriers");
    let (addr, rx, server_task) = spawn_ech_cable_server(&fixture, true).await;
    let relay_task = spawn_relay(rx);
    let (echo_target, echo_task) = spawn_echo_target().await;

    for carrier in [Carrier::H2, Carrier::H3, Carrier::Ws] {
        for (label, ech_list) in [
            ("active", fixture.active_list.clone()),
            ("stale-retry", fixture.stale_list.clone()),
        ] {
            let client = Client::new(client_config(addr, carrier, ech_list)).unwrap();
            let mut stream = tokio::time::timeout(
                Duration::from_secs(5),
                client.connect_tcp(&echo_target, Exit::default()),
            )
            .await
            .unwrap_or_else(|_| panic!("{carrier:?}/{label}: timed out"))
            .unwrap_or_else(|err| panic!("{carrier:?}/{label}: connect failed: {err}"));

            let payload = format!("cable-ech-{carrier:?}-{label}");
            stream.write_all(payload.as_bytes()).await.unwrap();
            let mut reply = vec![0u8; payload.len()];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, payload.as_bytes(), "{carrier:?}/{label}");
            let _ = stream.shutdown().await;
        }
    }

    server_task.abort();
    relay_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn cable_ech_rejects_server_without_ech_acceptance() {
    let fixture = EchFixture::new("reject-no-ech");
    let server_tls = tls::server_config(
        fixture.inner_cert_pem.as_bytes(),
        fixture.inner_key_pem.as_bytes(),
        &[b"h2".to_vec(), b"http/1.1".to_vec()],
        false,
        false,
    )
    .unwrap();
    let quic_tls = tls::server_config(
        fixture.inner_cert_pem.as_bytes(),
        fixture.inner_key_pem.as_bytes(),
        &[b"h3".to_vec()],
        true,
        false,
    )
    .unwrap();
    let quic_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(quic_tls)).unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quinn::ServerConfig::with_crypto(Arc::new(quic_crypto))),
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
            psk: TEST_PSK,
            previous_psk: None,
        }],
        ServerConfig {
            service_id: INNER_NAME.into(),
            access: Mode::Direct.into(),
            ..ServerConfig::default()
        },
    )
    .unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let server_task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });
    let (echo_target, echo_task) = spawn_echo_target().await;

    for carrier in [Carrier::H2, Carrier::H3, Carrier::Ws] {
        let client = Client::new(client_config(addr, carrier, fixture.active_list.clone())).unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect_tcp(&echo_target, Exit::default()),
        )
        .await
        .unwrap();
        assert!(
            res.is_err(),
            "{carrier:?} must reject a server that does not accept ECH"
        );
    }

    server_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn cable_auto_keeps_ech_when_falling_back_from_h3_to_h2() {
    let fixture = EchFixture::new("auto-fallback");
    // Server has TCP+ECH with Alt-Svc advertising H3, but UDP/QUIC is not listening,
    // so after the first H2 request learns Alt-Svc, the second request attempts H3,
    // fails transport, and falls back to H2 — which MUST still enforce ECH!
    let (addr, rx, server_task) = spawn_ech_cable_server(&fixture, false).await;
    let relay_task = spawn_relay(rx);
    let (echo_target, echo_task) = spawn_echo_target().await;

    let client = Client::new(client_config(
        addr,
        Carrier::Auto,
        fixture.stale_list.clone(),
    ))
    .unwrap();

    for idx in 0..2 {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            client.connect_tcp(&echo_target, Exit::default()),
        )
        .await
        .unwrap()
        .unwrap_or_else(|err| panic!("request {idx} failed: {err}"));
        let msg = format!("auto-ech-fallback-{idx}");
        stream.write_all(msg.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, msg.as_bytes());
        let _ = stream.shutdown().await;
    }

    // Confirm H3 pool remained empty while H2 with ECH handled the fallback request.
    assert!(client.h3_pool_request_counts(Exit::default()).await.is_empty());

    server_task.abort();
    relay_task.abort();
    echo_task.abort();
}
