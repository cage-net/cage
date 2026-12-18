//! Real QUIC session resumption: blocks the server from processing the next handshake to verify payload is written early.
use super::*;
use outbound::Outbound;
use std::sync::atomic::AtomicBool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

const UUID: [u8; 16] = [7; 16];
const PASSWORD: &str = "test password";

struct Server {
    endpoint: Endpoint,
    tls: rustls::ServerConfig,
    gate: Arc<Semaphore>,
    refuse: Arc<AtomicBool>,
}

fn server_config(tls: rustls::ServerConfig) -> quinn::ServerConfig {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    quinn::ServerConfig::with_crypto(Arc::new(crypto))
}

async fn server() -> Server {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = u32::MAX;
    let endpoint =
        Endpoint::server(server_config(tls.clone()), "127.0.0.1:0".parse().unwrap()).unwrap();
    let gate = Arc::new(Semaphore::new(1));
    let refuse = Arc::new(AtomicBool::new(false));
    let refuse_incoming = refuse.clone();
    let listener = endpoint.clone();
    let permits = gate.clone();
    tokio::spawn(async move {
        while let Some(incoming) = listener.accept().await {
            permits.acquire().await.unwrap().forget();
            if refuse_incoming.load(Ordering::SeqCst) {
                incoming.refuse();
                continue;
            }
            let connection = incoming.await.unwrap();
            tokio::spawn(serve(connection));
        }
    });
    Server {
        endpoint,
        tls,
        gate,
        refuse,
    }
}

async fn serve(connection: quinn::Connection) {
    let (authenticated, ready) = watch::channel(false);
    let uni = connection.clone();
    let uni_ready = ready.clone();
    tokio::spawn(async move {
        while let Ok(mut stream) = uni.accept_uni().await {
            let mut kind = [0u8; 2];
            if stream.read_exact(&mut kind).await.is_err() {
                continue;
            }
            if kind == [5, 0] {
                let mut auth = [0u8; 48];
                stream.read_exact(&mut auth).await.unwrap();
                let mut token = [0u8; 32];
                uni.export_keying_material(&mut token, &UUID, PASSWORD.as_bytes())
                    .unwrap();
                assert_eq!(&auth[..16], &UUID);
                assert_eq!(&auth[16..], &token);
                authenticated.send(true).unwrap();
            } else if kind == [5, 2] {
                let mut ready = uni_ready.clone();
                let conn = uni.clone();
                tokio::spawn(async move {
                    let mut data = kind.to_vec();
                    data.extend(stream.read_to_end(128 * 1024).await.unwrap());
                    ready.wait_for(|ok| *ok).await.unwrap();
                    let mut reply = conn.open_uni().await.unwrap();
                    reply.write_all(&data).await.unwrap();
                    let _ = reply.finish();
                });
            }
        }
    });
    let datagrams = connection.clone();
    let mut udp_ready = ready.clone();
    tokio::spawn(async move {
        // Includes datagrams queued during the handshake; process them once authentication completes.
        udp_ready.wait_for(|ok| *ok).await.unwrap();
        while let Ok(data) = datagrams.read_datagram().await {
            if data[..2] == [5, 2] {
                let _ = datagrams.send_datagram(data);
            }
        }
    });
    while let Ok((send, recv)) = connection.accept_bi().await {
        let mut ready = ready.clone();
        tokio::spawn(async move {
            let mut stream: BoxStream = Box::new(tokio::io::join(recv, send));
            // Test target is always IPv4, so the Connect command header is 9 bytes.
            let mut command = [0u8; 9];
            if stream.read_exact(&mut command).await.is_err() { return; }
            assert_eq!(&command[..3], &[5, 1, 1]);
            ready.wait_for(|ok| *ok).await.unwrap();
            let (mut read, mut write) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut read, &mut write).await;
            let _ = write.shutdown().await;
        });
    }
}

async fn warm(server: &Server, mode: UdpMode, enabled: bool) -> Tuic {
    let mut config = Config::new(
        Target {
            host: "127.0.0.1".into(),
            port: server.endpoint.local_addr().unwrap().port(),
        },
        UUID,
        PASSWORD.into(),
    );
    config.dedicated_drivers = true;
    config.server_name = Some("localhost".into());
    config.skip_cert_verify = true;
    if cfg!(feature = "tls-fingerprint") {
        config.client_fingerprint = Some("chrome".into());
        config.quic_version = Some(outbound::QuicVersion::V2);
    }
    config.zero_rtt = enabled;
    config.udp_mode = mode;
    // Reconnection must open a fresh connection to verify session resumption; do not keep a spare connection.
    config.pool.spare = 0;
    let client = Tuic::new(config).unwrap();
    let connected = client
        .connect_tcp_with_info(&target(), Exit::default())
        .await
        .unwrap();
    assert!(!connected.info.reused());
    assert!(!connected.info.zero_rtt());
    let live = client.live(Exit::default()).await.unwrap();
    assert!(live.ready.borrow().is_some(), "initial connection must complete a normal handshake");
    let mut stream = connected.io;
    stream.write_all(b"ticket").await.unwrap();
    let mut reply = [0; 6];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ticket");
    // Reading a 1-RTT reply ensures the server's session ticket has been received.
    live.connection.close(0u32.into(), b"reconnect");
    client
}

fn target() -> Target {
    Target {
        host: "127.0.0.1".into(),
        port: 8080,
    }
}

fn reject_early(server: &Server) {
    let mut tls = server.tls.clone();
    tls.max_early_data_size = 0;
    server.endpoint.set_server_config(Some(server_config(tls)));
}

async fn tcp_case(reject: bool) {
    let server = server().await;
    let client = warm(&server, UdpMode::Native, true).await;
    if reject {
        reject_early(&server);
    }
    let first = client
        .connect_tcp_with_info(&target(), Exit::default())
        .await
        .unwrap();
    assert!(!first.info.reused(), "resumed session establishes a new upstream connection");
    assert!(!first.info.zero_rtt(), "must not report 0-RTT before confirmation");
    let second = client
        .connect_tcp_with_info(&target(), Exit::default())
        .await
        .unwrap();
    assert!(second.info.reused());
    let live = client.live(Exit::default()).await.unwrap();
    assert!(live.ready.borrow().is_none());
    let mut stream = first.io;
    let mut second_stream = second.io;
    second_stream.write_all(b"shared early").await.unwrap();
    // Exceeds early-data buffer limit to test backpressure, fallback replay, and half-close.
    let data: Vec<u8> = (0..128 * 1024).map(|n| (n % 251) as u8).collect();
    stream.write_all(&data[..1024]).await.unwrap();
    assert!(
        live.ready.borrow().is_none(),
        "first chunk of application data must be written before handshake completes"
    );
    server.gate.add_permits(1);
    stream.write_all(&data[1024..]).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, data, "early data must not be lost or duplicated");
    assert_eq!(live.wait_ready().await.unwrap(), !reject);
    let mut second_reply = [0u8; 12];
    second_stream.read_exact(&mut second_reply).await.unwrap();
    assert_eq!(&second_reply, b"shared early");
    assert_eq!(first.info.zero_rtt(), !reject);
    assert_eq!(
        second.info.zero_rtt(),
        !reject,
        "a multiplexed stream joining early may show both flags"
    );
    let later = client
        .connect_tcp_with_info(&target(), Exit::default())
        .await
        .unwrap();
    assert!(later.info.reused());
    assert!(
        !later.info.zero_rtt(),
        "an ordinary reused connection must not inherit the upstream's 0-RTT flag"
    );
}

async fn udp_case(mode: UdpMode, reject: bool) {
    let server = server().await;
    let client = warm(&server, mode, true).await;
    if reject {
        reject_early(&server);
    }
    let first = client.udp_session_with_info(Exit::default()).await.unwrap();
    assert!(!first.info.reused());
    assert!(!first.info.zero_rtt());
    let second = client.udp_session_with_info(Exit::default()).await.unwrap();
    assert!(second.info.reused());
    let live = client.live(Exit::default()).await.unwrap();
    assert!(live.ready.borrow().is_none());
    let session = first.io;
    let destination = target();
    let data: Vec<u8> = (0..8192).map(|n| (n % 251) as u8).collect();
    let sending = session.send_to(&destination, &data);
    tokio::pin!(sending);
    // Early UDP under both modes is sent via unidirectional streams in the background; start sending before releasing the handshake.
    let finished = tokio::select! {
        result = &mut sending => { result.unwrap(); true },
        _ = tokio::time::sleep(Duration::from_millis(20)) => false,
    };
    assert!(live.ready.borrow().is_none());
    server.gate.add_permits(1);
    if !finished {
        sending.await.unwrap();
    }
    let (_, reply) = session.recv_from().await.unwrap();
    assert_eq!(reply, data);
    assert_eq!(live.wait_ready().await.unwrap(), !reject);
    assert_eq!(first.info.zero_rtt(), !reject);
    assert!(
        !second.info.zero_rtt(),
        "UDP session that sent no early data must not be marked 0-RTT"
    );
    second.io.send_to(&destination, b"ordinary").await.unwrap();
    assert_eq!(second.io.recv_from().await.unwrap().1, b"ordinary");
    assert!(!second.info.zero_rtt());

    assert!(
        tokio::time::timeout(Duration::from_millis(30), session.recv_from())
            .await
            .is_err(),
        "must not be forwarded twice"
    );
}

#[tokio::test]
async fn tcp_resumes_with_early_payload() {
    tokio::time::timeout(Duration::from_secs(5), tcp_case(false))
        .await
        .unwrap();
}
#[tokio::test]
async fn tcp_replays_rejected_early_payload() {
    tokio::time::timeout(Duration::from_secs(5), tcp_case(true))
        .await
        .unwrap();
}
#[tokio::test]
async fn udp_resumes_and_replays_both_modes() {
    for mode in [UdpMode::Native, UdpMode::Quic] {
        for reject in [false, true] {
            tokio::time::timeout(Duration::from_secs(5), udp_case(mode, reject))
                .await
                .unwrap();
        }
    }
}
#[tokio::test]
async fn disabled_zero_rtt_waits_for_handshake() {
    let server = server().await;
    let client = warm(&server, UdpMode::Native, false).await;
    let connecting = client.live(Exit::default());
    tokio::pin!(connecting);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut connecting)
            .await
            .is_err()
    );
    server.gate.add_permits(1);
    let live = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .unwrap()
        .unwrap();
    assert!(live.ready.borrow().is_some());
}

#[tokio::test]
async fn failed_early_handshake_returns_errors_without_panicking() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server = server().await;
        let client = warm(&server, UdpMode::Native, true).await;
        let mut stream = client
            .connect_tcp(&target(), Exit::default())
            .await
            .unwrap();
        stream.write_all(b"early").await.unwrap();
        server.refuse.store(true, Ordering::SeqCst);
        server.gate.add_permits(1);
        let mut reply = [0u8; 5];
        assert!(stream.read_exact(&mut reply).await.is_err());
        assert!(stream.write_all(b"later").await.is_err());
        assert!(stream.shutdown().await.is_err());
    })
    .await
    .unwrap();
}
