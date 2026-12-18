use probe::{
    ClientConfig, Options, PathDirection, Server, ServerConfig, Settings, TcpTermination, run,
    run_with_options,
};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, pki_types::ServerName},
};

async fn fixture() -> (ClientConfig, tokio::task::JoinHandle<std::io::Result<()>>) {
    fixture_at("127.0.0.1:0").await
}

async fn fixture_at(listen: &str) -> (ClientConfig, tokio::task::JoinHandle<std::io::Result<()>>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pem = cert.cert.pem().into_bytes();
    let token = "a".repeat(64);
    let server = Server::bind(ServerConfig {
        listen: listen.parse().unwrap(),
        token: token.clone(),
        certificate_pem: pem.clone(),
        key_pem: cert.signing_key.serialize_pem().into_bytes(),
        max_connections: 16,
    })
    .await
    .unwrap();
    let address = server.local_addr().unwrap();
    let task = tokio::spawn(server.run());
    let config = ClientConfig {
        endpoint: outbound::Target {
            host: address.ip().to_string(),
            port: address.port(),
        },
        server_name: "localhost".into(),
        certificate_pem: pem,
        token,
        outbound: Arc::new(outbound::Direct),
        exit: outbound::Exit::default(),
        path: "direct".into(),
        settings: Settings {
            seconds: 1,
            streams: 2,
            bytes_per_phase: 8 * 1024 * 1024,
            latency_samples: 2,
            udp_packets: 4,
            udp_interval_ms: 10,
        },
    };
    (config, task)
}

struct SmallUpload;
struct SmallUploadDatagrams(Box<dyn outbound::Datagrams>);

impl outbound::Outbound for SmallUpload {
    fn connect_tcp<'a>(
        &'a self,
        target: &'a outbound::Target,
        exit: outbound::Exit,
    ) -> outbound::Connecting<'a> {
        outbound::Direct.connect_tcp(target, exit)
    }

    fn udp_session(&self, exit: outbound::Exit) -> outbound::UdpConnecting<'_> {
        Box::pin(async move {
            Ok(Box::new(SmallUploadDatagrams(
                outbound::Direct.udp_session(exit).await?,
            )) as Box<dyn outbound::Datagrams>)
        })
    }
}

impl outbound::Datagrams for SmallUploadDatagrams {
    fn send_to<'a>(
        &'a self,
        target: &'a outbound::Target,
        packet: &'a [u8],
    ) -> outbound::Io<'a, ()> {
        Box::pin(async move {
            if packet.len() > 1200 {
                return Ok(());
            }
            self.0.send_to(target, packet).await
        })
    }

    fn recv_from(&self) -> outbound::Io<'_, (outbound::Target, Vec<u8>)> {
        self.0.recv_from()
    }
}

#[tokio::test]
async fn advanced_udp_stages_isolate_packet_sizes_and_directions() {
    let (mut config, server) = fixture().await;
    config.settings.streams = 1;
    config.settings.bytes_per_phase = 64 * 1024;
    config.outbound = Arc::new(SmallUpload);
    let options = Options {
        udp_rates_mbps: vec![1],
        udp_sizes: vec![1472, 128],
        steady_tcp: true,
        vantage: Some("loopback".into()),
        period: Some("test".into()),
        ..Options::default()
    };
    let report = run_with_options(config, options, |_| {}).await.unwrap();
    server.abort();
    assert!(!report.has_errors(), "{report:?}");
    let diagnostics = report.diagnostics.unwrap();
    assert_eq!(diagnostics.vantage.as_deref(), Some("loopback"));
    assert_eq!(diagnostics.period.as_deref(), Some("test"));
    let rate = &diagnostics.udp_rates[0];
    assert_eq!(rate.packet_bytes, 1200);
    for direction in [&rate.upload, &rate.download] {
        assert!(direction.sent >= 100);
        assert_eq!(direction.packets.as_ref().unwrap().received, direction.sent);
        assert!(direction.send_mbps.unwrap() > 0.0);
        assert!(direction.interarrival_p95_ms.is_some());
    }
    let large = &diagnostics.udp_sizes[0];
    assert_eq!(large.packet_bytes, 1472);
    assert_eq!(large.upload.packets.as_ref().unwrap().received, 0);
    assert_eq!(large.upload.longest_loss_run, Some(5));
    assert_eq!(large.download.packets.as_ref().unwrap().received, 5);
    let small = &diagnostics.udp_sizes[1];
    assert_eq!(small.packet_bytes, 128);
    assert_eq!(small.upload.packets.as_ref().unwrap().received, 5);
    assert_eq!(small.download.packets.as_ref().unwrap().received, 5);
    for phase in report.bandwidth {
        let profile = phase.tcp_profile.unwrap();
        assert!(matches!(profile.termination, TcpTermination::Bytes));
        assert_eq!(profile.steady_mbps, None);
    }
}

#[tokio::test]
#[ignore = "requires permission to create native ICMP sockets and IPv4/IPv6 loopback"]
async fn native_bidirectional_mtr_and_mtu_on_loopback() {
    for listen in ["127.0.0.1:0", "[::1]:0"] {
        let (mut config, server) = fixture_at(listen).await;
        config.settings.streams = 1;
        config.settings.bytes_per_phase = 64 * 1024;
        let ip = config.endpoint.host.parse().unwrap();
        let options = Options {
            mtr_rounds: Some(2),
            path_mtu: true,
            udp_sizes: vec![128],
            ..Options::default()
        };
        let report = run_with_options(config, options, |_| {}).await.unwrap();
        server.abort();
        assert!(!report.has_errors(), "{report:?}");
        let diagnostics = report.diagnostics.unwrap();
        assert!(matches!(
            diagnostics.routes[0].direction,
            PathDirection::Forward
        ));
        assert!(matches!(
            diagnostics.routes[1].direction,
            PathDirection::Reverse
        ));
        for route in diagnostics.routes {
            assert_eq!(route.target, Some(ip));
            assert_eq!(route.stop_reasons, ["Reached", "Reached"]);
            assert_eq!(route.hops[0].latency.succeeded, 2);
        }
        assert_eq!(diagnostics.path_mtu.len(), 2);
        for mtu in diagnostics.path_mtu {
            assert_eq!(mtu.target, Some(ip));
            assert_eq!(mtu.mtu, Some(1500));
        }
    }
}
#[tokio::test]
async fn real_tls_tcp_udp_probe_has_receiver_counts_and_bounded_transfers() {
    let (config, server) = fixture().await;
    let report = run(config, |_| {}).await.unwrap();
    server.abort();
    assert_eq!(report.connect.succeeded, 2);
    assert_eq!(report.idle_latency.succeeded, 2);
    let udp = report.udp.as_ref().unwrap();
    assert_eq!(
        (
            udp.upload.sent,
            udp.upload.received,
            udp.download.sent,
            udp.download.received
        ),
        (4, 4, 4, 4)
    );
    assert_eq!(udp.echo_rtt.succeeded, 4);
    assert_eq!(report.bandwidth.len(), 4);
    for phase in &report.bandwidth {
        assert!(phase.errors.is_empty(), "{:?}", phase.errors);
        assert_eq!(phase.transfer.bytes, 8 * 1024 * 1024);
        assert!(phase.transfer.byte_limit_reached);
        assert!(phase.transfer.mbps > 0.0);
        assert_eq!(phase.stream_transfers.len(), phase.streams as usize);
        assert!(phase.loaded_latency.succeeded > 0);
    }
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["schemaVersion"], 1);
    assert_eq!(json["path"], "direct");
    assert_eq!(json["settings"]["streams"], 2);
    assert_eq!(json["settings"]["bytesPerPhase"], 8 * 1024 * 1024);
    assert_eq!(json["settings"]["latencySamples"], 2);
    assert_eq!(json["settings"]["udpPackets"], 4);
    assert_eq!(json["settings"]["udpIntervalMs"], 10);
    for key in [
        "schemaVersion",
        "startedAtUnixMs",
        "endpoint",
        "observedPeer",
        "path",
        "elapsedMs",
        "settings",
        "connect",
        "idleLatency",
        "udp",
        "bandwidth",
        "errors",
    ] {
        assert!(json.get(key).is_some(), "missing Report field {key}");
    }
    for key in ["upload", "download", "echoRtt"] {
        assert!(
            json["udp"].get(key).is_some(),
            "missing UdpReport field {key}"
        );
    }
    for key in ["sent", "received", "lossPercent", "duplicates", "reordered"] {
        assert!(
            json["udp"]["upload"].get(key).is_some(),
            "missing PacketStats field {key}"
        );
    }
    for key in [
        "elapsedMs",
        "direction",
        "streams",
        "transfer",
        "streamTransfers",
        "loadedLatency",
        "p95IncreaseMs",
        "errors",
    ] {
        assert!(
            json["bandwidth"][0].get(key).is_some(),
            "missing BandwidthReport field {key}"
        );
    }
    for key in [
        "bytes",
        "durationMs",
        "mbps",
        "samples",
        "pauses",
        "longestPauseMs",
        "byteLimitReached",
        "error",
    ] {
        assert!(
            json["bandwidth"][0]["transfer"].get(key).is_some(),
            "missing Transfer field {key}"
        );
    }
}
#[tokio::test]
async fn rejects_wrong_token_certificate_and_unbounded_settings() {
    let (config, server) = fixture().await;
    let mut wrong = config.clone();
    wrong.token = "b".repeat(64);
    assert!(run(wrong, |_| {}).await.unwrap_err().contains("authentication"));
    let mut wrong = config.clone();
    wrong.server_name = "other.example".into();
    assert!(run(wrong, |_| {}).await.is_err());
    let mut wrong = config;
    wrong.settings.bytes_per_phase = u64::MAX;
    assert!(run(wrong, |_| {}).await.unwrap_err().contains("parameters"));
    server.abort();
}

struct Lossy;
struct LossyDatagrams {
    inner: Box<dyn outbound::Datagrams>,
    sent: AtomicU32,
    received: AtomicU32,
}
impl outbound::Outbound for Lossy {
    fn connect_tcp<'a>(
        &'a self,
        target: &'a outbound::Target,
        exit: outbound::Exit,
    ) -> outbound::Connecting<'a> {
        outbound::Direct.connect_tcp(target, exit)
    }
    fn udp_session<'a>(&'a self, exit: outbound::Exit) -> outbound::UdpConnecting<'a> {
        Box::pin(async move {
            Ok(Box::new(LossyDatagrams {
                inner: outbound::Direct.udp_session(exit).await?,
                sent: AtomicU32::new(0),
                received: AtomicU32::new(0),
            }) as Box<dyn outbound::Datagrams>)
        })
    }
}
impl outbound::Datagrams for LossyDatagrams {
    fn send_to<'a>(
        &'a self,
        target: &'a outbound::Target,
        payload: &'a [u8],
    ) -> outbound::Io<'a, ()> {
        Box::pin(async move {
            assert_eq!(payload.len(), 1200);
            assert!(!payload.starts_with(b"CGPR"));
            assert!(!payload.starts_with(b"CGLA"));
            assert!(!payload.starts_with(b"CAGE"));
            assert!(payload.iter().filter(|&&b| b == 0).count() < 32);
            let idx = self.sent.fetch_add(1, Ordering::Relaxed);
            if idx % 2 == 1 {
                return Ok(());
            }
            self.inner.send_to(target, payload).await
        })
    }
    fn recv_from(&self) -> outbound::Io<'_, (outbound::Target, Vec<u8>)> {
        Box::pin(async move {
            loop {
                let (target, payload) = self.inner.recv_from().await?;
                assert_eq!(payload.len(), 1200);
                assert!(!payload.starts_with(b"CGPR"));
                assert!(!payload.starts_with(b"CGLA"));
                assert!(!payload.starts_with(b"CAGE"));
                let idx = self.received.fetch_add(1, Ordering::Relaxed);
                // First 2 packets are uplink echo replies (kept); next 4 packets are downlink train (drop half).
                if idx >= 2 && idx % 2 == 1 {
                    continue;
                }
                return Ok((target, payload));
            }
        })
    }
}
#[tokio::test]
async fn upstream_and_downstream_loss_are_measured_independently() {
    let (mut config, server) = fixture().await;
    config.outbound = Arc::new(Lossy);
    let report = run(config, |_| {}).await.unwrap();
    server.abort();
    let udp = report.udp.unwrap();
    assert_eq!(
        (
            udp.upload.sent,
            udp.upload.received,
            udp.upload.loss_percent
        ),
        (4, 2, 50.0)
    );
    assert_eq!(
        (
            udp.download.sent,
            udp.download.received,
            udp.download.loss_percent
        ),
        (4, 2, 50.0)
    );
    assert_eq!(udp.echo_rtt.succeeded, 2);
}

struct Buffered;
impl outbound::Outbound for Buffered {
    fn connect_tcp<'a>(
        &'a self,
        target: &'a outbound::Target,
        exit: outbound::Exit,
    ) -> outbound::Connecting<'a> {
        Box::pin(async move {
            let stream = outbound::Direct.connect_tcp(target, exit).await?;
            Ok(Box::new(tokio::io::BufStream::new(stream)) as outbound::BoxStream)
        })
    }
    fn udp_session<'a>(&'a self, exit: outbound::Exit) -> outbound::UdpConnecting<'a> {
        outbound::Direct.udp_session(exit)
    }
}
#[tokio::test]
async fn explicit_start_is_flushed_through_buffered_proxy_transport() {
    let (mut config, server) = fixture().await;
    config.outbound = Arc::new(Buffered);
    let report = run(config, |_| {}).await.unwrap();
    server.abort();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    for phase in report.bandwidth {
        assert!(phase.errors.is_empty(), "{:?}", phase.errors);
        assert_eq!(phase.transfer.bytes, 8 * 1024 * 1024);
    }
}

#[tokio::test]
async fn active_probers_get_http_404_or_silent_close_and_udp_stays_silent() {
    let (config, server) = fixture().await;
    let addr = format!("{}:{}", config.endpoint.host, config.endpoint.port);

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(&config.certificate_pem)) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(tls::default_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    // 1. Plain browser/curl-style HTTPS probes negotiate standard http/1.1 and receive a standard 404 without exposing the probe protocol.
    for (req, expected_body) in [
        (
            b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
            "Not Found",
        ),
        (b"GET / HTTP/1.1\r\n\r\n".as_slice(), "Not Found"),
        (b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(), ""),
    ] {
        let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        tls.write_all(req).await.unwrap();
        tls.flush().await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tls.read_to_end(&mut response),
        )
        .await
        .expect("HTTP fallback must reply promptly even for <32B requests")
        .unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "got {text:?}"
        );
        assert!(!text.contains("version") && !text.contains("authentication"));
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(headers.lines().any(|line| line == "Content-Length: 9"));
        assert_eq!(body, expected_body);
    }

    // 2. Probe connections with an invalid auth tag or garbage bytes are silently closed (0 bytes returned).
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(&[0xde; 64]).await.unwrap();
    tls.flush().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tls.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        response.is_empty(),
        "unexpected bytes on invalid auth: {response:?}"
    );

    // 3. Unauthenticated UDP probe packets (including legacy plaintext magic) are silently dropped with no reply.
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut legacy = vec![0u8; 1200];
    legacy[..4].copy_from_slice(b"CGPR");
    legacy[4] = 1;
    sock.send_to(&legacy, &addr).await.unwrap();
    let mut reply = [0u8; 1500];
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(150),
            sock.recv_from(&mut reply)
        )
        .await
        .is_err(),
        "unauthenticated UDP probe must not trigger any reply"
    );

    server.abort();
}
