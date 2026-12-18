//! Cage Cable loopback performance benchmarks (run in Release mode):
//! `cargo test --release -p cage-cable --test perf_bench -- --ignored --nocapture --test-threads=1`
//! Filter baseline protocols by name substring via `CAGE_BENCH_FILTER`.

use cage_cable::auth::Mode;
use cage_cable::server::{
    Listener as CableListener, ServerAccess, ServerConfig, User as CableUser,
};
use cage_cable::{
    Carrier as CableCarrier, Client as CableClient, Config as CableConfig,
    Congestion as CableCongestion,
};
use inbound::Listener as _;
use outbound::{Exit, Outbound, Target};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const TEST_USER: [u8; 16] = [0x11; 16];
const TEST_PSK: [u8; 32] = [0x42; 32];
const BULK_MIB: usize = 64;
const BULK_BYTES: usize = BULK_MIB * 1024 * 1024;
const LATENCY_ITERS: usize = 30;

fn build_quic_server_config_with_cc(
    cert_pem: &str,
    key_pem: &str,
    cc: CableCongestion,
) -> quinn::ServerConfig {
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
    let mut transport = quinn::TransportConfig::default();
    match cc {
        CableCongestion::Cubic => transport
            .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default())),
        CableCongestion::Bbr => transport
            .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default())),
        CableCongestion::BbrQuiche => transport
            .congestion_controller_factory(Arc::new(quinn::congestion::QuicheBbrConfig::default())),
        CableCongestion::Bbr2 => transport.congestion_controller_factory(Arc::new(
            quinn::congestion::QuicheBbr2Config::default(),
        )),
        CableCongestion::NewReno => transport
            .congestion_controller_factory(Arc::new(quinn::congestion::NewRenoConfig::default())),
        CableCongestion::Taut => {
            transport.congestion_controller_factory(Arc::new(taut::TautConfig::default()))
        }
    };
    outbound::quic::apply_windows(&mut transport, outbound::QuicWindows::default());
    outbound::quic::apply_transmit(
        &mut transport,
        outbound::QuicTransmit {
            segments: Some(32),
            datagrams: Some(64),
            apple_batch: None,
            adaptive: false,
        },
    );
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    quic_config.transport_config(Arc::new(transport));
    quic_config
}

async fn spawn_cable_bench_server(
    mode: Mode,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    spawn_cable_bench_server_at(
        mode.into(),
        "127.0.0.1:0".parse().unwrap(),
        TEST_PSK,
        BULK_BYTES,
        false,
        CableCongestion::default(),
        None,
    )
    .await
}

async fn spawn_cable_bench_server_at(
    access: ServerAccess,
    bind: SocketAddr,
    psk: [u8; 32],
    bulk_bytes: usize,
    report_peer: bool,
    cc: CableCongestion,
    timed_bulk: Option<Duration>,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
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
    let quic_config = build_quic_server_config_with_cc(&cert_pem, &key_pem, cc);
    let udp = outbound::quic::server_udp_socket(bind).unwrap();
    let addr = udp.local_addr().unwrap();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quic_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let cfg = ServerConfig {
        service_id: "localhost".into(),
        access,
        ..ServerConfig::default()
    };
    let listener = CableListener::new(
        tcp,
        Some(endpoint),
        server_tls,
        vec![CableUser {
            uuid: TEST_USER,
            psk,
            previous_psk: None,
        }],
        cfg,
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let listen_task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });
    let worker_task = tokio::spawn(async move {
        let mut peers = std::collections::HashSet::new();
        while let Some(mut accepted) = rx.recv().await {
            if report_peer && peers.insert(accepted.peer.ip()) {
                println!("benchmark authenticated peer: {}", accepted.peer.ip());
            }
            tokio::spawn(async move {
                if let inbound::Kind::Datagrams(accept) = accepted.request.kind {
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
                    while let Ok((target, packet)) = ingress.recv_from().await {
                        if ingress.send_to(&target, &packet).await.is_err() {
                            break;
                        }
                    }
                    return;
                }
                let _ = accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await;
                if accepted.request.target.port == 8001 {
                    // One-way bulk download (server streams BULK_BYTES continuously)
                    let chunk = vec![0x5au8; 64 * 1024];
                    let mut remaining = bulk_bytes;
                    while remaining > 0 {
                        let n = remaining.min(chunk.len());
                        if accepted.stream.write_all(&chunk[..n]).await.is_err() {
                            break;
                        }
                        remaining -= n;
                    }
                    let _ = accepted.stream.shutdown().await;
                } else if accepted.request.target.port == 8011
                    && let Some(duration) = timed_bulk
                {
                    // Upload goodput is measured by the receiver, not by the client write queue.
                    let (bytes, micros) =
                        timed_receive(&mut accepted.stream, duration, bulk_bytes).await;
                    let _ = accepted.stream.write_all(&bytes.to_be_bytes()).await;
                    let _ = accepted.stream.write_all(&micros.to_be_bytes()).await;
                    let _ = accepted.stream.shutdown().await;
                } else if accepted.request.target.port == 8003 {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut remaining = bulk_bytes;
                    while remaining > 0 {
                        let n = remaining.min(buf.len());
                        if accepted.stream.read_exact(&mut buf[..n]).await.is_err() {
                            return;
                        }
                        remaining -= n;
                    }
                    let _ = accepted
                        .stream
                        .write_all(&(bulk_bytes as u64).to_be_bytes())
                        .await;
                    let _ = accepted.stream.shutdown().await;
                } else if accepted.request.target.port == 8002 {
                    let mut buf = [0u8; 4];
                    while accepted.stream.read_exact(&mut buf).await.is_ok() {
                        if accepted.stream.write_all(&buf).await.is_err() {
                            break;
                        }
                    }
                    let _ = accepted.stream.shutdown().await;
                } else {
                    // Small-packet echo for latency measurement
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = accepted.stream.read(&mut buf).await
                        && n > 0
                    {
                        let _ = accepted.stream.write_all(&buf[..n]).await;
                    }
                    let _ = accepted.stream.shutdown().await;
                }
            });
        }
    });
    (addr, listen_task, worker_task)
}

async fn spawn_vless_bench_server(
    transport: vless::Transport,
    vision: bool,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let alpn: Vec<Vec<u8>> = match transport {
        vless::Transport::Grpc { .. } => vec![b"h2".to_vec()],
        _ => vec![b"http/1.1".to_vec()],
    };
    let server_tls =
        tls::server_config(cert_pem.as_bytes(), key_pem.as_bytes(), &alpn, false, false).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = vless::server::Listener::new(
        tcp,
        [vless::server::User {
            uuid: TEST_USER,
            vision,
        }],
        Some(Arc::new(server_tls)),
        transport,
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let listen_task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });
    let worker_task = tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                let _ = accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await;
                if accepted.request.target.port == 8001 {
                    let chunk = vec![0x5au8; 64 * 1024];
                    let mut remaining = BULK_BYTES;
                    while remaining > 0 {
                        let n = remaining.min(chunk.len());
                        if accepted.stream.write_all(&chunk[..n]).await.is_err() {
                            break;
                        }
                        remaining -= n;
                    }
                    let _ = accepted.stream.shutdown().await;
                } else {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = accepted.stream.read(&mut buf).await
                        && n > 0
                    {
                        let _ = accepted.stream.write_all(&buf[..n]).await;
                    }
                    let _ = accepted.stream.shutdown().await;
                }
            });
        }
    });
    (addr, listen_task, worker_task)
}

async fn measure(name: &str, client: &dyn Outbound) {
    if std::env::var("CAGE_BENCH_FILTER").is_ok_and(|filter| !name.contains(&filter)) {
        return;
    }
    let echo_target = Target {
        host: "127.0.0.1".into(),
        port: 8000,
    };
    let bulk_target = Target {
        host: "127.0.0.1".into(),
        port: 8001,
    };

    // 1. Cold-connect TTFB
    let t0 = Instant::now();
    {
        let mut s = client
            .connect_tcp(&echo_target, Exit::default())
            .await
            .unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        let _ = s.shutdown().await;
    }
    let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 2. Warm/reused-connection TTFB (30 samples)
    let mut samples = Vec::with_capacity(LATENCY_ITERS);
    for _ in 0..LATENCY_ITERS {
        let ts = Instant::now();
        let mut s = client
            .connect_tcp(&echo_target, Exit::default())
            .await
            .unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        s.read_exact(&mut reply).await.unwrap();
        samples.push(ts.elapsed().as_secs_f64() * 1000.0);
        let _ = s.shutdown().await;
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = samples[samples.len() / 2];
    let p95 = samples[(samples.len() * 95) / 100];

    // 3. Single-stream 64 MiB download throughput
    let tb = Instant::now();
    let mut s = client
        .connect_tcp(&bulk_target, Exit::default())
        .await
        .unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    while total < BULK_BYTES {
        let n = s.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        total += n;
    }
    assert_eq!(total, BULK_BYTES);
    let elapsed = tb.elapsed();
    let mib_s = (BULK_MIB as f64) / elapsed.as_secs_f64();
    let gbps = mib_s * 1024.0 * 1024.0 * 8.0 / 1e9;

    println!(
        "{name:<24} | cold={cold_ms:6.2} ms | warm P50={p50:5.2} ms P95={p95:5.2} ms | {BULK_MIB}MiB={mib_s:7.1} MiB/s ({gbps:.2} Gbps)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn loopback_latency_and_throughput_benchmark() {
    println!(
        "\n=== Cage Cable vs VLESS Loopback Baseline ({BULK_MIB} MiB single-stream download + {LATENCY_ITERS} request latencies) ==="
    );

    // Warm up TLS/aws-lc-rs and the Tokio thread pool so one-time process initialization does not skew the first case.
    {
        let (addr, lt, wt) = spawn_cable_bench_server(Mode::Direct).await;
        let mut cfg = CableConfig::new(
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
        let client = CableClient::new(cfg).unwrap();
        let mut s = client
            .connect_tcp(
                &Target {
                    host: "127.0.0.1".into(),
                    port: 8000,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        s.write_all(b"warm").await.unwrap();
        let mut r = [0u8; 4];
        s.read_exact(&mut r).await.unwrap();
        let _ = s.shutdown().await;
        lt.abort();
        wt.abort();
    }

    // Cable Direct H2 & H3
    let (addr, lt, wt) = spawn_cable_bench_server(Mode::Direct).await;
    for (label, carrier) in [
        ("Cable Direct H2", CableCarrier::H2),
        ("Cable Direct H3", CableCarrier::H3),
    ] {
        let mut cfg = CableConfig::new(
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
        cfg.carrier = carrier;
        let client = CableClient::new(cfg).unwrap();
        measure(label, &client).await;
    }
    lt.abort();
    wt.abort();

    // Cable CDN H2 + Inner AEAD
    let (addr, lt, wt) = spawn_cable_bench_server(Mode::Cdn).await;
    {
        let mut cfg = CableConfig::new(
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
        cfg.mode = Mode::Cdn;
        cfg.carrier = CableCarrier::H2;
        let client = CableClient::new(cfg).unwrap();
        measure("Cable CDN H2 + AEAD", &client).await;
    }
    lt.abort();
    wt.abort();

    // VLESS TCP + TLS / Vision / gRPC + TLS baselines
    for (label, transport, flow, vision) in [
        ("VLESS TCP+TLS (ref)", vless::Transport::Tcp, None, false),
        (
            "VLESS Vision (ref)",
            vless::Transport::Tcp,
            Some(vless::VISION.to_owned()),
            true,
        ),
        (
            "VLESS gRPC+TLS (ref)",
            vless::Transport::Grpc {
                service_name: "tun".into(),
            },
            None,
            false,
        ),
    ] {
        let (addr, lt, wt) = spawn_vless_bench_server(transport.clone(), vision).await;
        let cfg = vless::Config {
            server: Target {
                host: "127.0.0.1".into(),
                port: addr.port(),
            },
            uuid: TEST_USER,
            flow,
            tls: Some(vless::Tls {
                server_name: Some("localhost".into()),
                skip_cert_verify: true,
                alpn: match transport {
                    vless::Transport::Grpc { .. } => vec!["h2".into()],
                    _ => vec!["http/1.1".into()],
                },
                ..vless::Tls::default()
            }),
            transport,
        };
        let client = vless::Vless::new(cfg).unwrap();
        measure(label, &client).await;
        lt.abort();
        wt.abort();
    }

    tokio::time::sleep(Duration::from_millis(20)).await;
}

fn cable_config(addr: SocketAddr, mode: Mode, carrier: CableCarrier) -> CableConfig {
    let mut cfg = CableConfig::new(
        Target {
            host: addr.ip().to_string(),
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

fn target(port: u16) -> Target {
    Target {
        host: "127.0.0.1".into(),
        port,
    }
}

fn percentiles(mut samples: Vec<f64>) -> String {
    samples.sort_by(f64::total_cmp);
    let quantile = |p: f64| samples[((samples.len() as f64 * p).ceil() as usize).max(1) - 1];
    format!(
        "p50={:.3} p95={:.3} p99={:.3}",
        quantile(0.50),
        quantile(0.95),
        quantile(0.99)
    )
}

async fn echo(client: &CableClient, exit: Exit) -> f64 {
    let start = Instant::now();
    let mut stream = client.connect_tcp(&target(8000), exit).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await.unwrap();
    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(&reply, b"ping");
    let _ = stream.shutdown().await;
    elapsed
}

#[derive(Clone, Copy)]
struct Workload {
    cold: usize,
    samples: usize,
    concurrency: usize,
    transfers: usize,
    bulk_mib: usize,
    exit: Exit,
    transfer_timeout: Duration,
}

async fn cable_extended(name: &str, config: CableConfig, workload: Workload) {
    let Workload {
        cold: cold_count,
        samples,
        concurrency,
        transfers,
        bulk_mib,
        exit,
        transfer_timeout,
    } = workload;
    let bulk_bytes = bulk_mib * 1024 * 1024;
    println!("{name}");
    let mut cold = Vec::new();
    for _ in 0..cold_count {
        let client = CableClient::new(config.clone()).unwrap();
        cold.push(echo(&client, exit).await);
    }
    println!("  cold ({cold_count}): {} ms", percentiles(cold));
    let client = CableClient::new(config).unwrap();
    echo(&client, exit).await;
    let mut warm = Vec::new();
    for _ in 0..samples {
        warm.push(echo(&client, exit).await);
    }
    println!("  warm stream ({samples}): {} ms", percentiles(warm));
    let mut stream = client.connect_tcp(&target(8002), exit).await.unwrap();
    let mut rtt = Vec::new();
    for _ in 0..samples {
        let start = Instant::now();
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        rtt.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(&reply, b"ping");
    }
    stream.shutdown().await.unwrap();
    drop(stream);
    println!("  persistent TCP RTT ({samples}): {} ms", percentiles(rtt));

    // Barrier launches all requests together on a prewarmed client.
    let barrier = Arc::new(tokio::sync::Barrier::new(concurrency + 1));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..concurrency {
        let client = client.clone();
        let barrier = barrier.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            echo(&client, exit).await
        });
    }
    let start = Instant::now();
    barrier.wait().await;
    let mut burst = Vec::new();
    while let Some(result) = tasks.join_next().await {
        burst.push(result.unwrap());
    }
    let burst_ms = start.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  concurrent stream ({concurrency}): {} ms; total={burst_ms:.3} ms",
        percentiles(burst)
    );

    let mut up = Vec::new();
    let mut down = Vec::new();
    let buf = vec![0x5a; 64 * 1024];
    for trial in 1..=transfers {
        let upload = tokio::time::timeout(transfer_timeout, async {
            let start = Instant::now();
            let mut stream = client.connect_tcp(&target(8003), exit).await.unwrap();
            for _ in 0..bulk_bytes / buf.len() {
                stream.write_all(&buf).await.unwrap();
            }
            let mut reply = [0; 8];
            stream.read_exact(&mut reply).await.unwrap();
            let rate = bulk_mib as f64 / start.elapsed().as_secs_f64();
            assert_eq!(u64::from_be_bytes(reply), bulk_bytes as u64);
            let _ = stream.shutdown().await;
            rate
        })
        .await;
        match upload {
            Ok(rate) => {
                up.push(rate);
                if bulk_mib < BULK_MIB {
                    println!("  upload trial {trial}: {rate:.3} MiB/s");
                }
            }
            Err(_) => println!("  upload trial {trial}: timeout after {transfer_timeout:?}"),
        }
        let download = tokio::time::timeout(transfer_timeout, async {
            let start = Instant::now();
            let mut stream = client.connect_tcp(&target(8001), exit).await.unwrap();
            let mut read_buf = vec![0; buf.len()];
            for _ in 0..bulk_bytes / read_buf.len() {
                stream.read_exact(&mut read_buf).await.unwrap();
                assert_eq!(read_buf, buf);
            }
            bulk_mib as f64 / start.elapsed().as_secs_f64()
        })
        .await;
        match download {
            Ok(rate) => {
                down.push(rate);
                if bulk_mib < BULK_MIB {
                    println!("  download trial {trial}: {rate:.3} MiB/s");
                }
            }
            Err(_) => println!("  download trial {trial}: timeout after {transfer_timeout:?}"),
        }
    }
    println!("  upload {bulk_mib} MiB: {up:.3?} MiB/s; download: {down:.3?} MiB/s");
    if bulk_mib == BULK_MIB {
        assert_eq!(up.len(), transfers);
        assert_eq!(down.len(), transfers);
    }

    let udp = client.udp_session(exit).await.unwrap();
    let udp_target = target(8004);
    let payload = [0x5a; 256];
    // Prime settings and the association before measuring steady-state RTT.
    for port in [8005, 8004] {
        udp.send_to(&target(port), &payload).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if udp.recv_from().await.unwrap() == (target(port), payload.to_vec()) {
                    break;
                }
            }
        })
        .await
        {
            Ok(()) => (),
            Err(_) if bulk_mib < BULK_MIB => println!("  UDP warmup port {port}: timed out"),
            Err(_) => panic!("UDP warmup timed out"),
        }
    }
    let before = client.h3_datagram_counts(exit).await;
    let mut udp_rtt = Vec::new();
    let mut udp_timeouts = 0;
    for i in 0..samples {
        let mut payload = payload;
        payload[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let start = Instant::now();
        udp.send_to(&udp_target, &payload).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let (from, response) = udp.recv_from().await.unwrap();
                if from == udp_target && response == payload {
                    break;
                }
            }
        })
        .await
        {
            Ok(()) => udp_rtt.push(start.elapsed().as_secs_f64() * 1000.0),
            Err(_) => udp_timeouts += 1,
        }
    }
    let after = client.h3_datagram_counts(exit).await;
    let summary = if udp_rtt.is_empty() {
        "no replies".to_owned()
    } else {
        percentiles(udp_rtt)
    };
    println!(
        "  UDP 256B ({samples}): {summary} ms; timeouts={udp_timeouts}; QUIC datagrams tx/rx={}/{}",
        after.0.saturating_sub(before.0),
        after.1.saturating_sub(before.1)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn cable_extended_loopback_benchmark() {
    for (name, mode, carrier, h3_datagram) in [
        ("Direct H2", Mode::Direct, CableCarrier::H2, true),
        ("Direct H3", Mode::Direct, CableCarrier::H3, true),
        (
            "Direct H3 (stream UDP)",
            Mode::Direct,
            CableCarrier::H3,
            false,
        ),
        ("Direct WSS", Mode::Direct, CableCarrier::Ws, true),
        ("CDN H2 + AEAD", Mode::Cdn, CableCarrier::H2, true),
        ("CDN WSS + AEAD", Mode::Cdn, CableCarrier::Ws, true),
    ] {
        let (addr, listener, worker) = spawn_cable_bench_server(mode).await;
        let mut cfg = cable_config(addr, mode, carrier);
        cfg.h3_datagram = h3_datagram;
        // Warm the runtime/TLS initialization separately for each carrier.
        echo(&CableClient::new(cfg.clone()).unwrap(), Exit::default()).await;
        let workload = Workload {
            cold: 15,
            samples: 200,
            concurrency: 64,
            transfers: 3,
            bulk_mib: BULK_MIB,
            exit: Exit::default(),
            transfer_timeout: Duration::from_secs(30),
        };
        tokio::time::timeout(
            Duration::from_secs(120),
            cable_extended(name, cfg, workload),
        )
        .await
        .unwrap();
        listener.abort();
        worker.abort();
    }
}

/// Cross-host benchmark. The server only handles synthetic echo and fixed-size
/// transfers in memory; it never dials the targets supplied by a client.
/// Run this exact ignored test with CAGE_WAN_ROLE=server or client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn cable_wan_benchmark() {
    let Ok(role) = std::env::var("CAGE_WAN_ROLE") else {
        println!("WAN benchmark skipped: no CAGE_WAN_ROLE");
        return;
    };
    let psk = cage_cable::parse_psk(&std::env::var("CAGE_WAN_PSK").expect("WAN test PSK required"))
        .unwrap();
    let bulk_mib = std::env::var("CAGE_WAN_MIB").map_or(8, |s| s.parse::<usize>().unwrap());
    assert!((1..=64).contains(&bulk_mib));
    match role.as_str() {
        "server" => {
            let bind: SocketAddr = std::env::var("CAGE_WAN_BIND")
                .expect("WAN test bind required")
                .parse()
                .unwrap();
            assert!(bind.port() >= 1024, "choose a non-system test port");
            let (addr, listener, worker) = spawn_cable_bench_server_at(
                ServerAccess::DIRECT_AND_CDN,
                bind,
                psk,
                bulk_mib * 1024 * 1024,
                true,
                CableCongestion::default(),
                None,
            )
            .await;
            println!("WAN benchmark ready on TCP/UDP {addr}, {bulk_mib} MiB per transfer");
            let result = tokio::time::timeout(Duration::from_secs(1200), listener).await;
            worker.abort();
            if let Ok(result) = result {
                result.unwrap();
            }
        }
        "client" => {
            let addr: SocketAddr = std::env::var("CAGE_WAN_TARGET")
                .expect("WAN test target required")
                .parse()
                .unwrap();
            let mode = std::env::var("CAGE_WAN_MODE").expect("WAN test mode required");
            let (access, carrier, datagram) = match mode.as_str() {
                "direct-h2" => (Mode::Direct, CableCarrier::H2, true),
                "direct-h3" => (Mode::Direct, CableCarrier::H3, true),
                "direct-h3-stream" => (Mode::Direct, CableCarrier::H3, false),
                "direct-wss" => (Mode::Direct, CableCarrier::Ws, true),
                "cdn-h2" => (Mode::Cdn, CableCarrier::H2, true),
                "cdn-wss" => (Mode::Cdn, CableCarrier::Ws, true),
                _ => panic!("unknown WAN benchmark mode"),
            };
            let mut cfg = cable_config(addr, access, carrier);
            cfg.psk = psk;
            cfg.h3_datagram = datagram;
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            let mut exit = Exit::default();
            #[cfg(target_os = "linux")]
            if let Ok(mark) = std::env::var("CAGE_WAN_MARK") {
                exit.mark = Some(mark.parse().unwrap());
            }
            let transfers = std::env::var("CAGE_WAN_TRANSFERS")
                .map_or(if mode == "direct-h3-stream" { 0 } else { 2 }, |s| {
                    s.parse::<usize>().unwrap()
                });
            assert!(transfers <= 3);
            let workload = Workload {
                cold: 5,
                samples: 20,
                concurrency: 16,
                transfers,
                bulk_mib,
                exit,
                transfer_timeout: Duration::from_secs(45),
            };
            // Initial socket connect tests direct path and establishes a TCP RTT baseline.
            let transport = Target {
                host: addr.ip().to_string(),
                port: addr.port(),
            };
            let mut raw_rtt = Vec::new();
            for _ in 0..5 {
                let start = Instant::now();
                let stream = outbound::Direct
                    .connect_tcp(&transport, exit)
                    .await
                    .unwrap();
                raw_rtt.push(start.elapsed().as_secs_f64() * 1000.0);
                drop(stream);
            }
            println!(
                "direct TCP connect: {} ms; carrier {mode}",
                percentiles(raw_rtt)
            );
            tokio::time::timeout(
                Duration::from_secs(240),
                cable_extended(&mode, cfg, workload),
            )
            .await
            .unwrap();
        }
        _ => panic!("invalid WAN test role"),
    }
}

/// Receiver-side bandwidth measurement: count only bytes delivered within the
/// measurement window (or until the fixed cap/EOF), not bytes queued by a writer.
async fn timed_receive(
    stream: &mut outbound::BoxStream,
    duration: Duration,
    cap: usize,
) -> (u64, u64) {
    let start = Instant::now();
    let deadline = tokio::time::Instant::now() + duration;
    let mut buf = vec![0u8; 64 * 1024];
    let mut bytes = 0;
    while bytes < cap {
        let want = buf.len().min(cap - bytes);
        match tokio::time::timeout_at(deadline, stream.read(&mut buf[..want])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                assert!(buf[..n].iter().all(|&b| b == 0x5a));
                bytes += n;
            }
            Ok(Err(e)) => panic!("timed read failed after {bytes} bytes: {e}"),
        }
    }
    (bytes as u64, start.elapsed().as_micros() as u64)
}

fn parse_cc(name: &str) -> CableCongestion {
    match name {
        "cubic" => CableCongestion::Cubic,
        "bbr" => CableCongestion::Bbr,
        "bbr-quiche" => CableCongestion::BbrQuiche,
        "bbr2" => CableCongestion::Bbr2,
        "new-reno" => CableCongestion::NewReno,
        "taut" | "cage" => CableCongestion::Taut,
        _ => panic!("unknown congestion controller: {name}"),
    }
}

fn timed_rate(bytes: u64, micros: u64) -> f64 {
    bytes as f64 * 8.0 / micros.max(1) as f64
}

async fn cc_measure(
    addr: SocketAddr,
    psk: [u8; 32],
    cc: CableCongestion,
    exit: Exit,
    duration: Duration,
) {
    let mut cfg = cable_config(addr, Mode::Direct, CableCarrier::H3);
    cfg.psk = psk;
    cfg.congestion = cc;
    // Independent connection for each direction; prewarm the TLS/QUIC session
    // without a preceding bulk transfer that could bias its congestion window.
    let client = CableClient::new(cfg.clone()).unwrap();
    let rtt_down = echo(&client, exit).await;
    let mut stream = client.connect_tcp(&target(8001), exit).await.unwrap();
    let (bytes, micros) = timed_receive(&mut stream, duration, BULK_BYTES).await;
    println!(
        "download bytes={bytes} elapsed_us={micros} mbps={:.3} cold_ms={rtt_down:.3}",
        timed_rate(bytes, micros)
    );
    drop(stream);
    drop(client);

    let client = CableClient::new(cfg).unwrap();
    let rtt_up = echo(&client, exit).await;
    let stream = client.connect_tcp(&target(8011), exit).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let receive = async {
        let mut reply = [0u8; 16];
        reader.read_exact(&mut reply).await.unwrap();
        (
            u64::from_be_bytes(reply[..8].try_into().unwrap()),
            u64::from_be_bytes(reply[8..].try_into().unwrap()),
        )
    };
    let send = async {
        let buf = vec![0x5a; 64 * 1024];
        for _ in 0..BULK_BYTES / buf.len() {
            writer.write_all(&buf).await.unwrap();
        }
        writer.shutdown().await.unwrap();
    };
    tokio::pin!(receive, send);
    let (bytes, micros) = tokio::select! {
        result = &mut receive => result,
        () = &mut send => receive.await,
    };
    println!(
        "upload bytes={bytes} elapsed_us={micros} mbps={:.3} cold_ms={rtt_up:.3}",
        timed_rate(bytes, micros)
    );
}

/// Targeted H3 congestion-controller A/B benchmark. Both controllers are
/// explicitly named; separate server and client roles are supported for WAN.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn cable_h3_cc_benchmark() {
    let Ok(role) = std::env::var("CAGE_CC_ROLE") else {
        return;
    };
    let server_cc = std::env::var("CAGE_CC_SERVER").unwrap_or_else(|_| "taut".into());
    let client_cc = std::env::var("CAGE_CC_CLIENT").unwrap_or_else(|_| server_cc.clone());
    let duration =
        Duration::from_secs(std::env::var("CAGE_CC_SECONDS").map_or(6, |s| s.parse().unwrap()));
    assert!((1..=30).contains(&duration.as_secs()));
    let psk = if role == "loopback" {
        TEST_PSK
    } else {
        cage_cable::parse_psk(&std::env::var("CAGE_WAN_PSK").expect("test PSK required")).unwrap()
    };
    match role.as_str() {
        "server" | "loopback" => {
            let bind: SocketAddr = if role == "loopback" {
                "127.0.0.1:0".parse().unwrap()
            } else {
                let addr: SocketAddr = std::env::var("CAGE_WAN_BIND")
                    .expect("test bind required")
                    .parse()
                    .unwrap();
                assert!(addr.port() >= 1024);
                addr
            };
            let (addr, listener, worker) = spawn_cable_bench_server_at(
                ServerAccess::DIRECT,
                bind,
                psk,
                BULK_BYTES,
                role == "server",
                parse_cc(&server_cc),
                Some(duration),
            )
            .await;
            println!(
                "CC benchmark ready on TCP/UDP {addr}; server={server_cc}; duration={}s; cap={BULK_MIB} MiB",
                duration.as_secs()
            );
            if role == "loopback" {
                println!("server={server_cc} client={client_cc}");
                tokio::time::timeout(
                    Duration::from_secs(90),
                    cc_measure(addr, psk, parse_cc(&client_cc), Exit::default(), duration),
                )
                .await
                .unwrap();
                listener.abort();
            } else {
                let result = tokio::time::timeout(Duration::from_secs(600), listener).await;
                if let Ok(result) = result {
                    result.unwrap();
                }
            }
            worker.abort();
        }
        "client" => {
            let addr: SocketAddr = std::env::var("CAGE_WAN_TARGET")
                .expect("test target required")
                .parse()
                .unwrap();
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            let mut exit = Exit::default();
            #[cfg(target_os = "linux")]
            if let Ok(mark) = std::env::var("CAGE_WAN_MARK") {
                exit.mark = Some(mark.parse().unwrap());
            }
            println!(
                "server={server_cc} client={client_cc}; duration={}s; cap={BULK_MIB} MiB",
                duration.as_secs()
            );
            tokio::time::timeout(
                Duration::from_secs(90),
                cc_measure(addr, psk, parse_cc(&client_cc), exit, duration),
            )
            .await
            .unwrap();
        }
        _ => panic!("invalid CC benchmark role"),
    }
}

/// Breakdown of simultaneous request latency, including pool expansion and
/// the underlying TCP/TLS/QUIC/WS stages. Also works in an isolated NetEm namespace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn cable_latency_diagnostics() {
    let concurrency =
        std::env::var("CAGE_DIAG_CONCURRENCY").map_or(64, |s| s.parse::<usize>().unwrap());
    let rounds = std::env::var("CAGE_DIAG_ROUNDS").map_or(3, |s| s.parse::<usize>().unwrap());
    assert!((1..=128).contains(&concurrency));
    assert!((1..=10).contains(&rounds));
    let filter = std::env::var("CAGE_DIAG_FILTER").ok();
    let inline = std::env::var("CAGE_DIAG_INLINE").is_ok_and(|v| v == "1");
    let reverse = std::env::var("CAGE_DIAG_REVERSE").is_ok_and(|v| v == "1");
    let variants = [
        ("Direct H2", Mode::Direct, CableCarrier::H2),
        ("Direct H3", Mode::Direct, CableCarrier::H3),
        ("Direct WSS", Mode::Direct, CableCarrier::Ws),
        ("CDN WSS", Mode::Cdn, CableCarrier::Ws),
    ];
    for round in 0..rounds {
        for (name, mode, carrier) in if (round % 2 == 0) != reverse {
            variants
        } else {
            let mut v = variants;
            v.reverse();
            v
        } {
            if filter.as_ref().is_some_and(|f| !name.contains(f)) {
                continue;
            }
            let (addr, listener, worker) = spawn_cable_bench_server(mode).await;
            let client = CableClient::new(cable_config(addr, mode, carrier)).unwrap();
            echo(&client, Exit::default()).await;
            let barrier = Arc::new(tokio::sync::Barrier::new(concurrency + 1));
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..concurrency {
                let client = client.clone();
                let barrier = barrier.clone();
                tasks.spawn(async move {
                    barrier.wait().await;
                    let trace = outbound::timing::Trace::default();
                    let elapsed = trace
                        .scope(async {
                            if !inline {
                                return echo(&client, Exit::default()).await;
                            }
                            let start = Instant::now();
                            let connected = client
                                .connect_tcp_with_initial(&target(8000), Exit::default(), b"ping")
                                .await
                                .unwrap();
                            assert!(connected.info.initial_upload_consumed());
                            let mut stream = connected.io;
                            let mut reply = [0; 4];
                            stream.read_exact(&mut reply).await.unwrap();
                            assert_eq!(&reply, b"ping");
                            let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                            let _ = stream.shutdown().await;
                            elapsed
                        })
                        .await;
                    (elapsed, trace.finish().stages)
                });
            }
            let start = Instant::now();
            barrier.wait().await;
            let mut all = Vec::new();
            let mut reused = Vec::new();
            let mut fresh = Vec::new();
            let mut stages: std::collections::BTreeMap<String, Vec<f64>> = Default::default();
            while let Some(result) = tasks.join_next().await {
                let (elapsed, record) = result.unwrap();
                all.push(elapsed);
                let connected = record
                    .iter()
                    .any(|s| matches!(s.name.as_str(), "tcp-connect" | "quic-handshake"));
                if connected {
                    fresh.push(elapsed);
                } else {
                    reused.push(elapsed);
                }
                for s in record {
                    stages.entry(s.name).or_default().push(s.duration_ms);
                }
            }
            println!(
                "round={} {name} n={concurrency} total={:.3} ms {}",
                round + 1,
                start.elapsed().as_secs_f64() * 1000.0,
                percentiles(all)
            );
            for (label, samples) in [("fresh", fresh), ("reused", reused)] {
                if !samples.is_empty() {
                    println!("  {label} n={} {}", samples.len(), percentiles(samples));
                }
            }
            for (name, samples) in stages {
                println!("  {name} n={} {}", samples.len(), percentiles(samples));
            }
            listener.abort();
            worker.abort();
        }
    }
}

#[test]
#[ignore]
fn cable_wire_codec_benchmark() {
    use cage_cable::{
        crypto::{Direction, InnerCipher, RecordOpener, RecordSealer},
        grpc::{decode_wire_batch, encode_wire_batch},
        proto::Event,
    };
    use std::hint::black_box;
    const N: usize = 4096;
    const CHUNK: usize = 64 * 1024;
    let data = bytes::Bytes::from(vec![0x42; CHUNK]);
    let events = [Event::Data(data.clone())];
    let rate = |t: Instant| N as f64 * CHUNK as f64 / t.elapsed().as_secs_f64() / 1048576.0;
    for _ in 0..3 {
        for cipher in [
            None,
            Some(InnerCipher::Chacha20),
            Some(InnerCipher::Aes256Gcm),
        ] {
            let mut sealer =
                cipher.map(|c| RecordSealer::with_cipher(&TEST_PSK, Direction::ClientToServer, c));
            let start = Instant::now();
            for _ in 0..N {
                black_box(encode_wire_batch(black_box(&events), sealer.as_mut()).unwrap());
            }
            let encode = rate(start);
            // Precompute records outside the decode timer; use a bounded batch to limit memory.
            let mut sealer =
                cipher.map(|c| RecordSealer::with_cipher(&TEST_PSK, Direction::ClientToServer, c));
            let mut opener =
                cipher.map(|c| RecordOpener::with_cipher(&TEST_PSK, Direction::ClientToServer, c));
            let mut decode_time = Duration::ZERO;
            for _ in 0..N / 64 {
                let records = (0..64)
                    .map(|_| encode_wire_batch(&events, sealer.as_mut()).unwrap())
                    .collect::<Vec<_>>();
                let t = Instant::now();
                for record in records {
                    let decoded = decode_wire_batch(record.slice(5..), opener.as_mut()).unwrap();
                    black_box(decoded);
                }
                decode_time += t.elapsed();
            }
            let decode = N as f64 * CHUNK as f64 / decode_time.as_secs_f64() / 1048576.0;
            println!("wire cipher={cipher:?} encode={encode:.1} decode={decode:.1} MiB/s");
        }
        let mut sealer = RecordSealer::new(&TEST_PSK, Direction::ClientToServer);
        let start = Instant::now();
        for _ in 0..N {
            black_box(sealer.seal(black_box(&data)).unwrap());
        }
        println!("AEAD primitive seal={:.1} MiB/s", rate(start));
    }
}

#[test]
#[ignore]
fn cable_auth_scan_benchmark() {
    use cage_cable::auth::{self, Mode, TokenMeta, UserKeyEntry};
    use std::hint::black_box;
    for users in [1usize, 100, 1000] {
        let entries: Vec<_> = (0..users)
            .map(|index| UserKeyEntry::from_psk((index as u128).to_be_bytes(), &TEST_PSK))
            .collect();
        let ctx = cage_cable::crypto::direct_ctx("localhost", &[0x42; 32]).unwrap();
        let token = auth::encode_token(
            &entries[users - 1].user_id,
            &entries[users - 1].user_key,
            &ctx,
            [1; 16],
            TokenMeta {
                mode: Mode::Direct,
                aes256_gcm: false,
                ts_or_stream_id: 1,
            },
            &[],
        )
        .unwrap();
        let mut samples = Vec::with_capacity(1000);
        let started = Instant::now();
        for _ in 0..1000 {
            let t = Instant::now();
            black_box(
                auth::verify_token_any_user(
                    black_box(&token),
                    black_box(&entries),
                    &ctx,
                    Mode::Direct,
                )
                .unwrap(),
            );
            samples.push(t.elapsed().as_secs_f64() * 1_000_000.0);
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        println!(
            "auth users={users} p50={:.2}us p99={:.2}us qps={:.1}",
            samples[500],
            samples[990],
            1000.0 / started.elapsed().as_secs_f64()
        );
    }
}
