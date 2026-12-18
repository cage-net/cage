use super::{carrier::*, wire::*};
use outbound::{BoxStream, Target};
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_rustls::{TlsConnector, rustls};
use transport::{TlsConnection, server::TlsAcceptor};

const SERVICE: &str = "wire.test";
const UUID: [u8; 16] = [7; 16];
const PSK: [u8; 32] = [9; 32];
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const SETTINGS: CarrierSettings = CarrierSettings {
    flags: 0,
    capabilities: REUSE | UDP,
    ttl: 75,
    max_flows: 128,
    max_age: 900,
    pad_len: 0,
};

fn deadline() -> Instant {
    Instant::now() + OPEN_TIMEOUT
}
fn target(addr: SocketAddr) -> Target {
    Target {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

struct Echo {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}
impl Echo {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                    result = listener.accept() => {
                        let (socket, _) = result.unwrap();
                        socket.set_nodelay(true).unwrap();
                        tasks.spawn(async move {
                            let (mut read, mut write) = socket.into_split();
                            tokio::io::copy(&mut read, &mut write).await?;
                            write.shutdown().await
                        });
                    }
                }
            }
        });
        Self { addr, task }
    }
}
impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Fixture {
    addr: SocketAddr,
    physical: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
    connector: TlsConnector,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) fn tls_pair(alpn: &[u8]) -> (TlsAcceptor, TlsConnector) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server = tls::server_config(
        cert.cert.pem().as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
        &[alpn.to_vec()],
        true,
        false,
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.alpn_protocols = vec![alpn.to_vec()];
    (
        TlsAcceptor::from_rustls(Arc::new(server)),
        TlsConnector::from(Arc::new(client)),
    )
}

impl Fixture {
    async fn new(echo: SocketAddr, threshold: Option<usize>) -> Self {
        let (tls, connector) = tls_pair(b"http/1.1");
        let bind = std::env::var("CAGE_WIRE_BENCH_BIND").unwrap_or_else(|_| "127.0.0.1:0".into());
        let listener = TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let physical = Arc::new(AtomicUsize::new(0));
        let count = physical.clone();
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                    result = listener.accept() => {
                        let (socket, _) = result.unwrap();
                        socket.set_nodelay(true).unwrap();
                        count.fetch_add(1, Ordering::Relaxed);
                        let tls = tls.clone();
                        tasks.spawn(async move {
                            let tls = timeout(OPEN_TIMEOUT, tls.accept(Box::new(socket))).await??;
                            serve_wire(tls, echo, threshold).await
                        });
                    }
                }
            }
        });
        Self {
            addr,
            physical,
            connector,
            task,
        }
    }

    async fn dial(&self) -> TlsConnection {
        dial_tls(self.addr, &self.connector).await
    }
}

async fn dial_tls(addr: SocketAddr, connector: &TlsConnector) -> TlsConnection {
    let tcp = TcpStream::connect(addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let stream = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let conn = stream.get_ref().1;
    let binding = conn
        .export_keying_material([0; 32], EXPORTER_LABEL, None)
        .unwrap();
    TlsConnection {
        alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
        stream: Box::new(stream),
        binding: Some(binding),
        server_name: Some("localhost".into()),
        ech_accepted: false,
    }
}

// Harness routes only to its own local echo server; it is not a replacement
// for Cage's real route, authorization, admission and accounting service.
async fn serve_wire(
    tls: transport::server::TlsSession,
    echo: SocketAddr,
    threshold: Option<usize>,
) -> io::Result<()> {
    let auth = ServerAuth::accept_standalone(
        tls,
        SERVICE,
        DEFAULT_HANDSHAKE_PATH,
        DEFAULT_AUTH_HEADER,
        false,
        deadline(),
        |uuid| {
            if *uuid == UUID {
                vec![(0usize, user_key(&UUID, &PSK))]
            } else {
                Vec::new()
            }
        },
    )
    .await?;
    let Some(mut carrier) = auth.publish(SETTINGS, deadline()).await? else {
        return Ok(());
    };
    loop {
        let incoming = carrier.read_header().await?.target(deadline()).await?;
        if incoming.open.target != Some(target(echo)) || incoming.open.mode.is_udp() {
            return incoming
                .reject(Status::PolicyDenied as u8, deadline())
                .await;
        }
        let seq = incoming.open.seq;
        let started = Instant::now();
        let mut target = TcpStream::connect(echo).await?;
        target.set_nodelay(true)?;
        let response = OpenResponse {
            seq,
            status: 0,
            flags: 1,
            dns_us: 0,
            connect_us: started.elapsed().as_micros() as u32,
            load: 0,
            pad_len: 0,
        };
        let mut opened = incoming.confirm(response, threshold, deadline()).await?;
        let clean = tokio::io::copy_bidirectional(&mut opened.flow, &mut target)
            .await
            .is_ok();
        drop(target);
        let Some(recycled) = opened
            .finish(clean, Some(SETTINGS.ttl), OPEN_TIMEOUT)
            .await?
        else {
            return Ok(());
        };
        carrier = recycled;
    }
}

async fn open_wire(
    fixture: &Fixture,
    dest: Target,
    mode: Mode,
    flags: u16,
    carrier: Option<ClientCarrier>,
    threshold: Option<usize>,
    initial: &[u8],
) -> ClientFlow {
    let open = OpenRequest {
        pad_len: 0,
        seq: carrier.as_ref().map_or(1, ClientCarrier::next_seq),
        mode,
        flags,
        target: Some(dest),
    };
    match carrier {
        Some(carrier) => carrier
            .open(open, initial, threshold, deadline())
            .await
            .unwrap(),
        None => ClientCarrier::inline(
            fixture.dial().await,
            SERVICE,
            &UUID,
            &user_key(&UUID, &PSK),
            ClientEnvelope::new("localhost"),
            open,
            initial,
            threshold,
            deadline(),
        )
        .await
        .unwrap(),
    }
}

async fn udp_tls_pair() -> (super::udp::Association, super::udp::Association, Target) {
    use super::flow::{Flow, Role};
    use super::udp::Association;

    let (acceptor, connector) = tls_pair(b"http/1.1");
    let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let dest = target(addr);
    let response = OpenResponse {
        seq: 1,
        status: 0,
        flags: 0,
        dns_us: 0,
        connect_us: 0,
        load: 0,
        pad_len: 0,
    };
    let (a, b) = tokio::io::duplex(65536);
    let (client, server) = tokio::try_join!(
        connector.connect("localhost".try_into().unwrap(), a),
        acceptor.accept(Box::new(b)),
    )
    .unwrap();
    let client = Flow::new(
        Box::new(client),
        Role::Client,
        Mode::UdpFixed,
        response,
        0,
        None,
    );
    let server = Flow::new(
        server.into_stream(),
        Role::Server,
        Mode::UdpFixed,
        response,
        0,
        None,
    );
    let client = Association::new(Box::new(client), dest.clone());
    let server = Association::server(
        Box::new(server),
        inbound::DatagramContext {
            listen: addr,
            local: addr,
            peer: addr,
        },
        Some(dest.clone()),
    );
    (client, server, dest)
}

#[tokio::test]
async fn udp_missing_close_notify_is_not_a_clean_half_close() {
    use outbound::Datagrams;
    let (client, server, dest) = udp_tls_pair().await;
    drop(client);
    let error = timeout(OPEN_TIMEOUT, server.recv_from())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        server.send_to(&dest, b"late").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn udp_close_notify_preserves_final_replies_and_closes_both_directions() {
    use outbound::Datagrams;
    for client_first in [false, true] {
        timeout(OPEN_TIMEOUT, async {
            let (client, server, dest) = udp_tls_pair().await;
            client.send_to(&dest, b"query").await.unwrap();
            assert_eq!(server.recv_from().await.unwrap().1, b"query");
            if client_first {
                client.shutdown_send().await.unwrap();
                assert_eq!(
                    server.recv_from().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            }
            server.send_to(&dest, b"final").await.unwrap();
            server.shutdown_send().await.unwrap();
            assert_eq!(client.recv_from().await.unwrap().1, b"final");
            assert_eq!(
                client.recv_from().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert_eq!(
                client.send_to(&dest, b"late").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            if !client_first {
                // The client is still alive: only its close_notify can complete this read.
                assert_eq!(
                    server.recv_from().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn real_tcp_tls_reuses_one_carrier_for_100_distinct_flows() {
    let echo = Echo::new().await;
    let f = Fixture::new(echo.addr, None).await;
    let mut carrier = None;
    timeout(Duration::from_secs(15), async {
        for i in 0..100u8 {
            let data = vec![i; 128 + i as usize];
            let mut opened = open_wire(
                &f,
                target(echo.addr),
                Mode::TcpChunked,
                0,
                carrier.take(),
                None,
                &data,
            )
            .await;
            assert_eq!(opened.initial_consumed, data.len());
            opened.flow.shutdown().await.unwrap();
            let mut returned = Vec::new();
            opened.flow.read_to_end(&mut returned).await.unwrap();
            assert_eq!(returned, data);
            carrier = opened.finish(true, OPEN_TIMEOUT).await.unwrap();
            assert!(carrier.is_some());
        }
    })
    .await
    .unwrap();
    assert_eq!(f.physical.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn real_tcp_tls_standby_and_direct_raw() {
    let echo = Echo::new().await;
    let f = Fixture::new(echo.addr, None).await;
    for (envelope, pad_len) in [
        (ClientEnvelope::new("localhost"), 0u16),
        (ClientEnvelope::new("localhost"), 128u16),
    ] {
        let carrier = ClientCarrier::authenticate_standby(
            f.dial().await,
            SERVICE,
            &UUID,
            &user_key(&UUID, &PSK),
            envelope,
            pad_len,
            deadline(),
        )
        .await
        .unwrap();
        let mut opened = open_wire(
            &f,
            target(echo.addr),
            Mode::Tcp,
            0,
            Some(carrier),
            None,
            b"test",
        )
        .await;
        opened.flow.shutdown().await.unwrap();
        let mut result = Vec::new();
        opened.flow.read_to_end(&mut result).await.unwrap();
        assert_eq!(result, b"test");
        assert!(opened.finish(true, OPEN_TIMEOUT).await.unwrap().is_none());
    }
    // Padding belongs to the protected OPEN, never to the raw stream.
    let open = OpenRequest {
        pad_len: 255,
        seq: 1,
        mode: Mode::Tcp,
        flags: 0,
        target: Some(target(echo.addr)),
    };
    let mut opened = ClientCarrier::inline(
        f.dial().await,
        SERVICE,
        &UUID,
        &user_key(&UUID, &PSK),
        ClientEnvelope::new("localhost"),
        open,
        b"raw-hello",
        None,
        deadline(),
    )
    .await
    .unwrap();
    opened.flow.shutdown().await.unwrap();
    let mut result = Vec::new();
    opened.flow.read_to_end(&mut result).await.unwrap();
    assert_eq!(result, b"raw-hello");
}

#[tokio::test]
async fn real_tcp_tls_adaptive_raw() {
    let echo = Echo::new().await;
    let f = Fixture::new(echo.addr, Some(1 << 20)).await;
    let mut opened = open_wire(
        &f,
        target(echo.addr),
        Mode::TcpChunked,
        0,
        None,
        Some(1 << 20),
        &[],
    )
    .await;
    exchange(&mut opened.flow, 3 << 20).await;
    assert!(opened.flow.is_raw());
    assert!(opened.finish(true, OPEN_TIMEOUT).await.unwrap().is_none());
}

#[tokio::test]
async fn real_tcp_tls_download_after_early_fin() {
    // A request/response target does not write until the request has actually
    // been half-closed. Exercise the threshold boundary and direct Raw control.
    for (mode, size, reusable) in [
        (Mode::TcpChunked, 512 * 1024, true),
        (Mode::TcpChunked, 4 * 1024 * 1024, false),
        (Mode::Tcp, 4 * 1024 * 1024, false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"download");
            let payload: Vec<_> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
            for _ in 0..size / payload.len() {
                socket.write_all(&payload).await.unwrap();
            }
            socket.shutdown().await.unwrap();
        });
        let fixture = Fixture::new(dest, Some(1 << 20)).await;
        let mut opened = open_wire(
            &fixture,
            target(dest),
            mode,
            0,
            None,
            Some(1 << 20),
            b"download",
        )
        .await;
        timeout(Duration::from_secs(10), async {
            opened.flow.shutdown().await.unwrap();
            let mut received = Vec::new();
            opened.flow.read_to_end(&mut received).await.unwrap();
            assert_eq!(received.len(), size);
            assert!(
                received
                    .iter()
                    .enumerate()
                    .all(|(i, &b)| b == ((i % (64 * 1024)) % 251) as u8)
            );
            assert_eq!(
                opened.finish(true, OPEN_TIMEOUT).await.unwrap().is_some(),
                reusable
            );
        })
        .await
        .unwrap();
        target_task.await.unwrap();
    }
}

async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    bytes: usize,
) {
    let (mut read, mut write) = tokio::io::split(stream);
    let upload = async {
        let data = vec![0x71; 64 * 1024];
        let mut sent = 0;
        while sent < bytes {
            let n = (bytes - sent).min(data.len());
            write.write_all(&data[..n]).await.unwrap();
            sent += n;
        }
        write.shutdown().await.unwrap();
    };
    let download = async {
        let mut received = 0;
        let mut data = vec![0; 64 * 1024];
        loop {
            let n = read.read(&mut data).await.unwrap();
            if n == 0 {
                break;
            }
            assert!(data[..n].iter().all(|&b| b == 0x71));
            received += n;
        }
        assert_eq!(received, bytes);
    };
    tokio::join!(upload, download);
}

#[derive(Clone, Copy)]
enum Case {
    NewRaw,
    NewChunkedOnce,
    NewReuse,
    NewAdaptive,
    NewWarm,
}
impl Case {
    fn name(self) -> &'static str {
        match self {
            Self::NewRaw => "wire-raw-cold",
            Self::NewChunkedOnce => "wire-chunked-once",
            Self::NewReuse => "wire-chunked-reuse",
            Self::NewAdaptive => "wire-adaptive",
            Self::NewWarm => "wire-standby",
        }
    }
}

fn quantile(samples: &mut [f64], q: f64) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[((samples.len() - 1) as f64 * q).round() as usize]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "release transport comparison; local TCP/TLS and echo"]
async fn compare_clean_transport() {
    let samples: usize = std::env::var("CAGE_WIRE_BENCH_SAMPLES")
        .ok()
        .map(|v| v.parse().unwrap())
        .unwrap_or(300);
    let payload_size: usize = std::env::var("CAGE_WIRE_BENCH_PAYLOAD")
        .ok()
        .map(|v| v.parse().unwrap())
        .unwrap_or(1);
    assert!(samples > 0 && (1..=65536).contains(&payload_size));
    let payload = vec![b'x'; payload_size];
    let mut tail = vec![0; payload_size - 1];
    let skip_bulk = std::env::var_os("CAGE_WIRE_BENCH_SKIP_BULK").is_some();
    let echo = Echo::new().await;
    for case in [
        Case::NewRaw,
        Case::NewChunkedOnce,
        Case::NewReuse,
        Case::NewWarm,
        Case::NewAdaptive,
    ] {
        let threshold = matches!(case, Case::NewAdaptive).then_some(1 << 20);
        let f = Fixture::new(echo.addr, threshold).await;
        let mut carrier = None;
        let mut ttfb = Vec::new();
        let mut response = Vec::new();
        let mut ready = Vec::new();
        for _ in 0..samples {
            if matches!(case, Case::NewWarm) {
                carrier = Some(
                    ClientCarrier::authenticate_standby(
                        f.dial().await,
                        SERVICE,
                        &UUID,
                        &user_key(&UUID, &PSK),
                        ClientEnvelope::new("localhost"),
                        0,
                        deadline(),
                    )
                    .await
                    .unwrap(),
                );
            }
            let start = Instant::now();
            {
                let mode = if matches!(case, Case::NewRaw) {
                    Mode::Tcp
                } else {
                    Mode::TcpChunked
                };
                let flags = if matches!(case, Case::NewChunkedOnce | Case::NewWarm) {
                    NO_REUSE
                } else {
                    0
                };
                let mut opened = open_wire(
                    &f,
                    target(echo.addr),
                    mode,
                    flags,
                    carrier.take(),
                    threshold,
                    &[],
                )
                .await;
                opened.flow.write_all(&payload).await.unwrap();
                opened.flow.flush().await.unwrap();
                assert_eq!(opened.flow.read_u8().await.unwrap(), b'x');
                ttfb.push(start.elapsed().as_secs_f64() * 1000.);
                opened.flow.read_exact(&mut tail).await.unwrap();
                assert_eq!(&tail, &payload[1..]);
                response.push(start.elapsed().as_secs_f64() * 1000.);
                opened.flow.shutdown().await.unwrap();
                assert_eq!(opened.flow.read(&mut [0; 1]).await.unwrap(), 0);
                let end = Instant::now();
                carrier = opened.finish(true, OPEN_TIMEOUT).await.unwrap();
                if carrier.is_some() {
                    ready.push(end.elapsed().as_secs_f64() * 1000.);
                }
            }
        }
        drop(carrier);
        let carrier_count = f.physical.load(Ordering::Relaxed);
        let reuse_samples = ready.len();
        let ready_p50 = if ready.is_empty() {
            None
        } else {
            Some(quantile(&mut ready, 0.50))
        };
        println!(
            "RESULT short {} samples={} carriers={} reuse_samples={} ttfb_p50_ms={:.4} ttfb_p95_ms={:.4} response_p50_ms={:.4} response_p95_ms={:.4} payload={} ready_p50_ms={:?}",
            case.name(),
            ttfb.len(),
            carrier_count,
            reuse_samples,
            quantile(&mut ttfb, 0.50),
            quantile(&mut ttfb, 0.95),
            quantile(&mut response, 0.50),
            quantile(&mut response, 0.95),
            payload_size,
            ready_p50
        );
        if !skip_bulk && !matches!(case, Case::NewWarm | Case::NewReuse | Case::NewChunkedOnce) {
            let mut rates = Vec::new();
            for _ in 0..3 {
                let bytes = 32 << 20;
                let elapsed = {
                    let mode = if matches!(case, Case::NewRaw) {
                        Mode::Tcp
                    } else {
                        Mode::TcpChunked
                    };
                    let mut flow =
                        open_wire(&f, target(echo.addr), mode, 0, None, threshold, &[]).await;
                    let start = Instant::now();
                    exchange(&mut flow.flow, bytes).await;
                    start.elapsed()
                };
                rates.push(32.0 / elapsed.as_secs_f64());
            }
            println!(
                "RESULT duplex {} payload_per_direction_mib=32 median_mib_per_sec_per_direction={:.3}",
                case.name(),
                quantile(&mut rates, 0.5)
            );
        }
    }
}

fn test_handler(
    limits: super::server::Limits,
) -> (Arc<super::server::Handler>, inbound::DynamicUserRegistry) {
    use super::server::{Config, Handler};
    let users = inbound::DynamicUserRegistry::named_users();
    users
        .sync(
            1,
            vec![inbound::UserEntry {
                user_id: "alice".into(),
                uuid: UUID,
                password: "09".repeat(32).into(),
                previous_password: None,
                vless_vision: false,
                rate_limit: None,
                max_connections: None,
            }],
        )
        .unwrap();
    let handler = Handler::new(
        Config {
            service_id: SERVICE.into(),
            auth_header: DEFAULT_AUTH_HEADER.into(),
            reuse: true,
            allow_udp: false,
            allow_trailer: true,
            path: DEFAULT_HANDSHAKE_PATH.into(),
            idle_ttl: 75,
            max_age: 900,
            max_flows: 128,
            raw_threshold: None,
            ktls_pipe_size: None,
            preauth_timeout: OPEN_TIMEOUT,
            open_timeout: OPEN_TIMEOUT,
            drain_grace: OPEN_TIMEOUT,
            limits,
        },
        users.clone(),
    )
    .unwrap();
    (Arc::new(handler), users)
}

#[tokio::test]
async fn cold_open_checks_record_before_quota_and_required_flags_before_dispatch() {
    check_denied_cold_open(false).await;
}

#[tokio::test]
async fn valid_cold_open_after_auth_revocation_gets_explicit_denial() {
    check_denied_cold_open(true).await;
}

async fn check_denied_cold_open(revoke: bool) {
    use super::server::{Limits, Listener};
    use inbound::Listener as _;
    use tokio::io::AsyncWriteExt as _;
    let (acceptor, connector) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (handler, users) = test_handler(Limits {
        carriers_per_user: 1,
        ..Limits::default()
    });
    let listener = Listener::from_shared(socket, acceptor, handler).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let serving = tokio::spawn(async move { listener.serve(tx).await });
    let connect = || async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut stream = connector
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let binding = stream
            .get_ref()
            .1
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .unwrap();
        let ctx = context(SERVICE, &binding);
        let proof = AuthProof::new(
            &UUID,
            &user_key(&UUID, &PSK),
            &binding,
            &ctx,
            AuthMode::Inline,
            0,
        )
        .unwrap();
        stream
            .write_all(&proof.encode_http_envelope(
                "localhost",
                DEFAULT_HANDSHAKE_PATH,
                DEFAULT_AUTH_HEADER,
            ))
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut bytes = [0; SETTINGS_LEN];
        stream.read_exact(&mut bytes).await.unwrap();
        let settings = proof.parse_settings(bytes, AuthMode::Inline).unwrap();
        if settings.pad_len != 0 {
            stream
                .read_exact(&mut vec![0; usize::from(settings.pad_len)])
                .await
                .unwrap();
        }
        (stream, proof.records(&ctx), settings)
    };
    timeout(OPEN_TIMEOUT, async {
        let open = OpenRequest {
            seq: 1,
            mode: Mode::TcpChunked,
            pad_len: 255,
            flags: 0,
            target: Some(target(addr)),
        };
        let (mut first, mut tx, settings) = connect().await;
        assert_ne!(settings.capabilities & REUSE, 0);
        if revoke {
            users.sync(2, vec![]).unwrap();
            let mut frame = Vec::new();
            tx.seal(&open.encode().unwrap(), &mut frame).unwrap();
            first.write_all(&frame).await.unwrap();
            first.flush().await.unwrap();
            let r = OpenResponse::read(&mut first, &open, settings)
                .await
                .unwrap();
            assert_eq!(
                (r.status, r.flags),
                (Status::AuthRevoked as u8, NO_TARGET_ATTEMPT)
            );
            assert!(rx.try_recv().is_err());
            return;
        }
        // Keep the sole authenticated permit occupied, then present a second cold record.
        for tamper in [true, false] {
            let (mut stream, mut records, denied) = connect().await;
            assert_eq!(
                (
                    denied.ttl,
                    denied.capabilities & REUSE,
                    denied.flags & DRAINING
                ),
                (0, 0, 0)
            );
            let mut frame = Vec::new();
            records.seal(&open.encode().unwrap(), &mut frame).unwrap();
            if tamper {
                *frame.last_mut().unwrap() ^= 1;
            }
            stream.write_all(&frame).await.unwrap();
            stream.flush().await.unwrap();
            if tamper {
                assert!(stream.read_u8().await.is_err());
            } else {
                let r = OpenResponse::read(&mut stream, &open, denied)
                    .await
                    .unwrap();
                assert_eq!(
                    (r.status, r.flags),
                    (Status::QuotaExceeded as u8, NO_TARGET_ATTEMPT)
                );
            }
        }
        let mut future = open.encode().unwrap();
        future[6] = 2;
        let mut frame = Vec::new();
        tx.seal(&future, &mut frame).unwrap();
        first.write_all(&frame).await.unwrap();
        first.flush().await.unwrap();
        let r = OpenResponse::read(&mut first, &open, settings)
            .await
            .unwrap();
        assert_eq!(
            (r.status, r.flags),
            (Status::Unsupported as u8, NO_TARGET_ATTEMPT)
        );
        assert!(rx.try_recv().is_err());
    })
    .await
    .unwrap();
    serving.abort();
}

#[tokio::test]
async fn sixteen_ready_carriers_survive_a_second_wave_without_prewarm() {
    use super::client::{CarrierSource, Config};
    let echo = Echo::new().await;
    let fixture = Fixture::new(echo.addr, None).await;
    let client = client_with_config(
        fixture.addr,
        Config {
            min_idle: 0,
            max_idle: 4,
            raw_threshold: None,
            ..Config::default()
        },
    );
    timeout(Duration::from_secs(15), async {
        for expected in [CarrierSource::Cold, CarrierSource::Recycled] {
            let mut active = Vec::new();
            for _ in 0..16 {
                let opened = client
                    .open_tcp(target(echo.addr), outbound::Exit::default(), b"payload")
                    .await
                    .unwrap();
                assert_eq!(opened.source, expected);
                active.push(opened);
            }
            for mut opened in active {
                opened.opened.flow.shutdown().await.unwrap();
                let mut data = Vec::new();
                opened.opened.flow.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"payload");
                assert!(opened.finish(true).await.unwrap());
            }
        }
        assert_eq!(fixture.physical.load(Ordering::Relaxed), 16);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn warm_header_reserves_opening_before_flow_and_freezes_denial() {
    use super::server::{Limits, Listener};
    use inbound::Listener as _;
    let (tls, connector) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (handler, _) = test_handler(Limits { opening_per_user: Some(1), ..Limits::default() });
    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    let node = slots.clone();
    let handler = Arc::new(Arc::try_unwrap(handler).ok().unwrap().with_flow_admission(
        Arc::new(move |_, _| Some(Box::new(node.clone().try_acquire_owned().ok()?))),
    ));
    let listener = Listener::from_shared(socket, tls, handler.clone()).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let serving = tokio::spawn(async move { listener.serve(tx).await });
    timeout(OPEN_TIMEOUT * 3, async {
        let standby = || async {
            ClientCarrier::authenticate_standby(
                dial_tls(addr, &connector).await,
                SERVICE,
                &UUID,
                &user_key(&UUID, &PSK),
                ClientEnvelope::new("localhost"),
                0,
                deadline(),
            )
            .await
            .unwrap()
        };
        let mut first = standby().await;
        let mut denied = standby().await;
        let open = OpenRequest {
            seq: 1, mode: Mode::TcpChunked, target: Some(target(addr)), flags: 0, pad_len: 8,
        }.encode().unwrap();
        for carrier in [&mut first, &mut denied] {
            carrier.stream_mut().write_all(&open[..OPEN_LEN]).await.unwrap();
            carrier.stream_mut().flush().await.unwrap();
            handler.opening_decisions.notified().await;
            assert_eq!(handler.opening_count(), 1);
            assert_eq!(slots.available_permits(), 1);
            assert!(rx.try_recv().is_err());
        }
        first.stream_mut().write_all(&open[OPEN_LEN..]).await.unwrap();
        first.stream_mut().flush().await.unwrap();
        let mut request = rx.recv().await.unwrap();
        let token = request.request.responder.take_flow_admission().unwrap();
        assert!(request.request.responder.take_flow_admission().is_none());
        assert_eq!(handler.opening_count(), 1);
        assert_eq!(slots.available_permits(), 0);
        request.request.responder.connected(&mut *request.stream, None).await.unwrap();
        assert_eq!(handler.opening_count(), 0);
        assert_eq!(slots.available_permits(), 0);
        drop(token);
        drop(request);
        assert_eq!(slots.available_permits(), 1);
        // Both quotas are free now, but the second header already lost admission.
        denied.stream_mut().write_all(&open[OPEN_LEN..]).await.unwrap();
        denied.stream_mut().flush().await.unwrap();
        let mut response = [0; RESPONSE_LEN];
        denied.stream_mut().read_exact(&mut response).await.unwrap();
        assert_eq!(response[4], Status::QuotaExceeded as u8);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), NO_TARGET_ATTEMPT);
        assert!(rx.try_recv().is_err());
        assert_eq!(slots.available_permits(), 1);
        for truncate in [true, false] {
            let mut incomplete = standby().await;
            incomplete.stream_mut().write_all(&open[..OPEN_LEN]).await.unwrap();
            incomplete.stream_mut().flush().await.unwrap();
            handler.opening_decisions.notified().await;
            assert_eq!(handler.opening_count(), 1);
            if truncate {
                incomplete.stream_mut().shutdown().await.unwrap();
            }
            // EOF or the absolute OPEN deadline must close without a proof.
            let mut response = Vec::new();
            let _ = incomplete.stream_mut().read_to_end(&mut response).await;
            assert!(response.is_empty());
            assert!(rx.try_recv().is_err());
            assert_eq!(slots.available_permits(), 1);
            while handler.opening_count() != 0 {
                tokio::task::yield_now().await;
            }
        }
        // Simulate an accepted item waiting in the service queue past its
        // deadline. Neither reservation can depend on that item being dropped.
        let mut queued = standby().await;
        queued.stream_mut().write_all(&open).await.unwrap();
        queued.stream_mut().flush().await.unwrap();
        let late = rx.recv().await.unwrap();
        assert_eq!(handler.opening_count(), 1);
        assert_eq!(slots.available_permits(), 0);
        late.request.responder.take_opening_cancellation().unwrap().await.unwrap();
        assert!(late.request.responder.take_flow_admission().is_none());
        assert_eq!(handler.opening_count(), 0);
        assert_eq!(slots.available_permits(), 1);
        drop(late);
        let mut recovered = standby().await;
        recovered.stream_mut().write_all(&open).await.unwrap();
        recovered.stream_mut().flush().await.unwrap();
        let request = rx.recv().await.unwrap();
        assert_eq!(slots.available_permits(), 0);
        drop(request);
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(handler.opening_count(), 0);
    }).await.unwrap();
    serving.abort();
}

#[tokio::test]
async fn draining_sends_close_notify_to_standby_and_ready_without_another_open() {
    use super::server::{Limits, Listener};
    use inbound::Listener as _;
    let (tls, connector) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (handler, _) = test_handler(Limits::default());
    let listener = Listener::from_shared(socket, tls, handler.clone()).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let serving = tokio::spawn(async move { listener.serve(tx).await });
    timeout(OPEN_TIMEOUT, async {
        let standby = || async {
            ClientCarrier::authenticate_standby(
                dial_tls(addr, &connector).await,
                SERVICE,
                &UUID,
                &user_key(&UUID, &PSK),
                ClientEnvelope::new("localhost"),
                0,
                deadline(),
            )
            .await
            .unwrap()
        };
        let mut idle = standby().await;
        let used = standby().await;
        let request = OpenRequest {
            seq: 1,
            mode: Mode::TcpChunked,
            target: Some(target(addr)),
            flags: 0,
            pad_len: 0,
        };
        let exchange = async {
            let inbound::Accepted {
                mut stream,
                request,
                ..
            } = rx.recv().await.unwrap();
            request
                .responder
                .connected(&mut *stream, None)
                .await
                .unwrap();
            let mut stream = request.responder.prepare_relay(stream);
            stream.read_to_end(&mut Vec::new()).await.unwrap();
            stream.shutdown().await.unwrap();
            drop(stream);
            request.responder.flow_completed(true);
        };
        let client = async {
            let mut opened = used.open(request, &[], None, deadline()).await.unwrap();
            opened.flow.shutdown().await.unwrap();
            opened.flow.read_to_end(&mut Vec::new()).await.unwrap();
            opened.finish(true, OPEN_TIMEOUT).await.unwrap().unwrap()
        };
        let (_, mut ready) = tokio::join!(exchange, client);
        assert_eq!(ready.next_seq(), 2);
        handler.set_draining();
        for carrier in [&mut idle, &mut ready] {
            // rustls reports an abrupt TCP close as UnexpectedEof here.
            assert_eq!(carrier.stream_mut().read(&mut [0]).await.unwrap(), 0);
        }
        assert!(handler.wait_drained().await);
        assert!(rx.try_recv().is_err());
    })
    .await
    .unwrap();
    serving.abort();
}

#[tokio::test]
async fn listener_and_client_pool_recycle_only_after_explicit_receipts() {
    use super::{
        client::{CarrierSource, Client, Config as ClientConfig},
        server::{Limits, Listener},
    };
    use inbound::Listener as _;
    let echo = Echo::new().await;
    let echo_other = Echo::new().await;
    let (tls, _) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (handler, _) = test_handler(Limits::default());
    let listener = Listener::from_shared(socket, tls, handler.clone()).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<inbound::Accepted>(8);
    let listener_task = tokio::spawn(async move { listener.serve(tx).await });
    let echo_addr = echo.addr;
    let echo_other_addr = echo_other.addr;
    let relay = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _=tasks.join_next(),if !tasks.is_empty()=>{},
                accepted=rx.recv()=>{
                    let Some(accepted)=accepted else {break;};
                    tasks.spawn(async move{
                        let inbound::Accepted{mut stream,request,..}=accepted;
                        let destination=if request.target==target(echo_addr){echo_addr}else{assert_eq!(request.target,target(echo_other_addr));echo_other_addr};
                        let mut upstream=TcpStream::connect(destination).await.unwrap();
                        request.responder.tcp_dial_report(inbound::TcpDialReport {
                            dns: None,
                            connect: Some(Duration::from_millis(3)),
                            peer: Some(destination),
                        });
                        request.responder.connected(&mut *stream,None).await.unwrap();
                        let mut stream=request.responder.prepare_relay(stream);
                        let clean=matches!(outbound::relay::copy_bidirectional_until(
                            &mut stream,&mut upstream,64*1024,64*1024,Duration::from_secs(1),|_,_|false
                        ).await,Ok(outbound::relay::RelayOutcome::Complete(_)));
                        drop(stream);
                        drop(upstream);
                        request.responder.flow_completed(clean);
                    });
                }
            }
        }
    });
    let client = Client::new(
        target(addr),
        SERVICE.into(),
        UUID,
        PSK,
        transport::Tls {
            server_name: Some("localhost".into()),
            verify_name: None,
            alpn: vec![b"http/1.1".to_vec()],
            skip_cert_verify: true,
            client_fingerprint: None,
            ech: None,
        },
        true,
        None,
        None,
        ClientConfig {
            min_idle: 0,
            raw_threshold: None,
            initial_padding: super::client::InitialPadding::Always,
            ..Default::default()
        },
    )
    .unwrap();
    timeout(Duration::from_secs(15), async {
        for i in 0..5 {
            let dest = if i % 2 == 0 {
                echo.addr
            } else {
                echo_other.addr
            };
            let mut opened = client
                .open_tcp(target(dest), outbound::Exit::default(), b"payload")
                .await
                .unwrap();
            assert_eq!(
                opened.source,
                if i == 0 {
                    CarrierSource::Cold
                } else {
                    CarrierSource::Recycled
                }
            );
            opened.opened.flow.shutdown().await.unwrap();
            let mut result = Vec::new();
            opened.opened.flow.read_to_end(&mut result).await.unwrap();
            assert_eq!(result, b"payload");
            assert!(!opened.opened.flow.peer_trailer().is_empty());
            assert!(opened.finish(true).await.unwrap());
        }
        let opened = client
            .open_tcp(target(echo.addr), outbound::Exit::default(), b"cancel")
            .await
            .unwrap();
        assert_eq!(opened.source, CarrierSource::Recycled);
        drop(opened); // no clean receipt; cannot be inserted into pool
        let mut opened = client
            .open_tcp(target(echo.addr), outbound::Exit::default(), b"next")
            .await
            .unwrap();
        assert_eq!(opened.source, CarrierSource::Cold);
        opened.opened.flow.shutdown().await.unwrap();
        let mut result = Vec::new();
        opened.opened.flow.read_to_end(&mut result).await.unwrap();
        assert_eq!(result, b"next");
        assert!(opened.finish(true).await.unwrap());
        // The common outbound adapter drives the terminal decision even if
        // the application retains the exhausted stream and never reads again.
        use outbound::Outbound as _;
        let trace = outbound::timing::Trace::default();
        let mut connected = trace
            .scope(client.connect_tcp_with_info(&target(echo.addr), outbound::Exit::default()))
            .await
            .unwrap();
        let opening = trace.snapshot().remote;
        assert_eq!(opening.len(), 1);
        assert_eq!(opening[0].stages[0].name, "tcp-connect");
        assert_eq!(opening[0].stages[0].duration_ms, 3.0);
        connected.io.write_all(b"receipt").await.unwrap();
        connected.io.shutdown().await.unwrap();
        let mut data = Vec::new();
        connected.io.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"receipt");
        let final_records = trace.snapshot().remote;
        assert_eq!(final_records.len(), 1);
        assert_eq!(final_records[0].measurement_id, opening[0].measurement_id);
        assert_eq!(final_records[0].stages[0].duration_ms, 3.0);
        assert_eq!(final_records[0].attributes["resolvedFamily"], 1.0);
        assert!(final_records[0].attributes.contains_key("sampleFlags"));
        connected.info.mark_flow_complete();
        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut next = client
            .open_tcp(target(echo.addr), outbound::Exit::default(), b"next")
            .await
            .unwrap();
        assert_eq!(next.source, CarrierSource::Recycled);
        drop(connected);
        let draining = {
            let handler = handler.clone();
            tokio::spawn(async move { handler.wait_drained().await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!draining.is_finished());
        next.opened.flow.write_all(b" during drain").await.unwrap();
        next.opened.flow.shutdown().await.unwrap();
        let mut data = Vec::new();
        next.opened.flow.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"next during drain");
        assert!(!next.finish(true).await.unwrap());
        assert!(draining.await.unwrap());
    })
    .await
    .unwrap();
    listener_task.abort();
    relay.abort();
}

async fn delayed_listener() -> (
    SocketAddr,
    tokio::task::JoinHandle<(BoxStream, super::carrier::OpenContext)>,
) {
    gated_listener(None, SETTINGS).await
}

async fn gated_listener(
    gate: Option<tokio::sync::oneshot::Receiver<()>>,
    settings: CarrierSettings,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<(BoxStream, super::carrier::OpenContext)>,
) {
    let (tls, _) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (tcp, _) = socket.accept().await.unwrap();
        let tls = tls.accept(Box::new(tcp)).await.unwrap();
        let auth = ServerAuth::accept_standalone(
            tls,
            SERVICE,
            DEFAULT_HANDSHAKE_PATH,
            DEFAULT_AUTH_HEADER,
            false,
            deadline(),
            |uuid| {
                if *uuid == UUID {
                    vec![(0usize, user_key(&UUID, &PSK))]
                } else {
                    Vec::new()
                }
            },
        )
        .await
        .unwrap();
        if let Some(gate) = gate {
            gate.await.unwrap();
        }
        auth.publish(settings, deadline())
            .await
            .unwrap()
            .unwrap()
            .read_header()
            .await
            .unwrap()
            .target(deadline())
            .await
            .unwrap()
            .dispatch()
    });
    (address, task)
}

fn pending_client(
    address: SocketAddr,
    mode: Mode,
    open_timeout: Duration,
    padding: bool,
    prewarm_idle: usize,
) -> super::client::Client {
    client_with_config(
        address,
        super::client::Config {
            mode,
            min_idle: prewarm_idle,
            max_idle: prewarm_idle,
            reuse: false,
            open_timeout,
            raw_threshold: None,
            initial_padding: if padding {
                super::client::InitialPadding::Always
            } else {
                super::client::InitialPadding::Off
            },
            ..Default::default()
        },
    )
}

fn client_with_config(address: SocketAddr, config: super::client::Config) -> super::client::Client {
    super::client::Client::new(
        target(address),
        SERVICE.into(),
        UUID,
        PSK,
        transport::Tls {
            server_name: Some("localhost".into()),
            verify_name: None,
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            skip_cert_verify: true,
            client_fingerprint: None,
            ech: None,
        },
        true,
        None,
        None,
        config,
    )
    .unwrap()
}

#[test]
fn wire_lookup_requires_one_subject_before_checking_rotated_keys() {
    let binding = [3; 32];
    let ctx = context(SERVICE, &binding);
    let current = user_key(&UUID, &PSK);
    let previous = user_key(&UUID, &[2; 32]);
    let verify = |key: &Key, candidates: Vec<(usize, Key)>| {
        let proof = AuthProof::new(&UUID, key, &binding, &ctx, AuthMode::Inline, 0).unwrap();
        AUTH_OPEN_ATTEMPTS.with(|count| count.set(0));
        let result = verify_with_lookup(&binding, &ctx, *proof.bytes(), |uuid| {
            assert_eq!(uuid, &UUID);
            candidates
        });
        AUTH_OPEN_ATTEMPTS.with(|count| assert_eq!(count.get(), 2));
        if let LookupResult::Matched {
            proof: accepted, ..
        } = &result
        {
            let settings = accepted.settings(SETTINGS, AuthMode::Inline).unwrap();
            proof.parse_settings(settings, AuthMode::Inline).unwrap();
        }
        result
    };
    for key in [&current, &previous] {
        assert!(matches!(
            verify(key, vec![(1, current), (2, previous)]),
            LookupResult::Ambiguous
        ));
        assert!(matches!(
            verify(key, vec![(1, current), (1, previous)]),
            LookupResult::Matched { user: 1, .. }
        ));
    }
    assert!(matches!(
        verify(&current, vec![(1, current), (2, current)]),
        LookupResult::Ambiguous
    ));
    assert!(matches!(
        verify(&current, vec![(1, current), (1, current)]),
        LookupResult::Matched { user: 1, .. }
    ));
    assert!(matches!(
        verify(&current, vec![(1, previous)]),
        LookupResult::Invalid
    ));
    assert!(matches!(verify(&current, vec![]), LookupResult::Invalid));
    assert!(matches!(
        verify(&current, vec![(1, current)]),
        LookupResult::Matched { user: 1, .. }
    ));
    assert!(matches!(
        verify(&current, vec![(1, current), (1, previous), (1, [0; 32])]),
        LookupResult::Ambiguous
    ));
}

#[test]
fn http_handshake_authentication_ignores_body_framing_headers() {
    let binding = [2u8; 32];
    let ctx = context(SERVICE, &binding);
    let user = user_key(&UUID, &PSK);
    let proof = AuthProof::new(&UUID, &user, &binding, &ctx, AuthMode::Inline, 0).unwrap();
    let bearer = format!("Bearer {}", proof.encode_b64());
    // Even a valid proof in a reserved field must not reach credential lookup.
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONNECTION,
        proof.encode_b64().parse().unwrap(),
    );
    assert_eq!(
        authenticate_http1_request::<usize, _>(
            &headers,
            &binding,
            SERVICE,
            "CoNnEcTiOn",
            |_| panic!("reserved header was authenticated"),
        )
        .map(|_| ()),
        cage_proto::auth_header::AuthDecision::Unrecognized
    );
    for (name, value) in [
        (http::header::CONTENT_LENGTH, "0"),
        (http::header::CONTENT_LENGTH, "10"),
        (http::header::TRANSFER_ENCODING, "chunked"),
    ] {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::AUTHORIZATION, bearer.parse().unwrap());
        headers.insert(name, value.parse().unwrap());
        let outcome =
            authenticate_http1_request(&headers, &binding, SERVICE, DEFAULT_AUTH_HEADER, |uuid| {
                if *uuid == UUID {
                    vec![(0usize, user)]
                } else {
                    Vec::new()
                }
            });
        assert!(matches!(
            outcome,
            cage_proto::auth_header::AuthDecision::Accepted(_)
        ));
        let unknown = authenticate_http1_request::<usize, _>(
            &headers,
            &binding,
            SERVICE,
            DEFAULT_AUTH_HEADER,
            |_| Vec::new(),
        );
        assert_eq!(
            unknown.map(|_| ()),
            cage_proto::auth_header::AuthDecision::Unrecognized
        );
    }
}

#[tokio::test]
async fn inline_open_delivers_protected_payload_before_open_response() {
    {
        let (acceptor, _) = tls_pair(b"http/1.1");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dest = target(addr);
        let client = pending_client(addr, Mode::Tcp, OPEN_TIMEOUT, false, 0);
        let check = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(Box::new(tcp)).await.unwrap();
            assert_eq!(tls.alpn(), Some(&b"http/1.1"[..]));
            let auth = ServerAuth::accept_standalone(
                tls,
                SERVICE,
                DEFAULT_HANDSHAKE_PATH,
                DEFAULT_AUTH_HEADER,
                false,
                deadline(),
                |uuid| {
                    if *uuid == UUID {
                        vec![(0usize, user_key(&UUID, &PSK))]
                    } else {
                        Vec::new()
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(auth.mode, AuthMode::Inline);
            // Without sending CarrierSettings yet, decrypting the initial records
            // proves the client sent HTTP auth + protected OPEN + protected payload in 1 flight.
            let Some(carrier) = auth.publish(SETTINGS, deadline()).await.unwrap() else {
                panic!("expected carrier");
            };
            let opening = carrier
                .read_header()
                .await
                .unwrap()
                .target(deadline())
                .await
                .unwrap();
            assert_eq!(opening.open.target.as_ref(), Some(&dest));
            let (mut raw, _) = opening.dispatch();
            let mut hello = [0; 5];
            raw.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"hello");
        };
        // The server deliberately sends no OpenResponse after decrypting initial records.
        let (_, result) = timeout(OPEN_TIMEOUT, async {
            tokio::join!(
                check,
                client.open_tcp(dest.clone(), outbound::Exit::default(), b"hello")
            )
        })
        .await
        .unwrap();
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn pending_chunked_budget_is_cumulative_and_writer_wakes_without_application_read() {
    use outbound::{
        Outbound as _,
        confirmation::{Policy, scope},
    };
    for padding in [false, true] {
        timeout(Duration::from_secs(5), async {
            let (address, server) = delayed_listener().await;
            let client = pending_client(address, Mode::TcpChunked, OPEN_TIMEOUT, padding, 0);
            // The early budget spans the protected and ordinary phases.
            let initial = vec![0x71; 16];
            let dest = target(address);
            let mut connected = scope(
                Policy::PipelinedPending,
                client.connect_tcp_with_initial(&dest, outbound::Exit::default(), &initial),
            )
            .await
            .unwrap();
            let confirm = connected
                .info
                .take_remote_confirm()
                .expect("pending result");
            assert!(connected.info.initial_upload_consumed());
            let (permit_tx, permit_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, context) = server.await.unwrap();
                let mut initial_wire = vec![0; EARLY_BUDGET];
                stream.read_exact(&mut initial_wire).await.unwrap();
                assert!(
                    timeout(Duration::from_millis(25), stream.read_u8())
                        .await
                        .is_err()
                );
                permit_tx.send(()).unwrap();
                let response = OpenResponse {
                    seq: 1,
                    status: 0,
                    flags: 0,
                    dns_us: 0,
                    connect_us: 0,
                    load: 0,
                    pad_len: 0,
                };
                stream.write_all(&response.encode()).await.unwrap();
                stream.flush().await.unwrap();
                let mut flow = context
                    .wrap(
                        outbound::with_read_prefix(stream, initial_wire),
                        response,
                        None,
                    )
                    .flow;
                let mut payload = Vec::new();
                flow.read_to_end(&mut payload).await.unwrap();
                assert_eq!(payload.len(), 16 + 80 * 1024);
                assert!(payload.iter().all(|b| *b == 0x71));
                flow.write_all(b"ok").await.unwrap();
                flow.shutdown().await.unwrap();
                flow.finish_server(true, None, OPEN_TIMEOUT).await.unwrap();
            });
            let writer = async {
                connected
                    .io
                    .write_all(&vec![0x71; 80 * 1024])
                    .await
                    .unwrap();
                connected.io.shutdown().await.unwrap();
            };
            let observer = async {
                permit_rx.await.unwrap();
                confirm.await.unwrap().unwrap();
            };
            // No read from the application until the complete upload succeeds.
            tokio::join!(writer, observer);
            let mut download = Vec::new();
            connected.io.read_to_end(&mut download).await.unwrap();
            assert_eq!(download, b"ok");
            server.await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn pending_response_wakes_budget_blocked_writer_after_read_is_canceled() {
    use outbound::{
        Outbound as _,
        confirmation::{Policy, scope},
    };
    use std::{
        pin::Pin,
        task::{Context, Poll, Wake, Waker},
    };
    use tokio::io::ReadBuf;
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    timeout(OPEN_TIMEOUT, async {
        let (address, server) = delayed_listener().await;
        let client = pending_client(address, Mode::Tcp, OPEN_TIMEOUT, false, 0);
        let mut connected = scope(
            Policy::PipelinedPending,
            client.connect_tcp_with_initial(&target(address), outbound::Exit::default(), &[]),
        )
        .await
        .unwrap();
        let confirm = connected.info.take_remote_confirm().unwrap();
        let (allow, allowed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = server.await.unwrap();
            allowed.await.unwrap();
            stream
                .write_all(
                    &OpenResponse {
                        seq: 1,
                        status: 0,
                        flags: 0,
                        dns_us: 0,
                        connect_us: 0,
                        load: 0,
                        pad_len: 0,
                    }
                    .encode(),
                )
                .await
                .unwrap();
            stream.flush().await.unwrap();
            stream
        });
        connected
            .io
            .write_all(&vec![7; EARLY_BUDGET])
            .await
            .unwrap();
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let writer = Waker::from(counter.clone());
        let canceled_reader = Waker::from(Arc::new(Counter(AtomicUsize::new(0))));
        assert!(matches!(
            Pin::new(&mut *connected.io).poll_write(&mut Context::from_waker(&writer), b"x"),
            Poll::Pending
        ));
        // Simulate a read that is polled once and then canceled. Its waker
        // was the last one registered with the independent result receiver.
        assert!(matches!(
            Pin::new(&mut *connected.io).poll_read(
                &mut Context::from_waker(&canceled_reader),
                &mut ReadBuf::new(&mut [0; 1])
            ),
            Poll::Pending
        ));
        counter.0.store(0, Ordering::Relaxed);
        allow.send(()).unwrap();
        confirm.await.unwrap().unwrap();
        while counter.0.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
        drop(server.await.unwrap());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_raw_half_close_after_initial_protected_payload() {
    use outbound::{
        Outbound as _,
        confirmation::{Policy, scope},
    };
    timeout(Duration::from_secs(5), async {
        let (address, server) = delayed_listener().await;
        let client = pending_client(address, Mode::Tcp, OPEN_TIMEOUT, false, 0);
        let dest = target(address);
        let mut connected = scope(
            Policy::PipelinedPending,
            client.connect_tcp_with_initial(&dest, outbound::Exit::default(), b"head"),
        )
        .await
        .unwrap();
        let confirm = connected.info.take_remote_confirm().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = server.await.unwrap();
            let mut head = [0; 4];
            stream.read_exact(&mut head).await.unwrap();
            assert_eq!(&head, b"head");
            let response = OpenResponse {
                seq: 1,
                status: 0,
                flags: 0,
                dns_us: 0,
                connect_us: 0,
                load: 0,
                pad_len: 0,
            };
            stream.write_all(&response.encode()).await.unwrap();
            stream.flush().await.unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"tail");
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        connected.io.write_all(b"tail").await.unwrap();
        connected.io.shutdown().await.unwrap();
        confirm.await.unwrap().unwrap();
        let mut payload = Vec::new();
        connected.io.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"ok");
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_confirmation_refusal_and_timeout_do_not_require_read() {
    use outbound::{
        Outbound as _,
        confirmation::{Policy, scope},
    };
    for reject in [true, false] {
        timeout(Duration::from_secs(5), async {
            let (address, server) = delayed_listener().await;
            let client = pending_client(
                address,
                Mode::TcpChunked,
                Duration::from_millis(200),
                false,
                0,
            );
            let dest = target(address);
            let mut connected = scope(
                Policy::PipelinedPending,
                client.connect_tcp_with_info(&dest, outbound::Exit::default()),
            )
            .await
            .unwrap();
            let confirm = connected.info.take_remote_confirm().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = server.await.unwrap();
                if reject {
                    let response = OpenResponse {
                        seq: 1,
                        status: Status::Refused as u8,
                        flags: 0,
                        dns_us: 0,
                        connect_us: 0,
                        load: 0,
                        pad_len: 0,
                    };
                    stream.write_all(&response.encode()).await.unwrap();
                    stream.flush().await.unwrap();
                } else {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
            let error = confirm.await.unwrap().unwrap_err();
            let expected = if reject {
                io::ErrorKind::ConnectionRefused
            } else {
                io::ErrorKind::TimedOut
            };
            assert_eq!(error.kind(), expected);
            assert_eq!(
                connected.io.write_all(b"late").await.unwrap_err().kind(),
                expected
            );
            server.abort();
        })
        .await
        .unwrap();
    }
}

pub(crate) const SUCCESS: OpenResponse = OpenResponse {
    seq: 1,
    status: 0,
    flags: 0,
    dns_us: 0,
    connect_us: 0,
    load: 0,
    pad_len: 0,
};

#[tokio::test]
async fn full_chunked_upload_can_finish_before_settings_or_between_settings_and_success() {
    use outbound::{
        Outbound as _,
        confirmation::{Policy, scope},
    };
    for before_settings in [true, false] {
        timeout(OPEN_TIMEOUT, async {
            let (release, wait) = tokio::sync::oneshot::channel();
            let (addr, server) = gated_listener(Some(wait), SETTINGS).await;
            let client = pending_client(addr, Mode::TcpChunked, OPEN_TIMEOUT, false, 0);
            let mut connected = scope(
                Policy::PipelinedPending,
                client.connect_tcp_with_info(&target(addr), outbound::Exit::default()),
            )
            .await
            .unwrap();
            let confirm = connected.info.take_remote_confirm().unwrap();
            let mut release = Some(release);
            if !before_settings {
                release.take().unwrap().send(()).unwrap();
            }
            let server = tokio::spawn(async move {
                let (mut stream, _) = server.await.unwrap();
                let mut request = vec![0; EARLY_BUDGET + 4];
                stream.read_exact(&mut request).await.unwrap();
                super::early::validate_chunked_prefix(&request).unwrap();
                assert_eq!(&request[EARLY_BUDGET..], control(FIN, 0, &[]));
                assert!(!super::early::protected(&*stream));
                stream.write_all(&SUCCESS.encode()).await.unwrap();
                stream.write_all(&control(FIN, 0, &[])).await.unwrap();
                stream.write_all(&control(RETIRE, 0, &[0])).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            // In the second case the first 16 records may all be protected, but
            // the same byte budget and FIN reserve survive a mid-upload switch.
            for _ in 0..16 {
                connected.io.write_all(&[0x61; 4092]).await.unwrap();
            }
            connected.io.shutdown().await.unwrap();
            if let Some(release) = release {
                release.send(()).unwrap();
            }
            confirm.await.unwrap().unwrap();
            assert_eq!(connected.io.read(&mut [0]).await.unwrap(), 0);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn raw_and_udp_can_close_before_settings_and_still_receive_the_response() {
    use outbound::{
        Outbound as _,
        confirmation::{Policy, scope},
    };
    for mode in [Mode::Tcp, Mode::UdpFixed, Mode::UdpMulti] {
        timeout(OPEN_TIMEOUT, async {
            let (release, wait) = tokio::sync::oneshot::channel();
            let settings = CarrierSettings {
                capabilities: SETTINGS.capabilities | UDP_MULTI,
                ..SETTINGS
            };
            let (addr, server) = gated_listener(Some(wait), settings).await;
            let client = pending_client(addr, Mode::Tcp, OPEN_TIMEOUT, false, 0);
            let dest = target(addr);
            let server = tokio::spawn(async move {
                let (mut stream, context) = server.await.unwrap();
                assert_eq!(context.open.mode, mode);
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await.unwrap();
                assert!(bytes.ends_with(b"hello"));
                if mode.is_udp() {
                    assert_eq!(
                        super::udp::frame_len(&bytes, mode == Mode::UdpMulti).unwrap(),
                        bytes.len()
                    );
                }
                stream.write_all(&SUCCESS.encode()).await.unwrap();
                stream.write_all(&bytes).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            if mode.is_udp() {
                let assoc = scope(
                    Policy::PipelinedPending,
                    client.open_datagrams(
                        (mode == Mode::UdpFixed).then_some(dest.clone()),
                        outbound::Exit::default(),
                    ),
                )
                .await
                .unwrap();
                assoc.io.send_to(&dest, b"hello").await.unwrap();
                assoc.io.shutdown_send().await.unwrap();
                release.send(()).unwrap();
                assoc
                    .info
                    .take_remote_confirm()
                    .unwrap()
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    assoc.io.recv_from().await.unwrap(),
                    (dest, b"hello".to_vec())
                );
            } else {
                let mut connected = scope(
                    Policy::PipelinedPending,
                    client.connect_tcp_with_initial(&dest, outbound::Exit::default(), b"hello"),
                )
                .await
                .unwrap();
                connected.io.shutdown().await.unwrap();
                release.send(()).unwrap();
                connected
                    .info
                    .take_remote_confirm()
                    .unwrap()
                    .await
                    .unwrap()
                    .unwrap();
                let mut reply = Vec::new();
                connected.io.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"hello");
            }
            server.await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn udp_initial_reaches_peer_once_before_open_ok_including_wrapped_outbounds() {
    use outbound::{Exit, Outbound, UdpAssociation};
    for association in [UdpAssociation::Fixed, UdpAssociation::Multi] {
        for wrapped in [false, true] {
            timeout(OPEN_TIMEOUT, async {
                let settings = CarrierSettings {
                    capabilities: SETTINGS.capabilities | UDP_MULTI,
                    ..SETTINGS
                };
                let (addr, server) = gated_listener(None, settings).await;
                let client: Arc<dyn Outbound> = Arc::new(pending_client(
                    addr,
                    Mode::TcpChunked,
                    OPEN_TIMEOUT,
                    false,
                    0,
                ));
                let client: Arc<dyn Outbound> = if wrapped {
                    Arc::new(outbound::Marked::new(client, 0).unwrap())
                } else {
                    client
                };
                let dest = target("127.0.0.1:53".parse().unwrap());
                let (mode, payload, wire) = match association {
                    UdpAssociation::Fixed => (Mode::UdpFixed, &b""[..], vec![0, 0]),
                    UdpAssociation::Multi => (
                        Mode::UdpMulti,
                        &b"dns"[..],
                        vec![0, 3, 1, 127, 0, 0, 1, 0, 53, b'd', b'n', b's'],
                    ),
                };
                let mut dial =
                    client.connect_udp_with_initial(association, &dest, Exit::default(), payload);
                let read = async {
                    let (mut stream, context) = server.await.unwrap();
                    assert_eq!(context.open.mode, mode);
                    let mut frame = vec![0; wire.len()];
                    stream.read_exact(&mut frame).await.unwrap();
                    assert_eq!(frame, wire);
                    if !wrapped {
                        assert!(super::early::protected(&*stream));
                    }
                    stream
                };
                let mut stream = tokio::select! {
                    result = &mut dial => panic!("published before OPEN_OK: {:?}", result.err()),
                    stream = read => stream,
                };
                stream.write_all(&SUCCESS.encode()).await.unwrap();
                stream.write_all(&wire).await.unwrap();
                stream.flush().await.unwrap();
                let connected = dial.await.unwrap();
                assert!(connected.info.initial_upload_consumed());
                assert_eq!(
                    connected.io.recv_from().await.unwrap(),
                    (dest, payload.to_vec())
                );
                connected.io.shutdown_send().await.unwrap();
                assert_eq!(stream.read_to_end(&mut Vec::new()).await.unwrap(), 0);
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn udp_session_can_send_before_settings_and_reports_refusal() {
    use outbound::Outbound as _;
    timeout(OPEN_TIMEOUT, async {
        let (release, wait) = tokio::sync::oneshot::channel();
        let (addr, server) = gated_listener(
            Some(wait),
            CarrierSettings {
                capabilities: SETTINGS.capabilities | UDP_MULTI,
                ..SETTINGS
            },
        )
        .await;
        let client = pending_client(addr, Mode::TcpChunked, OPEN_TIMEOUT, false, 0);
        let session = client.udp_session(outbound::Exit::default()).await.unwrap();
        session.send_to(&target(addr), b"abc").await.unwrap();
        release.send(()).unwrap();
        let (mut stream, _) = server.await.unwrap();
        let mut bytes = [0; 12];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes[9..], b"abc");
        let refusal = OpenResponse {
            status: Status::PolicyDenied as u8,
            flags: NO_TARGET_ATTEMPT,
            ..SUCCESS
        };
        stream.write_all(&refusal.encode()).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(
            session.recv_from().await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_initial_switches_at_the_budget_and_defers_larger_frames_without_splitting() {
    use outbound::{Exit, Outbound as _, UdpAssociation};
    for extra in [0, 1] {
        timeout(OPEN_TIMEOUT, async {
            let settings = CarrierSettings {
                capabilities: SETTINGS.capabilities | UDP_MULTI,
                ..SETTINGS
            };
            let (addr, server) = gated_listener(None, settings).await;
            let client = pending_client(addr, Mode::Tcp, OPEN_TIMEOUT, false, 0);
            let dest = Target {
                host: format!("{}abcdefghijklmnopqrs.com", "a".repeat(extra)),
                port: 53,
            };
            let peer = async {
                let (mut stream, _) = server.await.unwrap();
                if extra != 0 {
                    stream.write_all(&SUCCESS.encode()).await.unwrap();
                    stream.flush().await.unwrap();
                }
                let mut frame = vec![0; EARLY_BUDGET + extra];
                stream.read_exact(&mut frame).await.unwrap();
                assert_eq!(super::udp::frame_len(&frame, true).unwrap(), frame.len());
                assert_eq!(&frame[29 + extra..], &[1; 65_507]);
                if extra == 0 {
                    stream.write_all(&SUCCESS.encode()).await.unwrap();
                    stream.flush().await.unwrap();
                }
                assert_eq!(stream.read_to_end(&mut Vec::new()).await.unwrap(), 0);
            };
            let send = async {
                let assoc = client
                    .connect_udp_with_initial(
                        UdpAssociation::Multi,
                        &dest,
                        Exit::default(),
                        &[1; 65_507],
                    )
                    .await
                    .unwrap();
                assert!(assoc.info.initial_upload_consumed());
                assoc.io.shutdown_send().await.unwrap();
            };
            tokio::join!(peer, send);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn idle_upload_stays_protected_through_settings_and_success() {
    use outbound::{
        Outbound as _,
        confirmation::{Policy, scope},
    };
    timeout(OPEN_TIMEOUT, async {
        for drain in [false, true] {
            let settings = if drain {
                CarrierSettings {
                    flags: DRAINING,
                    ttl: 0,
                    capabilities: 0,
                    ..SETTINGS
                }
            } else {
                SETTINGS
            };
            let (addr, server) = gated_listener(None, settings).await;
            let client = pending_client(addr, Mode::Tcp, OPEN_TIMEOUT, false, 0);
            let mut connected = scope(
                Policy::PipelinedPending,
                client.connect_tcp_with_info(&target(addr), outbound::Exit::default()),
            )
            .await
            .unwrap();
            let (mut stream, _) = server.await.unwrap();
            let confirm = connected.info.take_remote_confirm().unwrap();
            assert!(
                timeout(Duration::from_millis(30), stream.read_u8())
                    .await
                    .is_err()
            );
            assert!(super::early::protected(&*stream));
            if drain {
                let denied = OpenResponse {
                    status: Status::Draining as u8,
                    flags: NO_TARGET_ATTEMPT,
                    ..SUCCESS
                };
                stream.write_all(&denied.encode()).await.unwrap();
                stream.flush().await.unwrap();
                confirm.await.unwrap().unwrap_err();
                assert!(super::early::protected(&*stream));
            } else {
                stream.write_all(&SUCCESS.encode()).await.unwrap();
                stream.flush().await.unwrap();
                confirm.await.unwrap().unwrap();
                assert!(
                    timeout(Duration::from_millis(40), stream.read_u8())
                        .await
                        .is_err()
                );
                assert!(super::early::protected(&*stream));
                connected.io.write_all(b"x").await.unwrap();
                connected.io.flush().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), b'x');
                assert!(!super::early::protected(&*stream));
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn open_response_coalesces_header_and_padding_into_single_write() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct WriteRecorder {
        writes: Vec<Vec<u8>>,
    }
    impl tokio::io::AsyncWrite for WriteRecorder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let resp = OpenResponse {
        pad_len: 96,
        ..SUCCESS
    };
    let mut recorder = WriteRecorder { writes: Vec::new() };
    resp.write(&mut recorder).await.unwrap();
    assert_eq!(
        recorder.writes.len(),
        1,
        "OpenResponse header and padding must coalesce into one write call"
    );
    assert_eq!(recorder.writes[0].len(), RESPONSE_LEN + 96);
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn rfc_section_9_1_all_test_vectors() {
    use ring::{hkdf, hmac};

    // §9.1.1 Common inputs, intermediate KDF outputs, CarrierSettings, early records, and OpenResponse
    let uuid = [0x07u8; 16];
    let psk = [0x09u8; 32];
    let binding = [0x02u8; 32];
    let ctx = context("test", &binding);
    assert_eq!(
        to_hex(&ctx),
        "54c62cc94edd3221dd41b4b04e503fd9a87104ad4fc51db74b01ada62b786ab5"
    );
    let ukey = user_key(&uuid, &psk);
    assert_eq!(
        to_hex(&ukey),
        "64f715654976d07b8fcfe3a0f66e35b5a5297471f2be743b8fefc9dbce616416"
    );
    let prk_tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &binding), &ukey);
    assert_eq!(
        to_hex(prk_tag.as_ref()),
        "610301f86a7f459a929a2320ba6cb38493d3f1057768778f7a4297ebe10fd2f3"
    );
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk_tag.as_ref());
    let auth_key: Key = cage_proto::crypto::expand(&prk, &[b"CWIR1a", &ctx]);
    let settings_key: Key = cage_proto::crypto::expand(&prk, &[b"CWIR1p", &ctx]);
    let early_key: Key = cage_proto::crypto::expand(&prk, &[b"CWIR1e", &ctx]);
    assert_eq!(
        to_hex(&auth_key),
        "ba570cceb4a2ec6bc634b0213273b024a01b3b337061d121bbb21adfe0760b1a"
    );
    assert_eq!(
        to_hex(&settings_key),
        "5953250613fb58e2c6164f514e55f2f85442e30edbfd266f9734cb036f510304"
    );
    assert_eq!(
        to_hex(&early_key),
        "66337f838733de8555338137bccb18be4959840342778318b96c72ba7b1bfbef"
    );
    assert_eq!(
        to_hex(&uid_mask(&binding, &ctx)),
        "e8f70f2089fe4da7d8368fea1a8d3212"
    );

    let proof = AuthProof::new(&uuid, &ukey, &binding, &ctx, AuthMode::Inline, 0).unwrap();
    assert_eq!(proof.derived_keys(), (&settings_key, &early_key));
    assert_eq!(
        to_hex(&proof.bytes()[..16]),
        "eff008278ef94aa0df3188ed1d8a3515"
    );
    assert_eq!(
        to_hex(proof.bytes()),
        "eff008278ef94aa0df3188ed1d8a3515b72a8a4e1f1f523465595d52fa77d8e1a1ce4078"
    );
    assert_eq!(
        proof.encode_b64(),
        "7_AIJ475SqDfMYjtHYo1Fbcqik4fH1I0ZVldUvp32OGhzkB4"
    );

    let draining_settings = CarrierSettings {
        flags: DRAINING,
        capabilities: 0,
        ttl: 0,
        max_flows: 128,
        max_age: 900,
        pad_len: 0,
    };
    let draining_bytes = proof.settings(draining_settings, AuthMode::Inline).unwrap();
    assert_eq!(
        to_hex(&draining_bytes),
        "0101000000000080000003840000001ff03b5211d38676dec00e0d7fa247"
    );
    assert_eq!(
        proof
            .parse_settings(draining_bytes, AuthMode::Inline)
            .unwrap(),
        draining_settings
    );

    let open_9_1_1 = OpenRequest {
        seq: 1,
        mode: Mode::TcpChunked,
        pad_len: 0,
        flags: 0,
        target: Some(Target {
            host: "1.1.1.1".into(),
            port: 443,
        }),
    };
    let ok_resp = OpenResponse {
        seq: 1,
        status: 0x00,
        pad_len: 255,
        flags: 0,
        dns_us: u32::MAX,
        connect_us: 0,
        load: 0,
    };
    assert_eq!(
        to_hex(&ok_resp.encode()),
        "0000000100ff0000ffffffff0000000000"
    );
    let mut ok_wire = ok_resp.encode().to_vec();
    ok_wire.resize(RESPONSE_LEN + 255, 0);
    let parsed_ok = OpenResponse::read(&mut ok_wire.as_slice(), &open_9_1_1, SETTINGS)
        .await
        .unwrap();
    assert_eq!(
        (parsed_ok.status, parsed_ok.pad_len, parsed_ok.dns_us, parsed_ok.connect_us),
        (0, 255, u32::MAX, 0)
    );

    let err_resp = OpenResponse {
        seq: 1,
        status: 0x06,
        pad_len: 0,
        flags: 0,
        dns_us: u32::MAX,
        connect_us: u32::MAX,
        load: 0,
    };
    assert_eq!(
        to_hex(&err_resp.encode()),
        "0000000106000000ffffffffffffffff00"
    );
    let parsed_err = OpenResponse::read(&mut err_resp.encode().as_slice(), &open_9_1_1, SETTINGS)
        .await
        .unwrap();
    assert_eq!(parsed_err.status, 0x06);

    // §9.1.2 UDP_MULTI initial flow vector
    let binding_udp = [0x03u8; 32];
    let ctx_udp = context("test", &binding_udp);
    let proof_udp = AuthProof::new(&uuid, &ukey, &binding_udp, &ctx_udp, AuthMode::Inline, 0).unwrap();
    assert_eq!(
        to_hex(proof_udp.bytes()),
        "d607d155fafb031364f3492b346724d9d7401d6c15ae533a95dcd3f2ba24943091f62776"
    );
    let settings_udp = CarrierSettings {
        flags: 0,
        capabilities: UDP_MULTI,
        ttl: 75,
        max_flows: 128,
        max_age: 900,
        pad_len: 0,
    };
    let settings_udp_bytes = proof_udp.settings(settings_udp, AuthMode::Inline).unwrap();
    assert_eq!(
        to_hex(&settings_udp_bytes),
        "01000010004b008000000384000066c1788878767c21338804105e86c6cd"
    );
    let mut tx_udp = proof_udp.records(&ctx_udp);
    let mut rx_udp = proof_udp.records(&ctx_udp);
    for (plain_hex, expected_hex) in [
        (
            "00000001030300000000aabbcc",
            "000db722cf159bfa45a1e15e2c459c0c511fbf4064b27c312952c2fbd0cf25",
        ),
        (
            "000201010101010035abcd",
            "000ba48afeed4ece8d6222eca6cfebb37323514a1f266b6ef97dce9d76",
        ),
        ("", "0000bf1959d7af7e6e2295d9bdf1323dbaf8"),
    ] {
        let plain = unhex(plain_hex);
        let mut sealed = Vec::new();
        tx_udp.seal(&plain, &mut sealed).unwrap();
        assert_eq!(to_hex(&sealed), expected_hex);
        let mut body = sealed[2..].to_vec();
        rx_udp.open(&mut body).unwrap();
        assert_eq!(body, plain);
    }

    // §9.1.3 Standard UUID vector (00112233-4455-4677-8899-aabbccddeeff)
    let std_uuid: [u8; 16] = unhex("00112233445546778899aabbccddeeff").try_into().unwrap();
    let std_ukey = user_key(&std_uuid, &psk);
    let std_proof = AuthProof::new(&std_uuid, &std_ukey, &binding, &ctx, AuthMode::Inline, 0).unwrap();
    assert_eq!(
        to_hex(std_proof.bytes()),
        "e8e62d13cdab0bd050af2551d650dced5cb87d3db61ac3377df51b4256eb2557f6107a64"
    );

    // §9.1.4 Chunked TCP early-FIN vector
    let binding_fin = [0x04u8; 32];
    let ctx_fin = context("test", &binding_fin);
    let proof_fin = AuthProof::new(&uuid, &ukey, &binding_fin, &ctx_fin, AuthMode::Inline, 0).unwrap();
    assert_eq!(
        to_hex(proof_fin.bytes()),
        "d41518039a3bfd9a3eb9f3566df0542d3409a6e7948b82722b4afa689d412cc9115d2e57"
    );
    let mut tx_fin = proof_fin.records(&ctx_fin);
    let mut r0 = Vec::new();
    tx_fin.seal(&unhex("00000001000000000007010101010101bb"), &mut r0).unwrap();
    assert_eq!(
        to_hex(&r0),
        "00114f7a77c9e2ac82e7ef2ae56d6e1c81c2969e2919847098f782e0f40e5cf33ec1f2"
    );
    let mut r1 = Vec::new();
    tx_fin.seal(&unhex("0000000568656c6c6f"), &mut r1).unwrap();
    assert_eq!(
        to_hex(&r1),
        "00095a92e206654d44f80fdfea5aa110b2e943750815fdfb8171e4"
    );
    let mut r2 = Vec::new();
    tx_fin.seal_fin(&mut r2).unwrap();
    assert_eq!(to_hex(&r2), "00041937d811aeea7bfbc8a397ddb9bcde45f49e5d2f");
}

fn forge_raw_auth_header(
    uuid: &[u8; 16],
    user: &Key,
    binding: &Key,
    ctx: &Key,
    mut meta: [u8; 4],
) -> [u8; AUTH_LEN] {
    use ring::hkdf;
    let mask = uid_mask(binding, ctx);
    let masked = xor_uuid(uuid, &mask);
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, binding).extract(user);
    let auth_key: Key = cage_proto::crypto::expand(&prk, &[b"CWIR1a", ctx]);
    let tag = cage_proto::crypto::seal_auth_meta_in_place(
        &auth_key,
        &cage_proto::crypto::token_aad(ctx, &masked),
        &mut meta,
    );
    let mut out = [0u8; AUTH_LEN];
    out[..16].copy_from_slice(&masked);
    out[16..20].copy_from_slice(&meta);
    out[20..].copy_from_slice(tag.as_ref());
    out
}

#[test]
fn three_stage_auth_and_primary_psk_validation() {
    use cage_proto::auth_header::{AuthDecision, encode_auth_token};
    let (handler, users) = test_handler(super::server::Limits::default());
    let prev_psk = [0x22u8; 32];
    users
        .sync(
            2,
            vec![
                inbound::UserEntry {
                    user_id: "alice".into(),
                    uuid: UUID,
                    password: "09".repeat(32).into(),
                    previous_password: Some("22".repeat(32).into()),
                    vless_vision: false,
                    rate_limit: None,
                    max_connections: None,
                },
                // SEC-07: invalid primary password must reject the entry rather than promoting previous_password.
                inbound::UserEntry {
                    user_id: "bob-bad-primary".into(),
                    uuid: [0x08; 16],
                    password: "not-a-valid-wire-psk".into(),
                    previous_password: Some("22".repeat(32).into()),
                    vless_vision: false,
                    rate_limit: None,
                    max_connections: None,
                },
            ],
        )
        .unwrap();

    let binding = [0x55u8; 32];
    let ctx = context(SERVICE, &binding);
    let uri: http::Uri = DEFAULT_HANDSHAKE_PATH.parse().unwrap();

    // SEC-07 check: bob's previous_password must NOT authenticate as Stage 2 or Stage 3.
    let bob_prev_key = user_key(&[0x08; 16], &prev_psk);
    let bob_proof = AuthProof::new(&[0x08; 16], &bob_prev_key, &binding, &ctx, AuthMode::Inline, 0).unwrap();
    let mut bob_headers = http::HeaderMap::new();
    bob_headers.insert(
        http::header::AUTHORIZATION,
        encode_auth_token(DEFAULT_AUTH_HEADER, bob_proof.bytes())
            .parse()
            .unwrap(),
    );
    assert_eq!(
        handler.decide_http1(&uri, &bob_headers, &binding).map(|_| ()),
        AuthDecision::Unrecognized
    );

    // Stage 3: Both primary and previous_password for alice are Accepted when AuthMeta is valid.
    for key in [user_key(&UUID, &PSK), user_key(&UUID, &prev_psk)] {
        let proof = AuthProof::new(&UUID, &key, &binding, &ctx, AuthMode::Standby, 2048).unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            encode_auth_token(DEFAULT_AUTH_HEADER, proof.bytes())
                .parse()
                .unwrap(),
        );
        assert!(matches!(
            handler.decide_http1(&uri, &headers, &binding),
            AuthDecision::Accepted(_)
        ));
        // Wrong path must stay Stage 1 Unrecognized even with a valid credential.
        let wrong_uri: http::Uri = "/other".parse().unwrap();
        assert_eq!(
            handler.decide_http1(&wrong_uri, &headers, &binding).map(|_| ()),
            AuthDecision::Unrecognized
        );
    }

    // Stage 2: Real key (primary or previous) encrypted invalid AuthMeta -> RecognizedInvalid.
    let alice_key = user_key(&UUID, &PSK);
    for bad_meta in [
        [2, 1, 0, 0],    // version != 1
        [1, 2, 0, 0],    // unknown auth_flags = 0x02
        [1, 0xff, 0, 0], // unknown auth_flags = 0xff
        [1, 0, 8, 1],    // STANDBY pad_len = 2049 > 2048
        [1, 1, 0, 1],    // INITIAL_OPEN pad_len = 1 != 0
    ] {
        let raw = forge_raw_auth_header(&UUID, &alice_key, &binding, &ctx, bad_meta);
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            encode_auth_token(DEFAULT_AUTH_HEADER, &raw).parse().unwrap(),
        );
        assert_eq!(
            handler.decide_http1(&uri, &headers, &binding).map(|_| ()),
            AuthDecision::RecognizedInvalid,
            "bad_meta={bad_meta:?}"
        );
        assert!(handler.try_authenticate_http1(&uri, &headers, &binding).is_none());
    }

    // Duplicate-UUID subject ambiguity must classify as Stage 1 Unrecognized.
    let valid_raw = *AuthProof::new(&UUID, &alice_key, &binding, &ctx, AuthMode::Inline, 0)
        .unwrap()
        .bytes();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        encode_auth_token(DEFAULT_AUTH_HEADER, &valid_raw)
            .parse()
            .unwrap(),
    );
    let dup_decision = authenticate_http1_request(
        &headers,
        &binding,
        SERVICE,
        DEFAULT_AUTH_HEADER,
        |_| vec![(1usize, alice_key), (2usize, user_key(&UUID, &prev_psk))],
    );
    assert_eq!(dup_decision.map(|_| ()), AuthDecision::Unrecognized);
}

#[tokio::test]
async fn standalone_returns_default_404_on_valid_http1_and_closes_on_malformed() {
    use super::server::{Limits, Listener};
    use inbound::Listener as _;
    let (acceptor, connector) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (handler, _) = test_handler(Limits::default());
    let listener = Listener::from_shared(socket, acceptor, handler).unwrap();
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    let serving = tokio::spawn(async move { listener.serve(tx).await });

    let probe = |payload: Vec<u8>, build_stage2: bool| {
        let connector = connector.clone();
        async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            let to_send = if build_stage2 {
                let binding = tls
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], EXPORTER_LABEL, None)
                    .unwrap();
                let ctx = context(SERVICE, &binding);
                let bad = forge_raw_auth_header(
                    &UUID,
                    &user_key(&UUID, &PSK),
                    &binding,
                    &ctx,
                    [1, 2, 0, 0],
                );
                let token = cage_proto::auth_header::encode_auth_token(DEFAULT_AUTH_HEADER, &bad);
                let mut req = format!(
                    "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: {token}\r\n\r\n"
                )
                .into_bytes();
                // Coalesce 4 KiB of trailing bytes to verify bounded drain prevents TCP RST.
                req.extend_from_slice(&[0xa5; 4096]);
                req
            } else {
                payload
            };
            tls.write_all(&to_send).await.unwrap();
            tls.flush().await.unwrap();
            let mut out = Vec::new();
            let res = tls.read_to_end(&mut out).await;
            (res, out)
        }
    };

    timeout(OPEN_TIMEOUT, async {
        // Stage 1 valid HTTP/1.1 requests (non-GET, wrong path, missing/wrong credential + coalesced bytes) -> 404 + close_notify
        let mut wrong_cred_coalesced = b"GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer 7_AIJ475SqDfMYjtHYo1Fbcqik4fH1I0ZVldUvp32OGhzkB4\r\n\r\n".to_vec();
        wrong_cred_coalesced.extend_from_slice(&[0x5a; 8192]);
        for req in [
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"GET /wrong HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            wrong_cred_coalesced,
        ] {
            let (res, out) = probe(req, false).await;
            res.expect("expected clean TLS close_notify with 404");
            let text = String::from_utf8(out).unwrap();
            assert!(text.starts_with("HTTP/1.1 404 Not Found\r\ndate: "), "{text}");
            assert!(text.ends_with("\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"));
            assert!(!text.to_ascii_lowercase().contains("alt-svc"));
        }

        // Stage 2 valid HTTP/1.1 with real key & invalid AuthMeta -> 404 + close_notify
        let (res, out) = probe(Vec::new(), true).await;
        res.expect("expected clean TLS close_notify on Stage 2 404");
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\ndate: "));

        // Malformed / non-HTTP/1.1 / missing Host / duplicate Host / fragment -> direct close without HTTP response
        for malformed in [
            b"GET / 7_AIJ475SqDfMYjtHYo1Fbcqik4fH1I0ZVldUvp32OGhzkB4\r\n\r\n".to_vec(),
            b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n".to_vec(),
            b"GET /x#y HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        ] {
            let (_res, out) = probe(malformed, false).await;
            assert!(out.is_empty(), "malformed request must not receive HTTP response");
        }
    })
    .await
    .unwrap();
    serving.abort();
}

#[tokio::test]
async fn unknown_mode_and_warm_carrier_full_open_validation() {
    use super::server::{Limits, Listener};
    use inbound::Listener as _;
    let (acceptor, connector) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (handler, _) = test_handler(Limits::default());
    let listener = Listener::from_shared(socket, acceptor, handler.clone()).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let serving = tokio::spawn(async move { listener.serve(tx).await });

    timeout(OPEN_TIMEOUT, async {
        // 1. Cold INITIAL_OPEN with unknown mode 0x04 and valid target_len = 7 + pad_len = 4 -> STATUS_UNSUPPORTED | NO_TARGET_ATTEMPT
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            let binding = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], EXPORTER_LABEL, None)
                .unwrap();
            let ctx = context(SERVICE, &binding);
            let proof = AuthProof::new(
                &UUID,
                &user_key(&UUID, &PSK),
                &binding,
                &ctx,
                AuthMode::Inline,
                0,
            )
            .unwrap();
            let mut req = proof.encode_http_envelope(
                "localhost",
                DEFAULT_HANDSHAKE_PATH,
                DEFAULT_AUTH_HEADER,
            );
            // flow_seq=1, mode=0x04, pad_len=4, flags=0, target_len=7, target=1.1.1.1:443, pad=4B
            let raw_open = [
                0, 0, 0, 1, 0x04, 4, 0, 0, 0, 7, 1, 1, 1, 1, 1, 1, 0xbb, 0, 0, 0, 0,
            ];
            proof.records(&ctx).seal(&raw_open, &mut req).unwrap();
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();

            let mut settings_head = [0u8; SETTINGS_LEN];
            tls.read_exact(&mut settings_head).await.unwrap();
            let settings = proof.parse_settings(settings_head, AuthMode::Inline).unwrap();
            tls.read_exact(&mut vec![0u8; usize::from(settings.pad_len)])
                .await
                .unwrap();

            let mut resp = [0u8; RESPONSE_LEN];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(u32::from_be_bytes(resp[..4].try_into().unwrap()), 1);
            assert_eq!(resp[4], Status::Unsupported as u8);
            assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), NO_TARGET_ATTEMPT);
            tls.read_exact(&mut vec![0u8; usize::from(resp[5])])
                .await
                .unwrap();
            assert_eq!(tls.read(&mut [0u8; 1]).await.unwrap(), 0);
            assert!(rx.try_recv().is_err());
        }

        // 1b. Cold INITIAL_OPEN with unknown mode 0x05 and short target_len = 3 (pad_len = 0 -> 13 B plaintext)
        //     must also return STATUS_UNSUPPORTED | NO_TARGET_ATTEMPT.
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            let binding = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], EXPORTER_LABEL, None)
                .unwrap();
            let ctx = context(SERVICE, &binding);
            let proof = AuthProof::new(
                &UUID,
                &user_key(&UUID, &PSK),
                &binding,
                &ctx,
                AuthMode::Inline,
                0,
            )
            .unwrap();
            let mut req = proof.encode_http_envelope(
                "localhost",
                DEFAULT_HANDSHAKE_PATH,
                DEFAULT_AUTH_HEADER,
            );
            let raw_open = [0, 0, 0, 1, 0x05, 0, 0, 0, 0, 3, 0xaa, 0xbb, 0xcc];
            proof.records(&ctx).seal(&raw_open, &mut req).unwrap();
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();

            let mut settings_head = [0u8; SETTINGS_LEN];
            tls.read_exact(&mut settings_head).await.unwrap();
            let settings = proof.parse_settings(settings_head, AuthMode::Inline).unwrap();
            tls.read_exact(&mut vec![0u8; usize::from(settings.pad_len)])
                .await
                .unwrap();

            let mut resp = [0u8; RESPONSE_LEN];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(u32::from_be_bytes(resp[..4].try_into().unwrap()), 1);
            assert_eq!(resp[4], Status::Unsupported as u8);
            assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), NO_TARGET_ATTEMPT);
            tls.read_exact(&mut vec![0u8; usize::from(resp[5])])
                .await
                .unwrap();
            assert_eq!(tls.read(&mut [0u8; 1]).await.unwrap(), 0);
            assert!(rx.try_recv().is_err());
        }

        // 2. Warm STANDBY carrier with unknown modes and target_len in 0..=257 -> STATUS_UNSUPPORTED | NO_TARGET_ATTEMPT
        for (mode, target_len, pad_len) in [(0xfeu8, 0u16, 3u8), (0x05, 3, 0), (0x06, 257, 0)] {
            let mut carrier = ClientCarrier::authenticate_standby(
                dial_tls(addr, &connector).await,
                SERVICE,
                &UUID,
                &user_key(&UUID, &PSK),
                ClientEnvelope::new("localhost"),
                0,
                deadline(),
            )
            .await
            .unwrap();
            let len_be = target_len.to_be_bytes();
            let mut raw_open = vec![0, 0, 0, 1, mode, pad_len, 0, 0, len_be[0], len_be[1]];
            raw_open.resize(10 + usize::from(target_len) + usize::from(pad_len), 9);
            carrier.stream_mut().write_all(&raw_open).await.unwrap();
            carrier.stream_mut().flush().await.unwrap();
            let mut resp = [0u8; RESPONSE_LEN];
            carrier.stream_mut().read_exact(&mut resp).await.unwrap();
            assert_eq!(resp[4], Status::Unsupported as u8);
            assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), NO_TARGET_ATTEMPT);
            assert!(rx.try_recv().is_err());
        }

        // 2b. Unknown mode with target_len > 257 or known fixed-target mode with target_len in 1..=4
        //     drops carrier without OPEN_ERROR.
        for (mode, bad_target_len) in [(0x05u8, 258u16), (Mode::TcpChunked as u8, 3u16)] {
            let mut carrier = ClientCarrier::authenticate_standby(
                dial_tls(addr, &connector).await,
                SERVICE,
                &UUID,
                &user_key(&UUID, &PSK),
                ClientEnvelope::new("localhost"),
                0,
                deadline(),
            )
            .await
            .unwrap();
            let len_be = bad_target_len.to_be_bytes();
            let mut raw_open = vec![0, 0, 0, 1, mode, 0, 0, 0, len_be[0], len_be[1]];
            raw_open.resize(10 + usize::from(bad_target_len), 0);
            carrier.stream_mut().write_all(&raw_open).await.unwrap();
            carrier.stream_mut().flush().await.unwrap();
            let mut buf = Vec::new();
            let _ = carrier.stream_mut().read_to_end(&mut buf).await;
            assert!(
                buf.is_empty(),
                "mode={mode:#x} with target_len={bad_target_len} must close without OPEN_ERROR"
            );
        }

        // 3. Warm STANDBY carrier with malformed TargetBlock (uppercase domain "Nas") MUST drop immediately
        //    WITHOUT emitting OPEN_ERROR, even after the server enters draining!
        {
            let mut standby_bad_target = ClientCarrier::authenticate_standby(
                dial_tls(addr, &connector).await,
                SERVICE,
                &UUID,
                &user_key(&UUID, &PSK),
                ClientEnvelope::new("localhost"),
                0,
                deadline(),
            )
            .await
            .unwrap();
            // Send malformed TargetBlock ("Nas" uppercase domain on known mode TcpChunked=0) BEFORE draining
            // or with UNKNOWN_REQUIRED bit 0x0200 set so pre-validation would previously have emitted OPEN_ERROR!
            let bad_open = [
                0, 0, 0, 1, 0x00, 0, 0x02, 0x00, 0, 7, 0x02, 0x03, b'N', b'a', b's', 0, 53,
            ];
            standby_bad_target
                .stream_mut()
                .write_all(&bad_open)
                .await
                .unwrap();
            standby_bad_target.stream_mut().flush().await.unwrap();
            let mut buf = Vec::new();
            let _ = standby_bad_target.stream_mut().read_to_end(&mut buf).await;
            assert!(
                buf.is_empty(),
                "malformed TargetBlock on warm carrier must drop immediately without OPEN_ERROR"
            );
        }
    })
    .await
    .unwrap();
    serving.abort();
}

#[tokio::test]
async fn interactive_write_then_read_without_flush_and_failed_guard() {
    use super::flow::{Flow, Role};

    let (c, s) = tokio::io::duplex(64);
    let mut client = Flow::new(Box::new(c), Role::Client, Mode::TcpChunked, SUCCESS, 75, None);
    let mut server = Flow::new(Box::new(s), Role::Server, Mode::TcpChunked, SUCCESS, 75, None);
    client.enable_initial_padding();
    server.enable_initial_padding();

    timeout(Duration::from_secs(2), async {
        let c_task = async {
            for round in 0..6u8 {
                let msg = [b'a' + round; 48];
                // Deliberately do NOT call flush() before awaiting read_exact!
                client.write_all(&msg).await.unwrap();
                let mut echo = [0u8; 48];
                client.read_exact(&mut echo).await.unwrap();
                assert_eq!(echo, msg);
            }
        };
        let s_task = async {
            for _ in 0..6 {
                let mut buf = [0u8; 48];
                server.read_exact(&mut buf).await.unwrap();
                // Server also writes without calling flush(), then loops straight to read_exact!
                server.write_all(&buf).await.unwrap();
            }
        };
        tokio::join!(c_task, s_task);
    })
    .await
    .unwrap();

    // WIRE-08: Once a Flow fails, subsequent poll_write / poll_flush / poll_shutdown must reject immediately.
    let (bad_c, mut bad_peer) = tokio::io::duplex(64);
    let mut bad_flow = Flow::new(
        Box::new(bad_c),
        Role::Client,
        Mode::TcpChunked,
        SUCCESS,
        75,
        None,
    );
    bad_peer.write_all(&[0, 0, 0, 0]).await.unwrap(); // invalid 0-length DATA block
    assert_eq!(
        bad_flow.read(&mut [0u8; 4]).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        bad_flow.write(b"after-fail").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        bad_flow.flush().await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        bad_flow.shutdown().await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    let mut leaked = Vec::new();
    drop(bad_flow);
    bad_peer.read_to_end(&mut leaked).await.unwrap();
    assert!(leaked.is_empty());
}

#[tokio::test]
async fn connect_tcp_reuses_carrier_and_abandoned_flow_sends_immediate_close_notify() {
    use super::client::Config as ClientConfig;
    use outbound::Outbound as _;

    let echo = Echo::new().await;
    let fixture = Fixture::new(echo.addr, None).await;
    let client = client_with_config(
        fixture.addr,
        ClientConfig {
            min_idle: 0,
            max_idle: 4,
            raw_threshold: None,
            confirm_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    );

    timeout(OPEN_TIMEOUT, async {
        // 1. <Client as Outbound>::connect_tcp approves FlowCompletion so clean flows recycle immediately.
        for _ in 0..3 {
            let mut stream = client
                .connect_tcp(&target(echo.addr), outbound::Exit::default())
                .await
                .unwrap();
            stream.write_all(b"hello").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut out = Vec::new();
            stream.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"hello");
            drop(stream);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(fixture.physical.load(Ordering::Relaxed), 1);

        // 2. notify_network_change invalidates the idle pool so the next dial opens a new physical carrier.
        client.notify_network_change(outbound::Exit::default()).await;
        let mut stream = client
            .connect_tcp(&target(echo.addr), outbound::Exit::default())
            .await
            .unwrap();
        stream.write_all(b"roamed").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"roamed");
        drop(stream);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(fixture.physical.load(Ordering::Relaxed), 2);

        // 3. connect_tcp_with_info: dropping ConnectionInfo WITHOUT mark_flow_complete() resolves
        //    receipt.wait() == false immediately (way under the 5s confirm_timeout) and sends close_notify!
        let started = Instant::now();
        let mut connected = client
            .connect_tcp_with_info(&target(echo.addr), outbound::Exit::default())
            .await
            .unwrap();
        assert!(connected.info.reused());
        drop(connected.info); // abandoned!
        connected.io.write_all(b"abandon").await.unwrap();
        connected.io.shutdown().await.unwrap();
        let mut out = Vec::new();
        connected.io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abandon");
        drop(connected.io);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(started.elapsed() < Duration::from_secs(1));

        // Next flow must NOT reuse the abandoned carrier (dials physical carrier #3).
        let next = client
            .connect_tcp_with_info(&target(echo.addr), outbound::Exit::default())
            .await
            .unwrap();
        assert!(!next.info.reused());
        assert_eq!(fixture.physical.load(Ordering::Relaxed), 3);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_close_notify_after_fin_suppresses_ready_and_small_ready_sends_close_notify() {
    use super::flow::{Flow, Role};
    use super::server::{Limits, Listener};
    use inbound::Listener as _;

    // Part A: Client sending TLS close_notify right after C2S FIN must NOT reserve an idle permit or emit READY.
    let (acceptor, connector) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (handler, _) = test_handler(Limits {
        idle: 1,
        idle_per_user: 1,
        ..Limits::default()
    });
    let listener = Listener::from_shared(socket, acceptor, handler.clone()).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let serving = tokio::spawn(async move { listener.serve(tx).await });

    timeout(OPEN_TIMEOUT, async {
        let server_side = async {
            let inbound::Accepted {
                mut stream,
                request,
                ..
            } = rx.recv().await.unwrap();
            request.responder.connected(&mut *stream, None).await.unwrap();
            let mut stream = request.responder.prepare_relay(stream);
            let mut req_bytes = Vec::new();
            stream.read_to_end(&mut req_bytes).await.unwrap();
            assert_eq!(req_bytes, b"hi");
            // Give the peer's premature TLS close_notify time to arrive before finishing.
            tokio::time::sleep(Duration::from_millis(25)).await;
            stream.write_all(b"bye").await.unwrap();
            stream.shutdown().await.unwrap();
            drop(stream);
            request.responder.flow_completed(true);
        };

        let client_side = async {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            let binding = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], EXPORTER_LABEL, None)
                .unwrap();
            let ctx = context(SERVICE, &binding);
            let proof = AuthProof::new(
                &UUID,
                &user_key(&UUID, &PSK),
                &binding,
                &ctx,
                AuthMode::Inline,
                0,
            )
            .unwrap();
            let open = OpenRequest {
                seq: 1,
                mode: Mode::TcpChunked,
                pad_len: 0,
                flags: 0,
                target: Some(target(addr)),
            };
            let mut wire = proof.encode_http_envelope(
                "localhost",
                DEFAULT_HANDSHAKE_PATH,
                DEFAULT_AUTH_HEADER,
            );
            let mut records = proof.records(&ctx);
            records.seal(&open.encode().unwrap(), &mut wire).unwrap();
            records.seal(b"\0\0\0\x02hi", &mut wire).unwrap();
            records.seal_fin(&mut wire).unwrap();
            tls.write_all(&wire).await.unwrap();
            // Prematurely send TLS close_notify immediately after C2S FIN!
            tls.shutdown().await.unwrap();

            let mut settings_head = [0u8; SETTINGS_LEN];
            tls.read_exact(&mut settings_head).await.unwrap();
            let settings = proof.parse_settings(settings_head, AuthMode::Inline).unwrap();
            tls.read_exact(&mut vec![0u8; usize::from(settings.pad_len)])
                .await
                .unwrap();
            let _resp = OpenResponse::read(&mut tls, &open, settings).await.unwrap();

            let mut tail = Vec::new();
            tls.read_to_end(&mut tail).await.unwrap();
            // Downlink must end with FIN (80 40 ..) followed by RETIRE (80 c0 00 01 00), NEVER READY (80 80 00 02 ..)!
            assert!(
                tail.ends_with(&control(RETIRE, 0, &[0])),
                "expected RETIRE instead of READY, got {:02x?}",
                tail
            );
        };

        tokio::join!(server_side, client_side);
        // And the sole idle permit must remain free for a legitimate STANDBY carrier!
        let standby = ClientCarrier::authenticate_standby(
            dial_tls(addr, &connector).await,
            SERVICE,
            &UUID,
            &user_key(&UUID, &PSK),
            ClientEnvelope::new("localhost"),
            0,
            deadline(),
        )
        .await
        .unwrap();
        assert!(standby.settings().ttl > 0);
    })
    .await
    .unwrap();
    serving.abort();

    // Part B (RFC-07): Client declining READY(1) (effective_ttl == 0) sends TLS close_notify.
    let (c_io, mut s_io) = tokio::io::duplex(128);
    let mut c_flow = Flow::new(Box::new(c_io), Role::Client, Mode::TcpChunked, SUCCESS, 75, None);
    c_flow.shutdown().await.unwrap();
    let mut c2s_fin = [0u8; 4];
    s_io.read_exact(&mut c2s_fin).await.unwrap();
    s_io.write_all(&control(FIN, 0, &[])).await.unwrap();
    s_io.write_all(&control(READY, 0, &1u16.to_be_bytes())).await.unwrap();
    assert_eq!(c_flow.read(&mut [0u8; 1]).await.unwrap(), 0);
    assert!(
        c_flow
            .finish_client(true, Duration::from_secs(1))
            .await
            .unwrap()
            .is_none()
    );
    // Verify s_io observed shutdown (EOF) from client.
    assert_eq!(s_io.read(&mut [0u8; 1]).await.unwrap(), 0);

    // Part C (RFC-07): Server clamps idle_ttl_secs to 0 (RETIRE) when remaining carrier lifetime < 2 seconds.
    {
        let (acceptor, connector) = tls_pair(b"http/1.1");
        let (a, b) = tokio::io::duplex(16 * 1024);
        let (mut c_tls, s_tls) = tokio::try_join!(
            connector.connect("localhost".try_into().unwrap(), a),
            acceptor.accept(Box::new(b)),
        )
        .unwrap();
        let binding = c_tls
            .get_ref()
            .1
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .unwrap();
        let ctx = context(SERVICE, &binding);
        let proof = AuthProof::new(
            &UUID,
            &user_key(&UUID, &PSK),
            &binding,
            &ctx,
            AuthMode::Inline,
            0,
        )
        .unwrap();
        let open = OpenRequest {
            seq: 1,
            mode: Mode::TcpChunked,
            pad_len: 0,
            flags: 0,
            target: Some(Target {
                host: "127.0.0.1".into(),
                port: 80,
            }),
        };
        let mut wire = proof.encode_http_envelope(
            "localhost",
            DEFAULT_HANDSHAKE_PATH,
            DEFAULT_AUTH_HEADER,
        );
        let mut records = proof.records(&ctx);
        records.seal(&open.encode().unwrap(), &mut wire).unwrap();
        records.seal_fin(&mut wire).unwrap();
        c_tls.write_all(&wire).await.unwrap();
        c_tls.flush().await.unwrap();

        let auth = ServerAuth::accept_standalone(
            s_tls,
            SERVICE,
            DEFAULT_HANDSHAKE_PATH,
            DEFAULT_AUTH_HEADER,
            false,
            deadline(),
            |_| vec![(0usize, user_key(&UUID, &PSK))],
        )
        .await
        .unwrap();
        // max_age = 1 (< 2 seconds remaining!) with ttl = 1 and REUSE advertised
        let short_settings = CarrierSettings {
            flags: 0,
            capabilities: REUSE,
            ttl: 1,
            max_flows: 4,
            max_age: 1,
            pad_len: 0,
        };
        let carrier = auth.publish(short_settings, deadline()).await.unwrap().unwrap();
        let opening = carrier.read_header().await.unwrap().target(deadline()).await.unwrap();
        let mut s_flow = opening.confirm(SUCCESS, None, deadline()).await.unwrap();
        assert_eq!(s_flow.flow.read(&mut [0u8; 1]).await.unwrap(), 0);
        s_flow.flow.shutdown().await.unwrap();
        // ServerFlow::finish clamps ttl to 0 because remain < 2, emitting RETIRE instead of READY(1)
        assert!(
            s_flow
                .finish(true, Some(1), Duration::from_secs(1))
                .await
                .unwrap()
                .is_none()
        );
        let mut s_bytes = [0u8; SETTINGS_LEN];
        c_tls.read_exact(&mut s_bytes).await.unwrap();
        let _ = OpenResponse::read(&mut c_tls, &open, short_settings).await.unwrap();
        let mut tail = Vec::new();
        c_tls.read_to_end(&mut tail).await.unwrap();
        assert!(tail.ends_with(&control(RETIRE, 0, &[0])));
    }
}

#[tokio::test]
async fn predial_invalid_data_drops_immediately_udp_fixed_caps_16_units_and_into_raw_peels_prefixes() {
    use super::flow::{Flow, Role};
    use super::server::{Limits, Listener};
    use inbound::Listener as _;

    // 1. UdpFixed pre-OPEN_OK 16-unit cap (including 0-byte 2B frames `00 00`, WIRE-CASE-08 ①)
    //    and WireResponder::connect_failed(InvalidData) immediate drop without OPEN_ERROR (RT-03).
    let (acceptor, connector) = tls_pair(b"http/1.1");
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (mut handler_cfg, users) = {
        let (h, u) = test_handler(Limits::default());
        let _ = h;
        (
            super::server::Config {
                service_id: SERVICE.into(),
                auth_header: DEFAULT_AUTH_HEADER.into(),
                reuse: true,
                allow_udp: true,
                allow_trailer: true,
                path: DEFAULT_HANDSHAKE_PATH.into(),
                idle_ttl: 75,
                max_age: 900,
                max_flows: 128,
                raw_threshold: None,
                ktls_pipe_size: None,
                preauth_timeout: OPEN_TIMEOUT,
                open_timeout: OPEN_TIMEOUT,
                drain_grace: OPEN_TIMEOUT,
                limits: Limits::default(),
            },
            u,
        )
    };
    handler_cfg.allow_udp = true;
    let handler = Arc::new(super::server::Handler::new(handler_cfg, users).unwrap());
    let listener = Listener::from_shared(socket, acceptor, handler).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let serving = tokio::spawn(async move { listener.serve(tx).await });

    timeout(OPEN_TIMEOUT, async {
        let mut standby = ClientCarrier::authenticate_standby(
            dial_tls(addr, &connector).await,
            SERVICE,
            &UUID,
            &user_key(&UUID, &PSK),
            ClientEnvelope::new("localhost"),
            0,
            deadline(),
        )
        .await
        .unwrap();
        let open = OpenRequest {
            seq: 1,
            mode: Mode::UdpFixed,
            pad_len: 0,
            flags: 0,
            target: Some(target(addr)),
        };
        let mut payload = open.encode().unwrap();
        // 17 empty UDPFixed frames (34 bytes total: 16 allowed, 17th violates MAX_PRE_OPEN_UNITS)
        payload.extend_from_slice(&[0u8; 34]);
        standby.stream_mut().write_all(&payload).await.unwrap();
        standby.stream_mut().flush().await.unwrap();

        let inbound::Accepted {
            mut stream,
            request,
            ..
        } = rx.recv().await.unwrap();
        let mut pre_read = vec![0u8; 34];
        stream.read_exact(&mut pre_read).await.unwrap();
        assert!(request.responder.validate_pending_upload(&pre_read[..32]).is_ok());
        assert_eq!(
            request
                .responder
                .validate_pending_upload(&pre_read[..33])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            request
                .responder
                .validate_pending_upload(&pre_read)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        // RT-03: connect_failed(InvalidData) must NOT write OPEN_ERROR(STATUS_PROTOCOL_ERROR)
        request
            .responder
            .connect_failed(&mut *stream, io::ErrorKind::InvalidData)
            .await
            .unwrap();
        drop(request);
        drop(stream);
        let mut client_rx = Vec::new();
        let _ = standby.stream_mut().read_to_end(&mut client_rx).await;
        assert!(
            client_rx.is_empty(),
            "InvalidData pre-dial error must drop carrier without OPEN_ERROR"
        );
    })
    .await
    .unwrap();
    serving.abort();

    // 2. early::Reader failure latch: subsequent poll_read calls return InvalidData immediately without re-reading inner stream.
    {
        let ctx = context("test", &[2; 32]);
        let proof = AuthProof::new(
            &UUID,
            &user_key(&UUID, &PSK),
            &[2; 32],
            &ctx,
            AuthMode::Inline,
            0,
        )
        .unwrap();
        let mut tx_rec = proof.records(&ctx);
        let mut rx_rec = proof.records(&ctx);
        let mut open_wire = Vec::new();
        tx_rec.seal(&[0; OPEN_RECORD_MIN], &mut open_wire).unwrap();
        rx_rec.open(&mut open_wire[2..].to_vec()).unwrap();

        let mut bad_wire = Vec::new();
        tx_rec.seal(b"hello", &mut bad_wire).unwrap();
        bad_wire[4] ^= 0xff; // corrupt ciphertext
        bad_wire.extend_from_slice(b"trailing");
        let mut reader = super::early::wrap(
            Box::new(std::io::Cursor::new(bad_wire)),
            rx_rec,
            Mode::Tcp,
        );
        assert_eq!(
            reader.read(&mut [0u8; 8]).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            reader.read(&mut [0u8; 8]).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    // 3. WIRE-01: Flow::into_raw peels outer PrefixedStream -> finished early::Reader -> inner PrefixedStream cleanly.
    {
        let ctx = context("test", &[2; 32]);
        let proof = AuthProof::new(
            &UUID,
            &user_key(&UUID, &PSK),
            &[2; 32],
            &ctx,
            AuthMode::Inline,
            0,
        )
        .unwrap();
        let mut tx_rec = proof.records(&ctx);
        let mut rx_rec = proof.records(&ctx);
        let mut open_wire = Vec::new();
        tx_rec.seal(&[0; OPEN_RECORD_MIN], &mut open_wire).unwrap();
        rx_rec.open(&mut open_wire[2..].to_vec()).unwrap();

        let mut aead_end = Vec::new();
        tx_rec.seal(&[], &mut aead_end).unwrap();
        aead_end.extend_from_slice(b"CD");
        let (inner_a, mut inner_b) = tokio::io::duplex(64);
        inner_b.write_all(b"EF").await.unwrap();
        inner_b.shutdown().await.unwrap();

        let inner_prefixed = outbound::with_read_prefix(Box::new(inner_a), aead_end);
        let mut early_wrapped = super::early::wrap(inner_prefixed, rx_rec, Mode::Tcp);
        // Consume AEAD_END + 1 byte ('C') so early::Reader is finished and inner PrefixedStream still holds 'D'.
        assert_eq!(early_wrapped.read_u8().await.unwrap(), b'C');
        let outer_prefixed = outbound::with_read_prefix(early_wrapped, b"AB".to_vec());

        let flow = Flow::new(outer_prefixed, Role::Server, Mode::Tcp, SUCCESS, 0, None);
        let raw = flow.into_raw().ok().expect("into_raw must succeed");
        let (unwrapped, combined_prefix) = outbound::take_read_prefix(raw);
        assert_eq!(combined_prefix, b"ABD");
        assert!(
            (&*unwrapped as &dyn std::any::Any).is::<tokio::io::DuplexStream>(),
            "unwrapped stream must be the bare underlying transport"
        );
    }

    // 4. B-Z1: PaddingTx randomized bucket shaping produces non-deterministic lengths within normative bounds.
    {
        let mut wire_lengths = std::collections::BTreeSet::new();
        for _ in 0..32 {
            let mut out = Vec::new();
            let mut pad_tx = PaddingTx::new(true);
            let n = pad_tx.frame(&[0x42; 37], usize::MAX, 65536, &mut out);
            assert_eq!(n, 37);
            let block = Block::decode(out[..4].try_into().unwrap()).unwrap();
            let Block::Padded { data, pad } = block else {
                panic!("expected Padded block");
            };
            assert_eq!(data, 37);
            assert!(pad <= 2048);
            assert_eq!(out.len(), 4 + data + pad);
            assert!((192..1024).contains(&out.len()), "len={}", out.len());
            wire_lengths.insert(out.len());
        }
        assert!(
            wire_lengths.len() > 4,
            "expected randomized bucket lengths, got {wire_lengths:?}"
        );
    }
}

#[tokio::test]
async fn udp_padded_cold_open_aead_end_and_open_ok_preserve_counter_and_budgets() {
    use super::udp::{
        Association, encode_frame, encode_padded_frame_with_bytes,
    };
    use cage_proto::target::TargetBlock;
    use outbound::{Datagrams as _, Exit, Outbound as _};

    let t1 = Target {
        host: "1.1.1.1".into(),
        port: 53,
    };
    let t2 = Target {
        host: "nas".into(),
        port: 5353,
    };
    let ip_reply = Target {
        host: "::1".into(),
        port: 443,
    };
    let t1_block = || TargetBlock::from_input("1.1.1.1", 53).unwrap();
    let t2_block = || TargetBlock::from_input("nas", 5353).unwrap();
    let ip_reply_block = || TargetBlock::from_input("::1", 443).unwrap();
    let tls_client = transport::TlsClient::new_for_wire(
        &transport::Tls {
            server_name: Some("localhost".into()),
            verify_name: None,
            alpn: vec![b"http/1.1".to_vec()],
            skip_cert_verify: true,
            client_fingerprint: None,
            ech: None,
        },
        false,
    )
    .unwrap();
    let dial_insecure = |addr: SocketAddr| {
        let tls_client = tls_client.clone();
        async move {
            let dst = target(addr);
            let mut req = transport::TcpTlsRequest::new(&dst, "localhost");
            req.exporter = Some(EXPORTER_LABEL);
            tls_client.dial_tcp(req, None, Exit::default()).await.unwrap()
        }
    };
    let settings = CarrierSettings {
        capabilities: SETTINGS.capabilities | UDP | UDP_MULTI,
        ..SETTINGS
    };

    // 1. Cold INITIAL_OPEN across protected records -> CarrierSettings -> AEAD_END -> OPEN_OK:
    //    8th padded datagram legal, 9th ordinary legal, downlink independent 8 padded + 9th illegal.
    for multi in [false, true] {
        let (st1, st2, sreply) = (t1.clone(), t2.clone(), ip_reply.clone());
        timeout(OPEN_TIMEOUT, async {
            let (release, wait) = tokio::sync::oneshot::channel();
            let (addr, server) = gated_listener(Some(wait), settings).await;
            let tls = dial_insecure(addr).await;
            let open = OpenRequest {
                seq: 1,
                mode: if multi { Mode::UdpMulti } else { Mode::UdpFixed },
                pad_len: 0,
                flags: 0,
                target: (!multi).then(|| t1.clone()),
            };
            // #1: initial padded datagram sent inside early_seq = 1 protected record.
            let mut init_frame = Vec::new();
            encode_padded_frame_with_bytes(
                &mut init_frame,
                multi.then(t1_block),
                b"p1",
                &[0xaa; 6],
            )
            .unwrap();
            let mut sent = ClientCarrier::send_inline(
                tls,
                SERVICE,
                &UUID,
                &user_key(&UUID, &PSK),
                ClientEnvelope::new("localhost"),
                open,
                &init_frame,
                None,
                deadline(),
                false,
            )
            .await
            .unwrap();
            assert_eq!(sent.head.early_used, init_frame.len());
            assert_eq!(sent.head.early_units, 1);

            // #2 (ordinary, switched target in multi) and #3 (padded empty) still in protected early records before CarrierSettings.
            let records = sent.records.as_mut().unwrap();
            let mut rec2 = Vec::new();
            let mut f = Vec::new();
            encode_frame(&mut f, multi.then(t2_block), b"o2");
            rec2.extend_from_slice(&f);
            encode_padded_frame_with_bytes(&mut f, multi.then(t1_block), &[], &[0xbb; 3]).unwrap();
            rec2.extend_from_slice(&f);
            let mut sealed = Vec::new();
            records.seal(&rec2, &mut sealed).unwrap();
            sent.stream.write_all(&sealed).await.unwrap();
            sent.stream.flush().await.unwrap();

            // Release CarrierSettings; server sends OPEN_OK after reading the 3 early datagrams.
            release.send(()).unwrap();
            let server_task = tokio::spawn(async move {
                let (mut stream, _) = server.await.unwrap();
                stream.write_all(&SUCCESS.encode()).await.unwrap();
                stream.flush().await.unwrap();
                let assoc = Association::server(
                    stream,
                    inbound::DatagramContext {
                        listen: addr,
                        peer: addr,
                        local: addr,
                    },
                    (!multi).then(|| st1.clone()),
                );
                let expected = [
                    (st1.clone(), b"p1".to_vec()),
                    (if multi { st2.clone() } else { st1.clone() }, b"o2".to_vec()),
                    (st1.clone(), vec![]),
                    (st1.clone(), b"p4".to_vec()),
                    (if multi { st2.clone() } else { st1.clone() }, b"o5".to_vec()),
                    (st1.clone(), b"p6".to_vec()),
                    (if multi { st2.clone() } else { st1.clone() }, b"o7".to_vec()),
                    (st1.clone(), b"p8".to_vec()),
                    (st1.clone(), b"o9".to_vec()),
                ];
                for exp in expected {
                    assert_eq!(assoc.recv_from().await.unwrap(), exp);
                }
                // Downlink: 8 padded/ordinary interleaved replies (independent counter!), then 9th ordinary.
                let reply_t = if multi { &sreply } else { &st1 };
                for i in 0..8u8 {
                    let dst = if i % 2 == 0 { reply_t } else { &st1 };
                    if i % 2 == 0 || i == 7 {
                        assoc.send_padded_with_bytes(dst, &[i], &[0xcc; 5]).await.unwrap();
                    } else {
                        assoc.send_to(dst, &[i]).await.unwrap();
                    }
                }
                assoc.send_to(&st1, &[8]).await.unwrap();
                assoc.shutdown_send().await.unwrap();
            });

            let opened = sent.confirm().await.unwrap();
            let client_assoc = if multi {
                Association::client_with_tx_count(Box::new(opened.flow), 3)
            } else {
                Association::new_with_tx_count(Box::new(opened.flow), t1.clone(), 3)
            };
            // Writing #4 triggers AEAD_END transparently inside Flow, then sends padded #4..#8 and ordinary #9.
            let t_alt = if multi { &t2 } else { &t1 };
            client_assoc.send_padded_with_bytes(&t1, b"p4", &[0x11; 4]).await.unwrap();
            client_assoc.send_to(t_alt, b"o5").await.unwrap();
            client_assoc.send_padded_with_bytes(&t1, b"p6", &[0x22; 2]).await.unwrap();
            client_assoc.send_to(t_alt, b"o7").await.unwrap();
            client_assoc.send_padded_with_bytes(&t1, b"p8", &[0x33; 7]).await.unwrap();
            assert_eq!(
                client_assoc.send_padded_to(&t1, b"bad9", 1).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            client_assoc.send_to(&t1, b"o9").await.unwrap();
            client_assoc.shutdown_send().await.unwrap();

            let reply_t = if multi { &ip_reply } else { &t1 };
            for i in 0..8u8 {
                let expected_src = if i % 2 == 0 { reply_t.clone() } else { t1.clone() };
                assert_eq!(client_assoc.recv_from().await.unwrap(), (expected_src, vec![i]));
            }
            assert_eq!(client_assoc.recv_from().await.unwrap(), (t1.clone(), vec![8]));
            assert_eq!(
                client_assoc.recv_from().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            server_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    // 2. Counter continuity across AEAD_END + OPEN_OK: 9th padded uplink frame MUST fail on server.
    for multi in [false, true] {
        let st1 = t1.clone();
        timeout(OPEN_TIMEOUT, async {
            let (addr, server) = gated_listener(None, settings).await;
            let tls = dial_insecure(addr).await;
            let open = OpenRequest {
                seq: 1,
                mode: if multi { Mode::UdpMulti } else { Mode::UdpFixed },
                pad_len: 0,
                flags: 0,
                target: (!multi).then(|| t1.clone()),
            };
            let mut f = Vec::new();
            encode_padded_frame_with_bytes(&mut f, multi.then(t1_block), b"1", &[0xaa]).unwrap();
            let mut sent = ClientCarrier::send_inline(
                tls,
                SERVICE,
                &UUID,
                &user_key(&UUID, &PSK),
                ClientEnvelope::new("localhost"),
                open,
                &f,
                None,
                deadline(),
                false,
            )
            .await
            .unwrap();
            // Send 4 more datagrams in a protected record (total 5 before AEAD_END).
            let mut batch = Vec::new();
            for i in 2..=5u8 {
                let blk = multi.then(|| if i % 2 == 0 { t2_block() } else { t1_block() });
                encode_frame(&mut f, blk, &[i]);
                batch.extend_from_slice(&f);
            }
            let mut sealed = Vec::new();
            sent.records.as_mut().unwrap().seal(&batch, &mut sealed).unwrap();
            sent.stream.write_all(&sealed).await.unwrap();
            sent.stream.flush().await.unwrap();

            let server_task = tokio::spawn(async move {
                let (mut stream, _) = server.await.unwrap();
                stream.write_all(&SUCCESS.encode()).await.unwrap();
                stream.flush().await.unwrap();
                let assoc = Association::server(
                    stream,
                    inbound::DatagramContext {
                        listen: addr,
                        peer: addr,
                        local: addr,
                    },
                    (!multi).then(|| st1.clone()),
                );
                for _ in 0..8 {
                    assoc.recv_from().await.unwrap();
                }
                assert_eq!(
                    assoc.recv_from().await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            });

            let mut opened = sent.confirm().await.unwrap();
            // Send #6..#8 post-AEAD_END + OPEN_OK, then raw illegal #9 padded frame.
            let mut tail = Vec::new();
            for i in 6..=8u8 {
                let blk = multi.then(|| if i % 2 == 0 { t2_block() } else { t1_block() });
                encode_frame(&mut f, blk, &[i]);
                tail.extend_from_slice(&f);
            }
            encode_padded_frame_with_bytes(&mut f, multi.then(t1_block), b"9", &[0xee]).unwrap();
            tail.extend_from_slice(&f);
            opened.flow.write_all(&tail).await.unwrap();
            opened.flow.flush().await.unwrap();
            server_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    // 3. Downlink 9th padded frame rejected by client receiver (even when uplink stayed idle).
    timeout(OPEN_TIMEOUT, async {
        let (addr, server) = gated_listener(None, settings).await;
        let client = pending_client(addr, Mode::TcpChunked, OPEN_TIMEOUT, false, 0);
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = server.await.unwrap();
            stream.write_all(&SUCCESS.encode()).await.unwrap();
            let mut wire = Vec::new();
            let mut f = Vec::new();
            for i in 0..8u8 {
                encode_padded_frame_with_bytes(
                    &mut f,
                    Some(ip_reply_block()),
                    &[i],
                    &[0xaa; 2],
                )
                .unwrap();
                wire.extend_from_slice(&f);
            }
            encode_padded_frame_with_bytes(
                &mut f,
                Some(ip_reply_block()),
                &[8],
                &[0xbb; 2],
            )
            .unwrap();
            wire.extend_from_slice(&f);
            stream.write_all(&wire).await.unwrap();
            stream.flush().await.unwrap();
        });
        let session = client.open_datagrams(None, Exit::default()).await.unwrap().io;
        for i in 0..8u8 {
            assert_eq!(session.recv_from().await.unwrap(), (ip_reply.clone(), vec![i]));
        }
        assert_eq!(
            session.recv_from().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        server_task.await.unwrap();
    })
    .await
    .unwrap();

    // 4. Pre-open byte budget (65,536 B full encoded length) & unit budget (16 units) with padded frames.
    timeout(OPEN_TIMEOUT, async {
        let (addr, server) = gated_listener(None, settings).await;
        let client = pending_client(addr, Mode::TcpChunked, OPEN_TIMEOUT, false, 0);
        // Use udp_session (PendingFlow) so writes occur before OPEN_OK.
        let session = client.udp_session(Exit::default()).await.unwrap();
        // 16 empty ordinary frames exhaust unit budget; 17th must block until OPEN_OK without splitting.
        for _ in 0..16 {
            session.send_to(&t1, &[]).await.unwrap();
        }
        let mut blocked = session.send_to(&t1, b"17th");
        assert!(timeout(Duration::from_millis(20), &mut blocked).await.is_err());
        let (mut stream, _) = server.await.unwrap();
        let mut received = vec![0u8; 16 * 9];
        stream.read_exact(&mut received).await.unwrap();
        super::early::validate_udp_prefix(&received, true).unwrap();
        stream.write_all(&SUCCESS.encode()).await.unwrap();
        stream.flush().await.unwrap();
        blocked.await.unwrap();
        let mut frame17 = vec![0u8; 13];
        stream.read_exact(&mut frame17).await.unwrap();
        assert_eq!(&frame17[..2], &[0, 4]);
        assert_eq!(&frame17[9..], b"17th");
    })
    .await
    .unwrap();

    // Exact 65,536 B byte-budget test counting full padded wire length on warm standby carrier.
    timeout(OPEN_TIMEOUT, async {
        let (addr, server) = gated_listener(None, settings).await;
        let standby = ClientCarrier::authenticate_standby(
            dial_insecure(addr).await,
            SERVICE,
            &UUID,
            &user_key(&UUID, &PSK),
            ClientEnvelope::new("localhost"),
            0,
            deadline(),
        )
        .await
        .unwrap();
        let open = OpenRequest {
            seq: 1,
            mode: Mode::UdpFixed,
            pad_len: 0,
            flags: 0,
            target: Some(t1.clone()),
        };
        // 4 padded frames of exact 16,384 B wire size each: 4 (sentinel+pad_len) + 2 (dgram_len) + 16,374 (payload) + 4 (pad) = 16,384 B -> 4 * 16,384 = 65,536 B.
        let mut padded_chunk = Vec::new();
        encode_padded_frame_with_bytes(&mut padded_chunk, None, &vec![0x5a; 16_374], &[0xaa; 4])
            .unwrap();
        assert_eq!(padded_chunk.len(), 16_384);
        let mut sent = standby
            .send_open(open, &padded_chunk, None, deadline(), false)
            .await
            .unwrap();
        assert_eq!(sent.head.early_used, 16_384);
        for _ in 0..3 {
            sent.stream.write_all(&padded_chunk).await.unwrap();
        }
        sent.stream.flush().await.unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = server.await.unwrap();
            let mut pre = vec![0u8; EARLY_BUDGET];
            stream.read_exact(&mut pre).await.unwrap();
            super::early::validate_udp_prefix(&pre, false).unwrap();
            // Even 1 extra frame (2 B empty) beyond 65,536 B violates pre-open byte budget!
            let mut over = pre.clone();
            over.extend_from_slice(&[0, 0]);
            assert_eq!(
                super::early::validate_udp_prefix(&over, false).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            stream.write_all(&SUCCESS.encode()).await.unwrap();
            stream.flush().await.unwrap();
        });
        let _opened = sent.confirm().await.unwrap();
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}
