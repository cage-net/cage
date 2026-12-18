//! UDP relay benchmark; run explicitly with:
//! `cargo test -p server --release --lib udp_bench -- --ignored --nocapture`.
//! A client exchanges datagrams with a local echo server through a SOCKS5 UDP inbound, keeping a fixed window of in-flight datagrams.
//! Each scenario prints one JSON line; one round trip forwards one uplink and one downlink datagram through the inbound.
//! `roundTripsPerSecond` and `cpuMicrosPerRoundTrip` are medians across rounds; CPU includes client and echo server.
use super::*;
use std::time::Instant;

const PAYLOAD: usize = 1200;
const WINDOW: usize = 32;
const ROUNDS: usize = 5;

/// Cumulative user and kernel CPU seconds for this process.
fn cpu_seconds() -> f64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    assert_eq!(
        unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) },
        0
    );
    let usage = unsafe { usage.assume_init() };
    let seconds = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1_000_000.0;
    seconds(usage.ru_utime) + seconds(usage.ru_stime)
}

fn large_buffers(socket: &UdpSocket) {
    let socket = socket2::SockRef::from(socket);
    socket.set_recv_buffer_size(4 * 1024 * 1024).unwrap();
    socket.set_send_buffer_size(4 * 1024 * 1024).unwrap();
}

fn udp_echo(socket: UdpSocket) -> tokio::task::JoinHandle<()> {
    large_buffers(&socket);
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        loop {
            let (count, peer) = socket.recv_from(&mut buffer).await.unwrap();
            socket.send_to(&buffer[..count], peer).await.unwrap();
        }
    })
}

/// Round trips completed within `duration`. Treats in-flight datagrams as lost after 50ms without a reply and refills the window.
async fn round_trips(
    client: &UdpSocket,
    relay: SocketAddr,
    packet: &[u8],
    duration: Duration,
) -> u64 {
    let mut buffer = vec![0; 65536];
    let deadline = Instant::now() + duration;
    let mut completed = 0;
    for _ in 0..WINDOW {
        client.send_to(packet, relay).await.unwrap();
    }
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut buffer)).await {
            Ok(received) => {
                received.unwrap();
                completed += 1;
                client.send_to(packet, relay).await.unwrap();
            }
            Err(_) => {
                for _ in 0..WINDOW {
                    client.send_to(packet, relay).await.unwrap();
                }
            }
        }
    }
    // Drain in-flight replies so they are not counted in the next round.
    while tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut buffer))
        .await
        .is_ok()
    {}
    completed
}

fn mixed_config(port: u16, extra: serde_json::Value) -> (Arc<Engine>, InboundConfig) {
    let mut config = serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"local","type":"mixed","listen":format!("127.0.0.1:{port}")}]});
    config
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let config: ProxyConfig = serde_json::from_value(config).unwrap();
    (
        Arc::new(Engine::new(&config).unwrap()),
        config.inbounds[0].clone(),
    )
}

async fn mixed(extra: serde_json::Value) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (engine, inbound) = mixed_config(address.port(), extra);
    (address, serve(listener, inbound, engine, vec![address], 1))
}

async fn measure(case: &str, entry: SocketAddr, echo: SocketAddr) {
    let mut control = TcpStream::connect(entry).await.unwrap();
    let relay = udp_associate(&mut control).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    large_buffers(&client);
    let mut packet = socks5::udp_header("127.0.0.1", echo.port()).unwrap();
    packet.resize(packet.len() + PAYLOAD, 37);
    assert!(round_trips(&client, relay, &packet, Duration::from_millis(500)).await > 0);
    let mut rates = Vec::new();
    let mut costs = Vec::new();
    for _ in 0..ROUNDS {
        let cpu = cpu_seconds();
        let started = Instant::now();
        let completed = round_trips(&client, relay, &packet, Duration::from_secs(1)).await as f64;
        rates.push(completed / started.elapsed().as_secs_f64());
        costs.push((cpu_seconds() - cpu) * 1_000_000.0 / completed);
    }
    rates.sort_by(f64::total_cmp);
    costs.sort_by(f64::total_cmp);
    println!(
        r#"{{"case":"{case}","payload":{PAYLOAD},"window":{WINDOW},"roundTripsPerSecond":{:.0},"cpuMicrosPerRoundTrip":{:.2}}}"#,
        rates[ROUNDS / 2],
        costs[ROUNDS / 2]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "explicit release benchmark; see module documentation"]
async fn udp_forwarding_benchmark() {
    let echo_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo = echo_socket.local_addr().unwrap();
    let echo_task = udp_echo(echo_socket);

    let (entry, server) = mixed(serde_json::json!({})).await;
    measure("direct", entry, echo).await;
    server.abort();

    // With DNS hijacking configured, each UDP session also passes through the hijack routing layer.
    let (entry, server) = mixed(serde_json::json!({"dns":{"hijack":["udp:53"],"upstreams":[{"name":"unused","type":"udp","server":"127.0.0.1"}]}}))
    .await;
    measure("directWithDnsHijack", entry, echo).await;
    server.abort();

    // Inbound -> SOCKS5 proxy -> second inbound -> direct: traverses two inbounds and one proxy outbound.
    let (remote, remote_server) = mixed(serde_json::json!({})).await;
    let (entry, server) = mixed(serde_json::json!({"rules":["MATCH,remote"],"proxies":[{"name":"remote","type":"socks5","server":"127.0.0.1","port":remote.port()}]}))
    .await;
    measure("socks5Proxy", entry, echo).await;
    server.abort();
    remote_server.abort();
    echo_task.abort();
}
