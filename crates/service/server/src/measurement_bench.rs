//! Opt-in local A/B benchmark with real protocol traffic; each case runs in its own process.
use super::*;
use std::time::Instant;

#[cfg(unix)]
#[path = "sing_box_bench.rs"]
mod sing_box_bench;

/// Cumulative process CPU seconds and peak RSS in bytes.
#[cfg(unix)]
fn resources() -> (f64, i64) {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    assert_eq!(
        unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) },
        0
    );
    let usage = unsafe { usage.assume_init() };
    let seconds = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1_000_000.0;
    (
        seconds(usage.ru_utime) + seconds(usage.ru_stime),
        if cfg!(target_os = "linux") {
            usage.ru_maxrss * 1024
        } else {
            usage.ru_maxrss
        },
    )
}
#[cfg(windows)]
fn resources() -> (f64, i64) {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{GetCurrentProcess, GetProcessTimes},
        },
    };
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    let mut memory: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    unsafe {
        let process = GetCurrentProcess();
        assert_ne!(
            GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user),
            0
        );
        assert_ne!(
            GetProcessMemoryInfo(process, &mut memory, std::mem::size_of_val(&memory) as u32),
            0
        );
    }
    // FILETIME is expressed in 100-nanosecond intervals.
    let seconds = |t: FILETIME| {
        ((u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)) as f64 / 10_000_000.0
    };
    (
        seconds(kernel) + seconds(user),
        memory.PeakWorkingSetSize as i64,
    )
}
fn percentile(values: &mut [f64], fraction: f64) -> f64 {
    if values.is_empty() {
        return f64::NAN;
    }
    values.sort_by(f64::total_cmp);
    values[((values.len() - 1) as f64 * fraction).round() as usize]
}
fn target(address: SocketAddr) -> Target {
    Target {
        host: address.ip().to_string(),
        port: address.port(),
    }
}

async fn tcp_short(proxy: Arc<dyn outbound::Outbound>) -> serde_json::Value {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = target(listener.local_addr().unwrap());
    let echo = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut data = [0; 64];
                stream.read_exact(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
    });
    let mut latencies = Vec::new();
    let cpu_start = resources().0;
    let wall = Instant::now();
    let mut remote_records = 0;
    // Timed request count (plus 50 warmup requests); defaults to 1000.
    let requests: usize =
        std::env::var("CAGE_BENCH_REQUESTS").map_or(1000, |value| value.parse().unwrap());
    for iteration in 0..requests + 50 {
        let trace = outbound::timing::Trace::default();
        let started = Instant::now();
        trace
            .scope(async {
                let mut stream = proxy
                    .connect_tcp(&destination, Exit::default())
                    .await
                    .unwrap();
                stream.write_all(&[37; 64]).await.unwrap();
                stream.flush().await.unwrap();
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, [37; 64]);
            })
            .await;
        if iteration >= 50 {
            latencies.push(started.elapsed().as_secs_f64() * 1000.0);
            remote_records += usize::from(!trace.snapshot().remote.is_empty());
        }
    }
    let cpu = resources().0 - cpu_start;
    echo.abort();
    let _ = echo.await;
    serde_json::json!({"requests":requests,"p50_ms":percentile(&mut latencies,0.5),"p95_ms":percentile(&mut latencies,0.95),"cpu_seconds":cpu,"wall_seconds":wall.elapsed().as_secs_f64(),"remote_records":remote_records})
}

async fn tcp_bulk(proxy: Arc<dyn outbound::Outbound>, upload: bool) -> serde_json::Value {
    const SIZE: usize = 256 * 1024 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = target(listener.local_addr().unwrap());
    let echo = tokio::spawn(async move {
        for round in 0..5 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let size = if round == 0 { 1024 * 1024 } else { SIZE };
            let mut buffer = vec![37; 65536];
            if upload {
                let mut received = 0;
                while received < size {
                    let n = stream.read(&mut buffer).await.unwrap();
                    assert!(n > 0);
                    assert!(buffer[..n].iter().all(|b| *b == 37));
                    received += n;
                }
                assert_eq!(received, size);
                stream
                    .write_all(&(size as u64).to_be_bytes())
                    .await
                    .unwrap();
            } else {
                assert_eq!(stream.read_u8().await.unwrap(), 1);
                for _ in 0..size / 65536 {
                    stream.write_all(&buffer).await.unwrap();
                }
            }
            stream.shutdown().await.unwrap();
        }
    });
    let mut elapsed = Vec::new();
    let mut cpu = 0.0;
    let mut remote_records = 0;
    for round in 0..5 {
        let size = if round == 0 { 1024 * 1024 } else { SIZE };
        let trace = outbound::timing::Trace::default();
        let cpu_start = resources().0;
        let started = Instant::now();
        trace
            .scope(async {
                let mut stream = proxy
                    .connect_tcp(&destination, Exit::default())
                    .await
                    .unwrap();
                let mut buffer = vec![37; 65536];
                if upload {
                    for _ in 0..size / 65536 {
                        stream.write_all(&buffer).await.unwrap();
                    }
                    stream.flush().await.unwrap();
                    let mut ack = Vec::new();
                    stream.read_to_end(&mut ack).await.unwrap();
                    assert_eq!(ack, (size as u64).to_be_bytes());
                } else {
                    stream.write_all(&[1]).await.unwrap();
                    stream.flush().await.unwrap();
                    let mut received = 0;
                    loop {
                        let n = stream.read(&mut buffer).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        assert!(buffer[..n].iter().all(|b| *b == 37));
                        received += n;
                    }
                    assert_eq!(received, size);
                }
            })
            .await;
        if round > 0 {
            elapsed.push(started.elapsed().as_secs_f64());
            cpu += resources().0 - cpu_start;
            remote_records += usize::from(!trace.snapshot().remote.is_empty());
        }
    }
    echo.await.unwrap();
    let seconds: f64 = elapsed.iter().sum();
    serde_json::json!({"bytes":4*SIZE,"wall_seconds":seconds,"mib_per_second":4.0*SIZE as f64/1048576.0/seconds,"cpu_seconds":cpu,"remote_records":remote_records})
}

async fn udp_case(proxy: Arc<dyn outbound::Outbound>, workload: &str) -> serde_json::Value {
    let size = match workload {
        "udp_load1200" => 1200,
        "udp_load5000" => 5000,
        _ => 64,
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = target(socket.local_addr().unwrap());
    // Size the target receive buffer generously so default-buffer drops do not skew measurements.
    socket2::SockRef::from(&socket)
        .set_recv_buffer_size(4 * 1024 * 1024)
        .unwrap();
    let echo = tokio::spawn(async move {
        let mut buffer = vec![0; 8192];
        loop {
            let (n, peer) = socket.recv_from(&mut buffer).await.unwrap();
            socket.send_to(&buffer[..n], peer).await.unwrap();
        }
    });
    let trace = outbound::timing::Trace::default();
    let udp: Arc<dyn Datagrams> = Arc::from(
        trace
            .scope(proxy.udp_session(Exit::default()))
            .await
            .unwrap(),
    );
    let payload = vec![37; size];
    for _ in 0..20 {
        trace
            .scope(udp.send_to(&destination, &payload))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), udp.recv_from())
                .await
                .unwrap()
                .unwrap()
                .1,
            payload
        );
    }
    let cpu_start = resources().0;
    let wall = Instant::now();
    let mut latencies = Vec::new();
    let count;
    let mut duplicates = 0;
    if workload == "udp_rtt" {
        count = 5000;
        for _ in 0..count {
            let started = Instant::now();
            trace
                .scope(udp.send_to(&destination, &payload))
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), udp.recv_from())
                    .await
                    .unwrap()
                    .unwrap()
                    .1,
                payload
            );
            latencies.push(started.elapsed().as_secs_f64() * 1000.0);
        }
    } else {
        let rate = if size == 5000 { 2000 } else { 8000 };
        count = rate * 2;
        let sending = udp.clone();
        let dest = destination.clone();
        let send_trace = trace.clone();
        let mut sender = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut data = vec![37; size];
            for batch in 0..count / (rate / 1000) {
                ticker.tick().await;
                for offset in 0..rate / 1000 {
                    let seq = batch * (rate / 1000) + offset;
                    data[..4].copy_from_slice(&(seq as u32).to_be_bytes());
                    data[4..12].copy_from_slice(&(wall.elapsed().as_nanos() as u64).to_be_bytes());
                    send_trace
                        .scope(sending.send_to(&dest, &data))
                        .await
                        .unwrap();
                }
            }
        });
        let mut seen = vec![false; count];
        let mut done = false;
        let mut deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let received = tokio::select! {
                result=&mut sender, if !done=>{result.unwrap();done=true;deadline=tokio::time::Instant::now()+Duration::from_millis(400);continue;},
                result=tokio::time::timeout_at(deadline,udp.recv_from())=>match result {Ok(Ok(packet))=>packet,Ok(Err(e))=>panic!("{e}"),Err(_)=>break},
            };
            let data = received.1;
            assert_eq!(data.len(), size);
            assert!(data[12..].iter().all(|b| *b == 37));
            let seq = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
            assert!(seq < count);
            if seen[seq] {
                duplicates += 1;
                continue;
            }
            seen[seq] = true;
            let sent = u64::from_be_bytes(data[4..12].try_into().unwrap());
            latencies.push((wall.elapsed().as_nanos() as f64 - sent as f64) / 1_000_000.0);
            if latencies.len() == count {
                if !done {
                    (&mut sender).await.unwrap();
                }
                break;
            }
        }
        if !done && !sender.is_finished() {
            sender.abort();
            let _ = sender.await;
        }
    }
    let wall_seconds = wall.elapsed().as_secs_f64();
    let cpu = resources().0 - cpu_start;
    echo.abort();
    let _ = echo.await;
    serde_json::json!({"payload_size":size,"sent":count,"received":latencies.len(),"duplicates":duplicates,"loss_percent":100.0*(count-latencies.len()) as f64/count as f64,"p50_ms":percentile(&mut latencies,0.5),"p95_ms":percentile(&mut latencies,0.95),"cpu_seconds":cpu,"wall_seconds":wall_seconds,"delivered_packets_per_second":latencies.len() as f64/wall_seconds,"remote_records":trace.snapshot().remote.len()})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "explicit isolated release A/B benchmark"]
async fn performance() {
    let protocol = std::env::var("CAGE_BENCH_PROTOCOL").unwrap();
    let kind = match protocol.as_str() {
        "tuic-quic" => "tuic",
        "vless-tls" => "vless",
        "socks5-tls" => "socks5",
        other => other,
    };
    let workload = std::env::var("CAGE_BENCH_WORKLOAD").unwrap();
    let congestion = std::env::var("CAGE_BENCH_CONGESTION").unwrap_or_else(|_| "cubic".into());
    let zero_rtt = std::env::var("CAGE_BENCH_ZERO_RTT").is_ok_and(|value| value == "1");
    // Client outbound bypassDscp; 0 disables marking.
    let dscp: u8 = std::env::var("CAGE_BENCH_DSCP").map_or(0, |value| value.parse().unwrap());
    // macOS batched send/recv toggle for within-build A/B comparison; must be set before server bind and mirrored in both configs so the engine does not reset it.
    let apple_batch = std::env::var("CAGE_BENCH_APPLE_BATCH").map_or(true, |value| value == "1");
    outbound::quic::set_apple_batch(apple_batch);
    let mut tweak = serde_json::json!({"quic":{"appleBatch":apple_batch}});
    // Per-send segment cap (tweak.quic.maxTransmitSegments) to isolate batched syscalls from segment coalescing.
    if let Ok(segments) = std::env::var("CAGE_BENCH_SEGMENTS") {
        tweak["quic"]["maxTransmitSegments"] = segments.parse::<u64>().unwrap().into();
    }
    // For standalone diagnostic runs only (e.g., verifying transmitted segment counts); leave logging off during timed runs.
    if let Ok(filter) = std::env::var("CAGE_BENCH_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_writer(std::io::stderr)
            .try_init();
    }
    tokio::time::timeout(Duration::from_secs(90),async {
        let files=CertificateFiles::new();
        let secure=kind=="tuic" || protocol.ends_with("-tls");
        let (address,server)=if kind=="socks5" && !secure {
            plain_mixed().await
        } else {
            let mut entry=serde_json::json!({"name":"server","type":kind,"listen":"127.0.0.1:0","users":[{"uuid":UUID}]});
            if kind == "tuic" {entry["users"][0]["password"]=PASSWORD.into();}
            if secure {entry["tls"]=files.tls();}
            if kind == "socks5" {
                entry.as_object_mut().unwrap().remove("users");
            }
            if kind == "tuic" { entry["congestion"] = congestion.clone().into(); entry["tls"]["zeroRtt"] = zero_rtt.into(); }
            let mut config: ProxyConfig=serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"tweak":tweak,"inbounds":[entry]})).unwrap();
            if kind == "tuic" {
                assert_eq!(serde_json::to_value(config.inbounds[0].congestion_controller).unwrap(), congestion);
                assert_eq!(config.inbounds[0].tls.as_ref().unwrap().zero_rtt, zero_rtt);
            }
            let (address,task)=start(&mut config).await;
            (address,tokio::spawn(async move {let _=task.await;}))
        };
        let mut node=client_node(kind,address,secure,false,if protocol == "tuic-quic" { "quic" } else { "native" });
        if kind=="socks5" {
            node.as_object_mut().unwrap().remove("uuid");
            if !secure {
                for field in ["sni", "skipCertVerify"] { node.as_object_mut().unwrap().remove(field); }
            }
        }
        if kind == "tuic" { node["congestion"] = congestion.clone().into(); node["zeroRtt"] = zero_rtt.into(); }
        let config: ProxyConfig=serde_json::from_value(serde_json::json!({"tweak":tweak,"egress":{"dscp":dscp},"proxies":[node]})).unwrap();
        if kind == "tuic" {
            match &config.proxies[0].kind {
                engine::ProxyKind::Tuic { congestion_controller, zero_rtt: actual_zero_rtt, .. } => {
                    assert_eq!(serde_json::to_value(congestion_controller).unwrap(), congestion);
                    assert_eq!(*actual_zero_rtt, zero_rtt);
                }
                _ => panic!("expected TUIC config"),
            }
        }
        let engine=Engine::new(&config).unwrap();
        let proxy = engine.proxy(0).unwrap();
        let metrics=match workload.as_str(){"tcp_short"=>tcp_short(proxy).await,"tcp_download"=>tcp_bulk(proxy,false).await,"tcp_upload"=>tcp_bulk(proxy,true).await,_=>udp_case(proxy,&workload).await};
        assert_eq!(metrics["remote_records"].as_u64().unwrap(), 0);
        server.abort();let _=server.await;
        println!("BENCH_JSON {}",serde_json::json!({"protocol":protocol,"workload":workload,"congestion":if kind=="tuic" {Some(&congestion)} else {None},"zero_rtt":kind=="tuic" && zero_rtt,"dscp":dscp,"apple_batch":apple_batch,"segments":tweak["quic"]["maxTransmitSegments"],"peak_rss_bytes":resources().1,"metrics":metrics}));
    }).await.unwrap();
}
