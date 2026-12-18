//! Proxy-path benchmarks: client, server, and target run in the same process over real loopback sockets.
//! All-core and single-core runs drive the entire pipeline with the corresponding worker thread count. Measure each protocol in a separate process so peak RSS is unaffected by other protocols.
use crate::{Spread, environment::Environment, primitives::Primitive, resources, workload};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const USER: &str = "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234";
const PASSWORD: &str = "benchmark-only-credential";
const CABLE_PSK: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const GIB: f64 = (1u64 << 30) as f64;
const PAYLOAD: usize = 64;
const PACED_TCP_BYTES_PER_SECOND: u64 = 25_000_000; // 200 Mbit/s
const UDP_PAYLOAD_BYTES: usize = 1200;
const UDP_PACKETS_PER_SECOND: u32 = 5_000; // 48 Mbit/s

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Direct,
    VlessTls,
    Anytls,
    CageWire,
    CageWireNoPrewarm,
    CageWireKtlsClient,
    CageWireKtlsServer,
    CageWireRaw,
    CageWireChunked,
    CageWireKtls,
    CageCableH2,
    CageCableH3,
    CageCableCdnH2,
    CageCableCdnWss,
    Tuic,
    Hysteria2,
}

impl Protocol {
    pub const ALL: [Self; 10] = [
        Self::Direct,
        Self::VlessTls,
        Self::Anytls,
        Self::CageWire,
        Self::CageCableH2,
        Self::CageCableH3,
        Self::CageCableCdnH2,
        Self::CageCableCdnWss,
        Self::Tuic,
        Self::Hysteria2,
    ];

    fn wire_ktls(self) -> Option<(bool, bool)> {
        match self {
            Self::CageWireKtls => Some((true, true)),
            Self::CageWire | Self::CageWireRaw | Self::CageWireChunked | Self::CageWireNoPrewarm => Some((false, false)),
            Self::CageWireKtlsClient => Some((true, false)),
            Self::CageWireKtlsServer => Some((false, true)),
            _ => None,
        }
    }
}

pub struct Options {
    pub seconds: f64,
    pub rounds: usize,
}

#[derive(Serialize)]
pub struct Report {
    pub environment: Environment,
    pub seconds: f64,
    pub rounds: usize,
    pub workers: usize,
    pub primitives: Vec<Primitive>,
    pub protocols: Vec<ProtocolResult>,
}

#[derive(Serialize, Deserialize)]
pub struct Bulk {
    pub bytes_per_second: Spread,
    pub cpu_seconds_per_gib: Option<Spread>,
    pub user_seconds_per_gib: Option<Spread>,
    pub system_seconds_per_gib: Option<Spread>,
}

#[derive(Serialize, Deserialize)]
pub struct Latency {
    pub p50_seconds: f64,
    pub p95_seconds: f64,
    pub samples: usize,
}

#[derive(Serialize, Deserialize)]
pub struct PacedTcp {
    pub target_bytes_per_second: u64,
    pub bytes_per_second: Spread,
    pub cpu_percent: Option<Spread>,
    pub resident_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct UdpRate {
    pub payload_bytes: usize,
    pub packets_per_second: u32,
    pub loss_fraction: Spread,
    pub cpu_percent: Option<Spread>,
    pub latency: Option<Latency>,
}

#[derive(Serialize, Deserialize)]
pub struct ProtocolResult {
    pub protocol: Protocol,
    pub download: Option<Bulk>,
    pub upload: Option<Bulk>,
    pub download_8: Option<Bulk>,
    pub upload_8: Option<Bulk>,
    pub download_8_single_core: Option<Bulk>,
    pub download_200m: Option<PacedTcp>,
    pub udp_rate: Option<UdpRate>,
    pub latency_stream: Option<Latency>,
    pub latency_open: Option<Latency>,
    pub peak_resident_bytes: Option<u64>,
    pub errors: Vec<String>,
}

/// Primitive benchmark duration is half of a single throughput round.
pub fn primitive_duration(options: &Options) -> Duration {
    Duration::from_secs_f64((options.seconds / 2.0).clamp(0.2, 2.0))
}

pub fn measure(
    protocol: Protocol,
    options: &Options,
    progress: &mut dyn FnMut(&'static str),
) -> ProtocolResult {
    let workers = crate::cores();
    let mut result = ProtocolResult {
        protocol,
        download: None,
        upload: None,
        download_8: None,
        upload_8: None,
        download_8_single_core: None,
        download_200m: None,
        udp_rate: None,
        latency_stream: None,
        latency_open: None,
        peak_resident_bytes: None,
        errors: Vec::new(),
    };
    let certificates = match Certificates::create() {
        Ok(certificates) => certificates,
        Err(error) => {
            result.errors.push(error.to_string());
            return result;
        }
    };
    let outcome = group(protocol, workers, &certificates, |fixture, runtime| {
        for (id, streams, slot) in [
            ("download", 1, &mut result.download),
            ("upload", 1, &mut result.upload),
            ("download-8", 8, &mut result.download_8),
            ("upload-8", 8, &mut result.upload_8),
        ] {
            progress(id);
            let measured =
                runtime.block_on(bulk(fixture, id.trim_end_matches("-8"), streams, options));
            match measured {
                Ok(bulk) => *slot = Some(bulk),
                Err(error) => result.errors.push(format!("{id}: {error}")),
            }
        }
        progress("download-200m");
        match runtime.block_on(paced_tcp(fixture, PACED_TCP_BYTES_PER_SECOND, options)) {
            Ok(paced) => result.download_200m = Some(paced),
            Err(error) => result.errors.push(format!("download-200m: {error}")),
        }
        progress("udp-rate");
        match runtime.block_on(udp_rate(
            fixture,
            UDP_PAYLOAD_BYTES,
            UDP_PACKETS_PER_SECOND,
            options,
        )) {
            Ok(udp) => result.udp_rate = Some(udp),
            Err(error) => result.errors.push(format!("udp-rate: {error}")),
        }
        for (id, samples) in [("latency-stream", 500), ("latency-open", 200)] {
            progress(id);
            match runtime.block_on(latency(fixture, id, samples, options.rounds)) {
                Ok(latency) if id == "latency-stream" => result.latency_stream = Some(latency),
                Ok(latency) => result.latency_open = Some(latency),
                Err(error) => result.errors.push(format!("{id}: {error}")),
            }
        }
    });
    if let Err(error) = outcome {
        result.errors.push(error.to_string());
    }
    // Sample peak RSS before the single-core run so it reflects only the all-core measurements.
    result.peak_resident_bytes = resources::snapshot(Instant::now())
        .ok()
        .map(|sample| sample.peak_lifetime_resident_bytes);
    if workers > 1 {
        progress("download-8-single-core");
        let outcome = group(protocol, 1, &certificates, |fixture, runtime| match runtime
            .block_on(bulk(fixture, "download", 8, options))
        {
            Ok(bulk) => result.download_8_single_core = Some(bulk),
            Err(error) => result
                .errors
                .push(format!("download-8-single-core: {error}")),
        });
        if let Err(error) = outcome {
            result
                .errors
                .push(format!("download-8-single-core: {error}"));
        }
    }
    result
}

struct Fixture {
    proxy: SocketAddr,
    target: SocketAddr,
}

/// Starts the target, server, and client on the given number of worker threads, runs the benchmark body, and shuts down.
fn group(
    protocol: Protocol,
    workers: usize,
    certificates: &Certificates,
    body: impl FnOnce(&Fixture, &tokio::runtime::Runtime),
) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;
    let stop = Arc::new(AtomicBool::new(false));
    let started = runtime.block_on(async {
        let (target, target_task) = workload::target().await?;
        let mut tasks = vec![target_task];
        let client_port = free_port()?;
        let (server, client) = configs(protocol, client_port, free_port()?, certificates);
        for config in server.into_iter().chain([client]) {
            let config: engine::ProxyConfig = serde_json::from_value(config).map_err(io::Error::other)?;
            config.validate().map_err(io::Error::other)?;
            let (ready, receiver) = std::sync::mpsc::sync_channel(1);
            let service_stop = stop.clone();
            let mut task = tokio::spawn(async move {
                server::serve(config, None, None, service_stop, Some(ready)).await.map_err(io::Error::other)
            });
            let ready = tokio::task::spawn_blocking(move || receiver.recv_timeout(Duration::from_secs(10)));
            tokio::select! {
                result = ready => { result.map_err(io::Error::other)?.map_err(|_| io::Error::other("proxy did not start"))?; }
                result = &mut task => {
                    result.map_err(io::Error::other)??;
                    return Err(io::Error::other("proxy exited before readiness"));
                }
            }
            tasks.push(task);
        }
        Ok::<_, io::Error>((Fixture { proxy: SocketAddr::from(([127, 0, 0, 1], client_port)), target }, tasks))
    });
    let result = started.map(|(fixture, tasks)| {
        body(&fixture, &runtime);
        tasks
    });
    stop.store(true, Ordering::Release);
    if let Ok(tasks) = &result {
        for task in tasks {
            task.abort();
        }
    }
    runtime.shutdown_timeout(Duration::from_secs(2));
    result.map(drop)
}

fn load(
    fixture: &Fixture,
    workload: &str,
    streams: usize,
    seconds: f64,
    samples: usize,
) -> workload::Load {
    workload::Load {
        proxy: fixture.proxy,
        target: fixture.target,
        workload: workload.into(),
        streams,
        seconds,
        warmup_seconds: seconds.min(0.5),
        samples,
        warmup_samples: (samples / 10).max(1),
        payload_bytes: PAYLOAD,
        packets_per_second: 1,
        rate_bytes_per_second: 0,
        timeout_seconds: seconds + 120.0,
    }
}

async fn paced_tcp(
    fixture: &Fixture,
    rate_bytes_per_second: u64,
    options: &Options,
) -> io::Result<PacedTcp> {
    let mut load = load(fixture, "download-rate", 1, options.seconds, 1);
    load.rate_bytes_per_second = rate_bytes_per_second;
    workload::run(&load, true).await?;
    let started = Instant::now();
    let (mut rates, mut cpus, mut rss) = (Vec::new(), Vec::new(), None);
    for _ in 0..options.rounds {
        let before = resources::snapshot(started)?;
        let metrics = workload::run(&load, false).await?;
        let after = resources::snapshot(started)?;
        rates.push(number(&metrics, "goodput_bytes_per_second")?);
        let wall = (after.monotonic_seconds - before.monotonic_seconds).max(1e-6);
        let cpu =
            after.user_seconds + after.system_seconds - before.user_seconds - before.system_seconds;
        cpus.push(cpu / wall * 100.0);
        if let Some(bytes) = after.resident_bytes {
            rss = Some(rss.map_or(bytes, |prev: u64| prev.max(bytes)));
        }
    }
    Ok(PacedTcp {
        target_bytes_per_second: rate_bytes_per_second,
        bytes_per_second: Spread::of(&rates)
            .ok_or_else(|| io::Error::other("no paced throughput samples"))?,
        cpu_percent: Spread::of(&cpus),
        resident_bytes: rss,
    })
}

async fn udp_rate(
    fixture: &Fixture,
    payload_bytes: usize,
    packets_per_second: u32,
    options: &Options,
) -> io::Result<UdpRate> {
    let mut load = load(fixture, "udp-rate", 1, options.seconds, 1);
    load.payload_bytes = payload_bytes;
    load.packets_per_second = packets_per_second;
    workload::run(&load, true).await?;
    let started = Instant::now();
    let (mut losses, mut cpus, mut pooled) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..options.rounds {
        let before = resources::snapshot(started)?;
        let metrics = workload::run(&load, false).await?;
        let after = resources::snapshot(started)?;
        losses.push(number(&metrics, "loss_fraction")?);
        let wall = (after.monotonic_seconds - before.monotonic_seconds).max(1e-6);
        let cpu =
            after.user_seconds + after.system_seconds - before.user_seconds - before.system_seconds;
        cpus.push(cpu / wall * 100.0);
        if let Some(values) = metrics["samples_seconds"].as_array() {
            pooled.extend(values.iter().filter_map(Value::as_f64));
        }
    }
    let latency = if pooled.is_empty() {
        None
    } else {
        pooled.sort_by(f64::total_cmp);
        let percentile =
            |p: f64| pooled[((p * pooled.len() as f64).ceil() as usize).clamp(1, pooled.len()) - 1];
        Some(Latency {
            p50_seconds: percentile(0.5),
            p95_seconds: percentile(0.95),
            samples: pooled.len(),
        })
    };
    Ok(UdpRate {
        payload_bytes,
        packets_per_second,
        loss_fraction: Spread::of(&losses)
            .ok_or_else(|| io::Error::other("no UDP rate samples"))?,
        cpu_percent: Spread::of(&cpus),
        latency,
    })
}

async fn bulk(
    fixture: &Fixture,
    workload: &str,
    streams: usize,
    options: &Options,
) -> io::Result<Bulk> {
    let load = load(fixture, workload, streams, options.seconds, 1);
    workload::run(&load, true).await?;
    let started = Instant::now();
    let (mut rates, mut costs, mut user_costs, mut system_costs) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for _ in 0..options.rounds {
        let before = resources::snapshot(started)?;
        let metrics = workload::run(&load, false).await?;
        let after = resources::snapshot(started)?;
        let bytes = number(&metrics, "bytes")?;
        rates.push(number(&metrics, "goodput_bytes_per_second")?);
        if bytes > 0.0 {
            let user = (after.user_seconds - before.user_seconds) / (bytes / GIB);
            let system = (after.system_seconds - before.system_seconds) / (bytes / GIB);
            costs.push(user + system);
            user_costs.push(user);
            system_costs.push(system);
        }
    }
    Ok(Bulk {
        bytes_per_second: Spread::of(&rates)
            .ok_or_else(|| io::Error::other("no throughput samples"))?,
        cpu_seconds_per_gib: Spread::of(&costs),
        user_seconds_per_gib: Spread::of(&user_costs),
        system_seconds_per_gib: Spread::of(&system_costs),
    })
}

async fn latency(
    fixture: &Fixture,
    workload: &str,
    samples: usize,
    rounds: usize,
) -> io::Result<Latency> {
    let load = load(fixture, workload, 1, 1.0, samples);
    workload::run(&load, true).await?;
    let mut pooled = Vec::with_capacity(samples * rounds);
    for _ in 0..rounds {
        let metrics = workload::run(&load, false).await?;
        let values = metrics["samples_seconds"]
            .as_array()
            .ok_or_else(|| io::Error::other("latency samples missing"))?;
        pooled.extend(values.iter().filter_map(Value::as_f64));
    }
    if pooled.is_empty() {
        return Err(io::Error::other("no latency samples"));
    }
    pooled.sort_by(f64::total_cmp);
    let percentile =
        |p: f64| pooled[((p * pooled.len() as f64).ceil() as usize).clamp(1, pooled.len()) - 1];
    Ok(Latency {
        p50_seconds: percentile(0.5),
        p95_seconds: percentile(0.95),
        samples: pooled.len(),
    })
}

fn number(metrics: &Value, key: &str) -> io::Result<f64> {
    metrics[key]
        .as_f64()
        .ok_or_else(|| io::Error::other(format!("{key} missing")))
}

/// Finds a port free on both TCP and UDP for shared TCP/QUIC inbounds.
fn free_port() -> io::Result<u16> {
    for _ in 0..16 {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        let port = tcp.local_addr()?.port();
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err(io::Error::other("no free loopback port"))
}

/// Generates server and client configurations for local benchmarks.
fn configs(
    protocol: Protocol,
    client_port: u16,
    server_port: u16,
    certificates: &Certificates,
) -> (Option<Value>, Value) {
    let tls = json!({"cert":{"type":"file","certificate":certificates.certificate,"privateKey":certificates.key}});
    let (inbound, node) = match protocol {
        Protocol::Direct => (None, None),
        Protocol::VlessTls => (
            Some(json!({"type":"vless", "users":[{"uuid":USER}], "tls":tls})),
            Some(json!({"type":"vless", "uuid":USER, "tls":{}})),
        ),
        Protocol::Anytls => (
            Some(json!({"type":"anytls", "users":[{"password":PASSWORD}], "tls":tls})),
            Some(json!({"type":"anytls", "password":PASSWORD})),
        ),
        Protocol::CageWire | Protocol::CageWireNoPrewarm | Protocol::CageWireRaw | Protocol::CageWireChunked | Protocol::CageWireKtls | Protocol::CageWireKtlsClient | Protocol::CageWireKtlsServer => {
            let raw=protocol==Protocol::CageWireRaw;
            let (client_ktls,server_ktls)=protocol.wire_ktls().unwrap();
            let threshold=if protocol==Protocol::CageWireChunked {Value::Null}else{json!(1048576)};
            (
                Some(json!({"type":"cage-wire","serviceId":"localhost",
                    "users":[{"uuid":USER,"psk":CABLE_PSK}],"tls":tls,
                    "tcp":{"rawEscalationBytes":threshold},"ktls":{"enabled":server_ktls}})),
                Some(json!({"type":"cage-wire","serviceId":"localhost","uuid":USER,"psk":CABLE_PSK,
                    "tls":{"sni":"localhost","skipCertVerify":true},
                    "tcp":{"mode":if raw{"raw"}else{"chunked"},"rawEscalationBytes":threshold},
                    "prewarm":{"enabled":protocol!=Protocol::CageWireNoPrewarm},"ktls":{"enabled":client_ktls}}))
            )
        }
        Protocol::CageCableH2 => (
            Some(json!({
                "type":"cage-cable",
                "access":"direct",
                "serviceId":"localhost",
                "users":[{"uuid":USER, "psk":CABLE_PSK}],
                "tls":tls
            })),
            Some(json!({
                "type":"cage-cable",
                "access":"direct",
                "carrier":"h2",
                "serviceId":"localhost",
                "uuid":USER,
                "psk":CABLE_PSK
            })),
        ),
        Protocol::CageCableH3 => (
            Some(json!({
                "type":"cage-cable",
                "access":"direct",
                "serviceId":"localhost",
                "users":[{"uuid":USER, "psk":CABLE_PSK}],
                "tls":tls
            })),
            Some(json!({
                "type":"cage-cable",
                "access":"direct",
                "carrier":"h3",
                "serviceId":"localhost",
                "uuid":USER,
                "psk":CABLE_PSK
            })),
        ),
        Protocol::CageCableCdnH2 => (
            Some(json!({
                "type":"cage-cable",
                "access":"cdn",
                "serviceId":"localhost",
                "users":[{"uuid":USER, "psk":CABLE_PSK}],
                "tls":tls
            })),
            Some(json!({
                "type":"cage-cable",
                "access":"cdn",
                "carrier":"h2",
                "serviceId":"localhost",
                "uuid":USER,
                "psk":CABLE_PSK
            })),
        ),
        Protocol::CageCableCdnWss => (
            Some(json!({
                "type":"cage-cable",
                "access":"cdn",
                "serviceId":"localhost",
                "users":[{"uuid":USER, "psk":CABLE_PSK}],
                "tls":tls
            })),
            Some(json!({
                "type":"cage-cable",
                "access":"cdn",
                "carrier":"ws",
                "serviceId":"localhost",
                "uuid":USER,
                "psk":CABLE_PSK
            })),
        ),
        Protocol::Tuic => (
            Some(
                json!({"type":"tuic", "users":[{"uuid":USER, "password":PASSWORD}], "tls":tls, "congestion":"cubic"}),
            ),
            Some(
                json!({"type":"tuic", "uuid":USER, "password":PASSWORD, "congestion":"cubic",
                "zeroRtt":false, "udpRelayMode":"native"}),
            ),
        ),
        Protocol::Hysteria2 => (
            Some(json!({
                "type":"hysteria2",
                "users":[{"password":PASSWORD}],
                "congestion":"cubic",
                "tls":tls
            })),
            Some(json!({"type":"hysteria2", "password":PASSWORD})),
        ),
    };
    let server = inbound.map(|mut inbound| {
        inbound["name"] = json!("benchmark-server");
        inbound["listen"] = json!(format!("127.0.0.1:{server_port}"));
        json!({"inbounds":[inbound], "rules":["MATCH,DIRECT"]})
    });
    let proxies: Vec<Value> = node
        .into_iter()
        .map(|mut node| {
            for (key, value) in [
                ("name", json!("benchmark-proxy")),
                ("server", json!("127.0.0.1")),
                ("port", json!(server_port)),
            ] {
                node[key] = value;
            }
            if protocol.wire_ktls().is_none() {
                node["tls"]=json!({"sni":"localhost","skipCertVerify":true});
            }
            node
        })
        .collect();
    let rule = if proxies.is_empty() {
        "MATCH,DIRECT"
    } else {
        "MATCH,benchmark-proxy"
    };
    let client = json!({
        "inbounds":[{"name":"benchmark-socks", "type":"mixed", "listen":format!("127.0.0.1:{client_port}")}],
        "proxies":proxies, "rules":[rule],
    });
    (server, client)
}

/// Temporary self-signed certificate created for the benchmark and deleted on drop.
struct Certificates {
    directory: PathBuf,
    certificate: String,
    key: String,
}

impl Certificates {
    fn create() -> io::Result<Self> {
        let directory = std::env::temp_dir().join(format!("cage-bench-{}", std::process::id()));
        std::fs::create_dir_all(&directory)?;
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .map_err(io::Error::other)?;
        let certificate = directory.join("cert.pem");
        let key = directory.join("key.pem");
        std::fs::write(&certificate, certified.cert.pem())?;
        std::fs::write(&key, certified.signing_key.serialize_pem())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        }
        let text = |path: PathBuf| path.to_string_lossy().into_owned();
        Ok(Self {
            certificate: text(certificate),
            key: text(key),
            directory,
        })
    }
}

impl Drop for Certificates {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[cfg(test)]
mod config_schema_tests {
    use super::*;
    #[test]
    fn every_protocol_fixture_uses_the_current_configuration_document() {
        let certs=Certificates::create().unwrap();
        for protocol in Protocol::ALL.into_iter().chain([
            Protocol::CageWireNoPrewarm,Protocol::CageWireKtlsClient,
            Protocol::CageWireKtlsServer,Protocol::CageWireRaw,Protocol::CageWireChunked,Protocol::CageWireKtls
        ]) {
            let (server,client)=configs(protocol,1080,8443,&certs);
            for document in server.into_iter().chain([client]){
                let config:engine::ProxyConfig=serde_json::from_value(document).unwrap_or_else(|e|panic!("{protocol:?}: {e}"));
                config.validate().unwrap_or_else(|e|panic!("{protocol:?}: {e}"));
            }
        }
    }
}
