//! Single-connection QUIC WAN benchmark driver between two network namespaces (`10.203.0.1` client and `10.203.0.2:4433` server).
#[path = "wan/tail.rs"]
mod tail;

use std::{
    cell::Cell,
    env, fs,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use quinn::{
    ClientConfig, Connection, ConnectionError, Endpoint, RecvStream, SendStream, ServerConfig,
    TransportConfig,
    congestion::{ControllerFactory, CubicConfig, QuicheBbr2Config, QuicheBbrConfig},
    rustls::{
        RootCertStore,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    },
};
use serde_json::{Value, json};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until, timeout_at};

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 203, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 203, 0, 2);
const CHUNK: usize = 16 * 1024;

// Optional diagnostic-only subscriber. The existing Quinn loss-timer trace is
// the source of truth; do not infer a PTO from inter-packet timing or total
// congestion events. Normal performance runs do not install a subscriber.
static TRACE_PTO: AtomicBool = AtomicBool::new(false);
static PTO_EVENTS: AtomicU64 = AtomicU64::new(0);

struct PtoSubscriber;

impl tracing::Subscriber for PtoSubscriber {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        m.is_event()
            && m.target().starts_with("quinn_proto::connection")
            && m.fields().field("in_flight").is_some()
            && m.fields().field("count").is_some()
            && m.fields().field("space").is_some()
    }
    fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
        Some(tracing::metadata::LevelFilter::TRACE)
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(bool);
        impl tracing::field::Visit for Message {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "message" {
                    self.0 = value == "PTO fired";
                }
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}").trim_matches('"') == "PTO fired";
                }
            }
        }
        if self.enabled(event.metadata()) {
            let mut message = Message(false);
            event.record(&mut message);
            if message.0 {
                PTO_EVENTS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn setting(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn number(name: &str, default: &str, min: u64, max: u64) -> Result<u64> {
    let value: u64 = setting(name, default)
        .parse()
        .with_context(|| name.to_owned())?;
    ensure!(
        (min..=max).contains(&value),
        "{name} must be in {min}..={max}"
    );
    Ok(value)
}

struct Options {
    server: bool,
    qlog: Option<quinn::QlogStream>,
    upload: bool,
    cc: String,
    window: Option<u64>,
    bytes: u64,
    rate: u64,
    chunk_bytes: usize,
    stream_window_bytes: Option<u64>,
    send_window_bytes: Option<u64>,
    budget: Duration,
    sample_period: Duration,
    warmup: Duration,
}

impl Options {
    fn new(role: &str) -> Result<Self> {
        ensure!(
            matches!(role, "server" | "client"),
            "role must be server or client"
        );
        let direction = setting("WAN_DIRECTION", "download");
        ensure!(
            matches!(direction.as_str(), "upload" | "download"),
            "unknown direction"
        );
        let window = match setting("WAN_WINDOW", "default").as_str() {
            "default" => None,
            _ => Some(number("WAN_WINDOW", "12000", 4800, 16 * 1024 * 1024)?),
        };
        let optional_window = |name| -> Result<Option<u64>> {
            match setting(name, "default").as_str() {
                "default" => Ok(None),
                _ => Ok(Some(number(name, "default", 1, 64 * 1024 * 1024)?)),
            }
        };
        Ok(Self {
            server: role == "server",
            qlog: None,
            upload: direction == "upload",
            cc: setting("WAN_CC", "taut"),
            window,
            bytes: number("WAN_BYTES", "262144", 1, 1 << 30)?,
            rate: number("WAN_RATE_BYTES_S", "0", 0, 1 << 30)?,
            chunk_bytes: number("WAN_CHUNK_BYTES", "16384", 1, CHUNK as u64)? as usize,
            stream_window_bytes: optional_window("WAN_STREAM_WINDOW_BYTES")?,
            send_window_bytes: optional_window("WAN_SEND_WINDOW_BYTES")?,
            budget: Duration::from_secs(number("WAN_TIMEOUT_S", "30", 1, 3600)?),
            sample_period: Duration::from_millis(number("WAN_SAMPLE_MS", "250", 10, 60_000)?),
            warmup: Duration::from_millis(number("WAN_WARMUP_MS", "0", 0, 30_000)?),
        })
    }

    fn transport(&self) -> Result<Arc<TransportConfig>> {
        macro_rules! factory {
            ($ty:ty) => {{
                let mut config = <$ty>::default();
                if let Some(window) = self.window {
                    config.initial_window(window);
                }
                Arc::new(config)
            }};
        }
        let cc: Arc<dyn ControllerFactory + Send + Sync> = match self.cc.as_str() {
            "taut" => factory!(taut::TautConfig),
            "bbr-quiche" => factory!(QuicheBbrConfig),
            "bbr2" => factory!(QuicheBbr2Config),
            "cubic" => factory!(CubicConfig),
            _ => bail!("unknown WAN_CC {}", self.cc),
        };
        let mut config = TransportConfig::default();
        // Linux can segment UDP GSO skbs after applying the egress qdisc.
        // One datagram per skb makes netem loss act on individual packets.
        config.qlog_stream(self.qlog.clone());
        config
            .enable_segmentation_offload(false)
            .congestion_controller_factory(cc);
        if let Some(bytes) = self.stream_window_bytes {
            config.stream_receive_window(quinn::VarInt::from_u64(bytes)?);
        }
        if let Some(bytes) = self.send_window_bytes {
            config.send_window(bytes);
        }
        Ok(Arc::new(config))
    }

    fn endpoint(&self, cert_path: &Path) -> Result<Endpoint> {
        let transport = self.transport()?;
        if self.server {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
            let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
            let mut config =
                ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into())?;
            config.transport_config(transport);
            let endpoint = Endpoint::server(config, SocketAddr::from((SERVER, 4433)))?;
            // The atomic rename also signals that the socket is listening.
            let temp = cert_path.with_extension("tmp");
            fs::write(&temp, cert.cert.der())?;
            fs::rename(temp, cert_path)?;
            Ok(endpoint)
        } else {
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(fs::read(cert_path)?))?;
            let mut config = ClientConfig::with_root_certificates(Arc::new(roots))?;
            config.transport_config(transport);
            let mut endpoint = Endpoint::client(SocketAddr::from((CLIENT, 0)))?;
            endpoint.set_default_client_config(config);
            Ok(endpoint)
        }
    }
}

fn payload_byte(offset: u64) -> u8 {
    (offset.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
}

fn verify(data: &[u8], offset: u64, limit: u64) -> Result<()> {
    ensure!(offset + data.len() as u64 <= limit, "excess payload");
    for (i, &byte) in data.iter().enumerate() {
        let pos = offset + i as u64;
        ensure!(byte == payload_byte(pos), "wrong payload at offset {pos}");
    }
    Ok(())
}

#[derive(Default)]
struct Progress {
    bytes: Cell<u64>,
    started: Cell<Option<Instant>>,
    first_received: Cell<Option<Instant>>,
    finished: Cell<Option<Instant>>,
}

async fn send_payload(opt: &Options, stream: &mut SendStream, progress: &Progress) -> Result<()> {
    let mut buf = [0; CHUNK];
    let chunk = if opt.rate == 0 {
        opt.chunk_bytes as u64
    } else {
        (opt.rate / 50).clamp(1, opt.chunk_bytes as u64)
    };
    let mut next = Instant::now();
    while progress.bytes.get() < opt.bytes {
        let offset = progress.bytes.get();
        let n = (opt.bytes - offset).min(chunk) as usize;
        if opt.rate != 0 {
            sleep_until(next).await;
            next = Instant::now() + Duration::from_secs_f64(n as f64 / opt.rate as f64);
        }
        for (i, byte) in buf[..n].iter_mut().enumerate() {
            *byte = payload_byte(offset + i as u64);
        }
        stream.write_all(&buf[..n]).await?;
        progress.bytes.set(offset + n as u64);
        tracing::trace!(target: "taut_wan_app", bytes = progress.bytes.get(), "submitted");
    }
    stream.finish()?;
    tracing::trace!(target: "taut_wan_app", bytes = progress.bytes.get(), "payload_fin_submitted");
    Ok(())
}

async fn transfer(opt: &Options, conn: &Connection, progress: &Progress) -> Result<()> {
    // Client must send on the bidirectional stream before server can accept it.
    let header = [u8::from(opt.upload)];
    let (mut send, mut recv) = if opt.server {
        let (send, mut recv) = conn.accept_bi().await?;
        let mut actual = [0];
        recv.read_exact(&mut actual).await?;
        ensure!(actual == header, "direction mismatch");
        (send, recv)
    } else {
        // Let the established connection finish normal transport work,
        // including path MTU discovery, before opening the application stream.
        // Only the client waits: the server is already waiting in accept_bi.
        if !opt.warmup.is_zero() {
            sleep_until(Instant::now() + opt.warmup).await;
        }
        let (mut send, recv) = conn.open_bi().await?;
        send.write_all(&header).await?;
        (send, recv)
    };

    progress.started.set(Some(Instant::now()));
    if opt.server != opt.upload {
        send_payload(opt, &mut send, progress).await?;
        ensure!(
            recv.read_to_end(2).await? == b"OK",
            "missing receiver receipt"
        );
        progress.finished.set(Some(Instant::now()));
        tracing::trace!(target: "taut_wan_app", "receipt_verified_close");
        conn.close(0u32.into(), b"verified");
    } else {
        receive_payload(opt.bytes, u64::from(opt.upload), &mut recv, progress).await?;
        progress.finished.set(Some(Instant::now()));
        tracing::trace!(target: "taut_wan_app", bytes = progress.bytes.get(), "payload_verified");
        send.write_all(b"OK").await?;
        send.finish()?;
        tracing::trace!(target: "taut_wan_app", "receipt_fin_submitted");
        // The sender closes only after reading the receipt and the receipt FIN.
        ensure!(
            matches!(conn.closed().await, ConnectionError::ApplicationClosed(c) if c.error_code == 0u32.into()),
            "peer closed without confirming receipt"
        );
    }
    Ok(())
}

async fn receive_payload(
    limit: u64,
    prefix_len: u64,
    recv: &mut RecvStream,
    progress: &Progress,
) -> Result<()> {
    while let Some(chunk) = recv.read_chunk(CHUNK, true).await? {
        let offset = progress.bytes.get();
        ensure!(chunk.offset == prefix_len + offset, "out-of-order payload");
        verify(&chunk.bytes, offset, limit)?;
        if offset == 0 {
            progress.first_received.set(Some(Instant::now()));
        }
        progress.bytes.set(offset + chunk.bytes.len() as u64);
        tracing::trace!(target: "taut_wan_app", bytes = progress.bytes.get(), "read");
    }
    ensure!(progress.bytes.get() == limit, "truncated payload");
    Ok(())
}

fn stats(conn: &Connection) -> Value {
    let stats = conn.stats();
    let path = stats.path;
    let cc = conn.congestion_state();
    let pacing = cc.pacing_rate();
    let initial_window = cc.initial_window();
    let taut = cc.into_any().downcast::<taut::Taut>().ok().map(|cc| {
        let d = cc.diagnostics();
        json!({
            "mode": d.mode, "recovery": d.recovery, "round": d.round_trip_count,
            "bandwidth_estimate": d.bandwidth_estimate, "effective_bandwidth": d.effective_bandwidth,
            "pacing_rate": d.pacing_rate, "pacing_gain": d.pacing_gain, "cwnd": d.cwnd,
            "effective_cwnd": d.effective_cwnd, "recovery_window": d.recovery_window,
            "bytes_in_flight": d.bytes_in_flight, "min_rtt_us": d.min_rtt.as_micros(),
            "policer_active": d.policer_active, "policer_phase": d.policer_phase,
            "policer_rate": d.policer_rate, "app_limited": d.app_limited,
            "capacity_drain": d.capacity_drain, "ack_height": d.ack_height,
            "delivered_bytes": d.delivered_bytes, "lost_bytes": d.lost_bytes,
            "loss_only_events": d.loss_only_events,
            "max_datagram_size": d.max_datagram_size,
        })
    });
    json!({
        "taut": taut, "min_rtt_us": path.min_rtt.as_micros(), "rtt_us": path.rtt.as_micros(),
        "cwnd": path.cwnd, "initial_window": initial_window, "pacing_bytes_s": pacing,
        "mtu": path.current_mtu, "sent_packets": path.sent_packets, "lost_packets": path.lost_packets,
        "lost_bytes": path.lost_bytes, "congestion_events": path.congestion_events,
        "mtu_probes": path.sent_plpmtud_probes, "lost_mtu_probes": path.lost_plpmtud_probes,
        "udp_tx_bytes": stats.udp_tx.bytes, "udp_rx_bytes": stats.udp_rx.bytes,
        "udp_tx_datagrams": stats.udp_tx.datagrams, "udp_rx_datagrams": stats.udp_rx.datagrams,
    })
}

#[cfg(target_os = "linux")]
fn process_cpu_us() -> Option<u64> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ProcessCPUTime);
    Some(t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000)
}

#[cfg(not(target_os = "linux"))]
fn process_cpu_us() -> Option<u64> {
    None
}

fn log(record: &str, start: Instant, conn: Option<&Connection>, p: &Progress, extra: Value) {
    let now = Instant::now();
    let mut row = json!({
        "record": record, "elapsed_us": (now - start).as_micros(),
        "unix_us": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_micros(),
        "process_cpu_us": process_cpu_us(),
        "app_bytes": p.bytes.get(), "stats": conn.map(stats),
        "pto_events": TRACE_PTO.load(Ordering::Relaxed).then(|| PTO_EVENTS.load(Ordering::Relaxed)),
        "first_received_us": p.first_received.get().map(|t| (t - start).as_micros()),
        "payload_us": p.started.get().map(|s| (p.finished.get().unwrap_or(now) - s).as_micros()),
    });
    row.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    println!("{row}");
}

async fn run(opt: &Options, cert_path: &Path) -> Result<()> {
    let endpoint = opt.endpoint(cert_path)?;
    let start = Instant::now();
    // Client enforces the advertised end-to-end deadline. Server waits slightly
    // longer because it starts listening before the client process starts.
    let deadline = start
        + opt.budget
        + if opt.server {
            Duration::from_secs(3)
        } else {
            Duration::ZERO
        };
    let p = Progress::default();
    log(
        "start",
        start,
        None,
        &p,
        json!({
            "role": if opt.server { "server" } else { "client" }, "cc": opt.cc,
            "direction": if opt.upload { "upload" } else { "download" }, "requested_window": opt.window,
            "expected_bytes": opt.bytes, "rate_bytes_s": opt.rate, "deadline_s": opt.budget.as_secs(),
            "sample_ms": opt.sample_period.as_millis(), "warmup_ms": opt.warmup.as_millis(),
            "chunk_bytes": opt.chunk_bytes, "stream_window_bytes": opt.stream_window_bytes,
            "send_window_bytes": opt.send_window_bytes,
        }),
    );
    let connect = async {
        if opt.server {
            Ok::<_, anyhow::Error>(endpoint.accept().await.context("listener closed")?.await?)
        } else {
            Ok(endpoint
                .connect(SocketAddr::from((SERVER, 4433)), "localhost")?
                .await?)
        }
    };

    let mut connection = None;
    let outcome = timeout_at(deadline, async {
        let conn = connection.insert(connect.await?);
        log("connected", start, Some(conn), &p, json!({}));
        let work = transfer(opt, conn, &p);
        tokio::pin!(work);
        let mut ticks = interval(opt.sample_period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticks.tick().await;
        loop {
            tokio::select! {
                result = &mut work => return result,
                _ = ticks.tick() => log("sample", start, Some(conn), &p, json!({})),
            }
        }
    })
    .await;
    let (status, error) = match &outcome {
        Ok(Ok(())) => ("ok", None),
        Ok(Err(e)) => ("error", Some(format!("{e:#}"))),
        Err(_) => ("timeout", Some("end-to-end deadline exceeded".to_owned())),
    };
    log(
        "result",
        start,
        connection.as_ref(),
        &p,
        json!({"status": status, "error": error}),
    );
    if status != "ok" {
        endpoint.close(1u32.into(), b"failed");
    }
    drop(connection);
    endpoint.wait_idle().await;
    outcome??;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    ensure!(
        args.len() == 3,
        "usage: wan {{client|server}} READY_CERT_PATH"
    );
    let cert = Path::new(&args[2]);
    let mut options = Options::new(&args[1])?;
    let _guard = if setting("WAN_TRACE_PACKETS", "0") == "1" {
        let (guard, stream) = tail::install(&args[1], cert)?;
        options.qlog = Some(stream);
        TRACE_PTO.store(true, Ordering::Relaxed);
        Some(guard)
    } else if setting("WAN_TRACE_PTO", "0") == "1" {
        TRACE_PTO.store(true, Ordering::Relaxed);
        Some(tracing::subscriber::set_default(PtoSubscriber))
    } else {
        None
    };
    run(&options, cert).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_explicit_pto_trace() {
        let before = PTO_EVENTS.load(Ordering::Relaxed);
        tracing::subscriber::with_default(PtoSubscriber, || {
            tracing::trace!(target: "quinn_proto::connection", in_flight = 1200, count = 1, space = "Data", "PTO fired");
            tracing::trace!(target: "quinn_proto::connection", in_flight = 1200, count = 1, space = "Data", "not PTO");
            tracing::trace!(target: "someone_else", in_flight = 1200, count = 1, space = "Data", "PTO fired");
        });
        assert_eq!(PTO_EVENTS.load(Ordering::Relaxed), before + 1);
    }

    #[test]
    fn verifies_offset_content_and_length() {
        let data = (4091..4163).map(payload_byte).collect::<Vec<_>>();
        assert!(verify(&data, 4091, 4163).is_ok());
        assert!(verify(&data, 4090, 4163).is_err());
        assert!(verify(&data, 4091, 4162).is_err());
        let mut corrupt = data;
        corrupt[7] ^= 1;
        assert!(verify(&corrupt, 4091, 4163).is_err());
    }
}
