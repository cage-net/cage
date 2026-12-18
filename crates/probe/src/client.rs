mod diagnostics;

use crate::{
    BandwidthReport, Latency, Options, PacketStats, Report, RouteSelection, Settings, TcpProfile,
    Transfer, UdpReport, transfer,
    wire::{self, Command, Direction, Reply, Request, SID_LEN, UDP_KEY_LEN, UdpCipher, UdpMaskKey},
};
use diagnostics::collect_diagnostics;
use outbound::{BoxStream, Exit, Outbound, Target};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncWriteExt, task::JoinSet, time::Instant};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, pki_types::ServerName},
};

#[derive(Clone)]
pub struct ClientConfig {
    pub endpoint: Target,
    pub server_name: String,
    pub certificate_pem: Vec<u8>,
    pub token: String,
    pub outbound: Arc<dyn Outbound>,
    pub exit: Exit,
    pub path: String,
    pub settings: Settings,
}
#[derive(Clone, Debug, serde::Serialize)]
#[serde(tag = "phase", rename_all = "camelCase")]
pub enum Progress {
    Connecting,
    IdleLatency,
    Udp,
    Bandwidth { direction: String, streams: u32 },
    Diagnostics,
    Complete,
}
struct Client {
    config: ClientConfig,
    tls: TlsConnector,
    session: Option<Session>,
}
struct Session {
    id: String,
    sid: [u8; SID_LEN],
    udp_cipher: UdpCipher,
    udp_mask_key: UdpMaskKey,
}
fn error(message: impl ToString) -> io::Error {
    io::Error::other(message.to_string())
}
impl Client {
    async fn connect(&self) -> io::Result<BoxStream> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let stream = self
                .config
                .outbound
                .connect_tcp(&self.config.endpoint, self.config.exit)
                .await
                .map_err(error)?;
            let name = ServerName::try_from(self.config.server_name.clone()).map_err(error)?;
            let mut stream = self.tls.connect(name, stream).await?;
            if stream.get_ref().1.alpn_protocol() != Some(wire::ALPN) {
                return Err(error("probe protocol mismatch"));
            }
            let exporter = stream
                .get_ref()
                .1
                .export_keying_material([0u8; 32], wire::AUTH_EXPORTER_LABEL, None)
                .map_err(error)?;
            let tag = wire::auth_tag(&self.config.token, &exporter);
            stream.write_all(&tag).await?;
            Ok(Box::new(stream) as BoxStream)
        })
        .await
        .map_err(|_| error("connection setup timeout"))?
    }
    async fn exchange(&self, io: &mut BoxStream, command: Command) -> io::Result<Reply> {
        let timeout = match command {
            Command::UdpTrain { .. } | Command::ReverseRoute { .. } => 60,
            Command::ReverseMtu => 35,
            Command::UdpMeasureDown { .. } => 8,
            _ => 5,
        };
        tokio::time::timeout(Duration::from_secs(timeout), async {
            wire::write(
                io,
                &Request {
                    version: wire::VERSION,
                    session: self.session.as_ref().map(|session| session.id.clone()),
                    command,
                },
            )
            .await?;
            let r: Reply = wire::read(io).await?;
            if r.version != wire::VERSION {
                return Err(error("probe protocol version mismatch"));
            }
            if let Some(e) = &r.error {
                return Err(error(e));
            }
            Ok(r)
        })
        .await
        .map_err(|_| error("probe request timeout"))?
    }
    async fn ping(&self, io: &mut BoxStream) -> Option<f64> {
        let start = Instant::now();
        self.exchange(io, Command::Ping)
            .await
            .ok()
            .map(|_| start.elapsed().as_secs_f64() * 1000.0)
    }
}
/// Does not mutate runtime configuration. Dropping this future closes all connections and subtasks; server sessions also expire after 600 seconds.
pub async fn run(config: ClientConfig, progress: impl Fn(Progress)) -> Result<Report, String> {
    run_with_options(config, Options::default(), progress).await
}

pub async fn run_with_options(
    config: ClientConfig,
    options: Options,
    progress: impl Fn(Progress),
) -> Result<Report, String> {
    options.validate(&config.settings)?;
    if config.token.len() < 32 {
        return Err("authentication token must be at least 32 bytes".into());
    }
    let started = Instant::now();
    let started_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis() as u64;
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls_pemfile::certs(&mut io::Cursor::new(&config.certificate_pem)) {
        roots
            .add(certificate.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    if roots.is_empty() {
        return Err("server certificate list is empty".into());
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(tls::default_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![wire::ALPN.to_vec()];
    let mut client = Client {
        config: config.clone(),
        tls: TlsConnector::from(Arc::new(tls)),
        session: None,
    };
    let mut control = client.connect().await.map_err(|e| e.to_string())?;
    let open = client
        .exchange(&mut control, Command::Open)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe => "connection closed by server; check authentication token or server version".into(),
            _ => e.to_string(),
        })?;
    let id = open.session.ok_or("server did not return a probe session")?;
    let sid = wire::hex_decode::<SID_LEN>(&id).ok_or("invalid session ID returned by server")?;
    let udp_key = open
        .udp_key
        .as_deref()
        .and_then(wire::hex_decode::<UDP_KEY_LEN>)
        .ok_or("server did not return a UDP session key")?;
    let udp_mask_key = open
        .udp_mask_key
        .as_deref()
        .and_then(wire::hex_decode::<UDP_KEY_LEN>)
        .ok_or("server did not return a valid UDP mask key; check client and server versions")?;
    client.session = Some(Session {
        id,
        sid,
        udp_cipher: UdpCipher::new(&udp_key),
        udp_mask_key: UdpMaskKey::new(udp_mask_key),
    });
    let mut report = Report {
        schema_version: 1,
        started_at_unix_ms,
        observed_peer: open.observed_peer,
        endpoint: config
            .endpoint
            .host
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, config.endpoint.port).to_string())
            .unwrap_or_else(|_| format!("{}:{}", config.endpoint.host, config.endpoint.port)),
        path: config.path.clone(),
        elapsed_ms: 0,
        settings: config.settings.clone(),
        connect: Latency::default(),
        idle_latency: Latency::default(),
        udp: None,
        bandwidth: Vec::new(),
        errors: Vec::new(),
        diagnostics: None,
    };
    progress(Progress::Connecting);
    let mut connect = Vec::new();
    for _ in 0..config.settings.latency_samples {
        let start = Instant::now();
        match client.connect().await {
            Ok(mut stream) => {
                let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                if client.exchange(&mut stream, Command::Ping).await.is_ok() {
                    connect.push(Some(elapsed));
                } else {
                    connect.push(None);
                }
            }
            Err(_) => connect.push(None),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    report.connect = Latency::from_samples(connect);
    let mut control = client.connect().await.map_err(|e| e.to_string())?;
    progress(Progress::IdleLatency);
    let mut idle = Vec::new();
    for _ in 0..config.settings.latency_samples {
        idle.push(client.ping(&mut control).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    report.idle_latency = Latency::from_samples(idle);
    progress(Progress::Udp);
    match udp(&client, open.udp_port).await {
        Ok(result) => report.udp = Some(result),
        Err(e) => report.errors.push(format!("UDP: {e}")),
    }
    for streams in [1, config.settings.streams] {
        if streams == 1 && !report.bandwidth.is_empty() {
            continue;
        }
        for upload in [false, true] {
            let direction = if upload { "upload" } else { "download" };
            progress(Progress::Bandwidth {
                direction: direction.into(),
                streams,
            });
            let mut result = bandwidth(&client, upload, streams, options.steady_tcp).await;
            if options.steady_tcp {
                result.tcp_profile = Some(TcpProfile::from_phase(&result));
            }
            result.p95_increase_ms = result
                .loaded_latency
                .p95_ms
                .zip(report.idle_latency.p95_ms)
                .map(|(loaded, idle)| loaded - idle);
            report.bandwidth.push(result);
        }
    }
    if report.connect.succeeded != report.connect.attempted {
        report.errors.push("some connection checks failed".into());
    }
    if report.idle_latency.succeeded != report.idle_latency.attempted {
        report.errors.push("some idle latency checks failed".into());
    }
    if options.route_selection() != RouteSelection::Off
        || options.path_mtu
        || options.steady_tcp
        || !options.udp_rates_mbps.is_empty()
        || !options.udp_sizes.is_empty()
        || options.vantage.is_some()
        || options.period.is_some()
    {
        progress(Progress::Diagnostics);
        report.diagnostics =
            Some(collect_diagnostics(&client, open.udp_port, &report, options).await);
    }
    if let Ok(mut closing) = client.connect().await {
        let _ = client.exchange(&mut closing, Command::Close).await;
    }
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    progress(Progress::Complete);
    Ok(report)
}
async fn bandwidth(client: &Client, upload: bool, streams: u32, steady: bool) -> BandwidthReport {
    let mut result = BandwidthReport {
        direction: if upload { "upload" } else { "download" }.into(),
        streams,
        transfer: Transfer::default(),
        loaded_latency: Latency::default(),
        p95_increase_ms: None,
        errors: Vec::new(),
        stream_transfers: Vec::new(),
        elapsed_ms: 0,
        tcp_profile: None,
    };
    let seconds = client.config.settings.seconds;
    let bytes = client.config.settings.bytes_per_phase / streams as u64;
    let mut connections = Vec::new();
    for _ in 0..streams {
        match client.connect().await {
            Ok(mut io) => {
                let command = if upload {
                    Command::Upload {
                        seconds,
                        bytes,
                        steady: steady.then_some(true),
                    }
                } else {
                    Command::Download {
                        seconds,
                        bytes,
                        steady: steady.then_some(true),
                    }
                };
                match client.exchange(&mut io, command).await {
                    Ok(_) => connections.push(io),
                    Err(e) => result.errors.push(e.to_string()),
                }
            }
            Err(e) => result.errors.push(e.to_string()),
        }
    }
    if connections.is_empty() {
        return result;
    }
    let monitor_io = client.connect().await.ok();
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let monitor = async {
        let Some(mut io) = monitor_io else {
            return Latency::default();
        };
        // Start the first ping alongside the throughput phase so its sample is kept even if the transfer is short.
        let mut samples = vec![client.ping(&mut io).await];
        loop {
            tokio::select! {
                biased;
                _ = &mut stopped => break,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            tokio::select! {
                biased;
                _ = &mut stopped => break,
                sample = client.ping(&mut io) => samples.push(sample),
            }
        }
        Latency::from_samples(samples)
    };
    let transfers = async {
        let start = Instant::now();
        let mut tasks = JoinSet::new();
        for mut io in connections {
            tasks.spawn(async move {
                io.write_u8(1).await?;
                io.flush().await?;
                if upload {
                    transfer::send(&mut io, seconds, bytes).await?;
                    let reply: Reply =
                        tokio::time::timeout(Duration::from_secs(10), wire::read(&mut io))
                            .await
                            .map_err(|_| error("receive statistics timeout"))??;
                    reply.transfer.ok_or_else(|| error("missing receive statistics"))
                } else {
                    transfer::receive(&mut io, seconds, bytes).await
                }
            });
        }
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(t)) => {
                    if let Some(e) = &t.error {
                        result.errors.push(e.clone());
                    }
                    result.transfer.duration_ms = result.transfer.duration_ms.max(t.duration_ms);
                    result.transfer.bytes += t.bytes;
                    result.transfer.pauses += t.pauses;
                    result.transfer.longest_pause_ms =
                        result.transfer.longest_pause_ms.max(t.longest_pause_ms);
                    result.transfer.byte_limit_reached |= t.byte_limit_reached;
                    result.stream_transfers.push(t);
                }
                Ok(Err(e)) => result.errors.push(e.to_string()),
                Err(e) => result.errors.push(e.to_string()),
            }
        }
        result.elapsed_ms = start.elapsed().as_millis() as u64;
        let _ = stop.send(());
    };
    let (latency, ()) = tokio::join!(biased; monitor, transfers);
    result.loaded_latency = latency;
    result.transfer.mbps =
        result.transfer.bytes as f64 * 8.0 / result.transfer.duration_ms.max(0.001) / 1000.0;
    if result.loaded_latency.succeeded != result.loaded_latency.attempted {
        result.errors.push("some loaded latency checks failed".into());
    }
    if result.loaded_latency.attempted == 0 {
        result.errors.push("no loaded latency samples collected".into());
    }
    result
}
async fn udp(client: &Client, port: u16) -> io::Result<UdpReport> {
    let settings = &client.config.settings;
    let session = client
        .session
        .as_ref()
        .ok_or_else(|| error("missing probe session"))?;
    let cipher = &session.udp_cipher;
    let mask_key = &session.udp_mask_key;
    let datagrams = client
        .config
        .outbound
        .udp_session(client.config.exit)
        .await
        .map_err(error)?;
    let sid = session.sid;
    let target = Target {
        host: client.config.endpoint.host.clone(),
        port,
    };
    let mut sent = 0;
    let mut sent_at = Vec::new();
    let mut samples = vec![None; settings.udp_packets as usize];
    let mut interval =
        tokio::time::interval(Duration::from_millis(settings.udp_interval_ms as u64));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let deadline = Instant::now()
        + Duration::from_millis(
            settings.udp_packets as u64 * settings.udp_interval_ms as u64 + 2000,
        );
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            _ = interval.tick(), if sent < settings.udp_packets => {
                let packet = cipher.seal(mask_key, &sid, Direction::ClientToServer, 0, sent)?;
                sent_at.push(Instant::now());
                datagrams.send_to(&target, &packet).await?;
                sent += 1;
            }
            packet = datagrams.recv_from() => {
                let (source, bytes) = packet?;
                if source.port != port || bytes.len() != wire::UDP_PACKET_LEN { continue; }
                if UdpCipher::peek_sid(mask_key, &bytes) == Some(sid)
                    && let Some((1, seq)) = cipher.open(Direction::ServerToClient, &bytes)
                    && (seq as usize) < sent_at.len()
                    && samples[seq as usize].is_none()
                {
                    samples[seq as usize] = Some(sent_at[seq as usize].elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }
    let mut control = client.connect().await?;
    let train = client.exchange(
        &mut control,
        Command::UdpTrain {
            count: settings.udp_packets,
            interval_ms: settings.udp_interval_ms,
        },
    );
    let receive = async {
        let mut received = Vec::new();
        let deadline = Instant::now()
            + Duration::from_millis(
                settings.udp_packets as u64 * settings.udp_interval_ms as u64 + 2000,
            );
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                packet = datagrams.recv_from() => {
                    let (source, bytes) = packet?;
                    if source.port != port || bytes.len() != wire::UDP_PACKET_LEN { continue; }
                    if UdpCipher::peek_sid(mask_key, &bytes) == Some(sid)
                        && let Some((2, seq)) = cipher.open(Direction::ServerToClient, &bytes)
                        && received.len() < 1500
                    {
                        received.push(seq);
                    }
                }
            }
        }
        Ok::<_, io::Error>(received)
    };
    let (train, received) = tokio::join!(train, receive);
    train?;
    let stats = client.exchange(&mut control, Command::UdpStats).await?;
    Ok(UdpReport {
        upload: PacketStats::new(sent, &stats.sequences),
        download: PacketStats::new(stats.sent, &received?),
        echo_rtt: Latency::from_samples(samples),
    })
}
