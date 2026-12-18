//! CLI adapter; probe protocol and reports live in the `probe` crate.
mod comparison;

use ::probe::{
    ClientConfig, Options, PathDirection, Progress, RouteSelection, Server, ServerConfig, Settings,
};
use clap::{Args, Subcommand, ValueEnum};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Subcommand)]
pub enum Probe {
    /// Run the peer probe server
    Serve(ServerArgs),
    /// Run an end-to-end network probe
    Run(RunArgs),
    /// Aggregate probe reports across vantages, periods, and address families
    Compare(comparison::CompareArgs),
}

#[derive(Clone, Copy, ValueEnum)]
enum Route {
    Forward,
    Reverse,
    Both,
}
impl From<Route> for RouteSelection {
    fn from(value: Route) -> Self {
        match value {
            Route::Forward => Self::Forward,
            Route::Reverse => Self::Reverse,
            Route::Both => Self::Both,
        }
    }
}
#[derive(Args)]
pub struct ServerArgs {
    #[arg(long, default_value = "127.0.0.1:9443")]
    listen: SocketAddr,
    /// Shared authentication token file (at least 32 bytes)
    #[arg(long)]
    token_file: PathBuf,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
    #[arg(long, default_value_t = 16)]
    max_connections: usize,
}
#[derive(Args)]
pub struct RunArgs {
    /// Probe server address
    #[arg(long)]
    server: SocketAddr,
    /// Server name for TLS certificate verification
    #[arg(long)]
    server_name: Option<String>,
    #[arg(long)]
    token_file: PathBuf,
    /// Trusted server certificate PEM file
    #[arg(long)]
    cert: PathBuf,
    /// Proxy configuration file (direct connection if omitted)
    #[arg(short = 'c', long, requires = "proxy")]
    config: Option<PathBuf>,
    /// Proxy name from the configuration file
    #[arg(long, requires = "config")]
    proxy: Option<String>,
    #[arg(long, default_value_t = 5)]
    seconds: u32,
    #[arg(long, default_value_t = 4)]
    streams: u32,
    /// Per-phase byte limit in MiB (default: 64, or 1024 with --steady-tcp)
    #[arg(long)]
    max_mib: Option<u32>,
    #[arg(long, default_value_t = 20)]
    samples: u32,
    #[arg(long, default_value_t = 200)]
    udp_packets: u32,
    #[arg(long, default_value_t = 20)]
    udp_interval_ms: u32,
    /// Optional forward, reverse, or bidirectional ICMP route trace
    #[arg(long, value_enum)]
    route: Option<Route>,
    /// Repeat hop-by-hop MTR sampling for 2–10 rounds (default 5 when flag has no value)
    #[arg(long, num_args = 0..=1, default_missing_value = "5", value_parser = clap::value_parser!(u8).range(2..=10))]
    mtr: Option<u8>,
    /// Bidirectional UDP target rates in Mbps (comma-separated)
    #[arg(long, value_delimiter = ',', value_parser = clap::value_parser!(u16).range(1..=50))]
    udp_rates: Vec<u16>,
    /// UDP payload sizes in bytes (comma-separated)
    #[arg(long, value_delimiter = ',', value_parser = clap::value_parser!(u16).range(128..=1472))]
    udp_sizes: Vec<u16>,
    /// Probe direct path MTU and outbound UDP payload deliverability
    #[arg(long)]
    pmtu: bool,
    /// Report TCP startup and sustained throughput separately
    #[arg(long)]
    steady_tcp: bool,
    /// Vantage label for report comparison, e.g. Taipei-Hinet
    #[arg(long)]
    vantage: Option<String>,
    /// Time period label for report comparison, e.g. evening-peak
    #[arg(long)]
    period: Option<String>,
    /// Path to write the JSON report
    #[arg(long)]
    output: Option<PathBuf>,
    /// Output as JSON
    #[arg(long)]
    json: bool,
}
fn read(path: &std::path::Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}
fn token(path: &PathBuf) -> Result<String, String> {
    String::from_utf8(read(path)?)
        .map(|s| s.trim().to_owned())
        .map_err(|_| "authentication token must be valid UTF-8".into())
}
pub async fn run(command: Probe) -> Result<(), String> {
    match command {
        Probe::Serve(args) => {
            let server = Server::bind(ServerConfig {
                listen: args.listen,
                token: token(&args.token_file)?,
                certificate_pem: read(&args.cert)?,
                key_pem: read(&args.key)?,
                max_connections: args.max_connections,
            })
            .await?;
            eprintln!(
                "Probe server listening on {} (TCP/UDP)",
                server.local_addr().map_err(|e| e.to_string())?
            );
            tokio::select! {result=server.run()=>result.map_err(|e|e.to_string()),_=crate::shutdown_signal()=>Ok(())}
        }
        Probe::Run(args) => {
            let mut exit = outbound::Exit::default();
            let (outbound, path): (Arc<dyn outbound::Outbound>, String) =
                if let (Some(file), Some(name)) = (&args.config, &args.proxy) {
                    let config: engine::ProxyConfig = serde_json::from_slice(&read(file)?)
                        .map_err(|e| format!("invalid proxy configuration: {e}"))?;
                    let config = config.effective()?;
                    exit = config.dns_exit()?;
                    exit.dscp = (config.bypass_dscp != 0).then_some(config.bypass_dscp);
                    (config.proxy_outbound(name)?, format!("proxy:{name}"))
                } else {
                    (Arc::new(outbound::Direct), "direct".into())
                };
            let settings = Settings {
                seconds: args.seconds,
                streams: args.streams,
                bytes_per_phase: u64::from(args.max_mib.unwrap_or(if args.steady_tcp {
                    1024
                } else {
                    64
                })) * 1024
                    * 1024,
                latency_samples: args.samples,
                udp_packets: args.udp_packets,
                udp_interval_ms: args.udp_interval_ms,
            };
            let config = ClientConfig {
                endpoint: outbound::Target {
                    host: args.server.ip().to_string(),
                    port: args.server.port(),
                },
                server_name: args
                    .server_name
                    .unwrap_or_else(|| args.server.ip().to_string()),
                certificate_pem: read(&args.cert)?,
                token: token(&args.token_file)?,
                outbound,
                exit,
                path,
                settings,
            };
            let options = Options {
                route: args.route.map(RouteSelection::from).unwrap_or_default(),
                mtr_rounds: args.mtr,
                udp_rates_mbps: args.udp_rates,
                udp_sizes: args.udp_sizes,
                path_mtu: args.pmtu,
                steady_tcp: args.steady_tcp,
                vantage: args.vantage,
                period: args.period,
            };
            let started = Instant::now();
            let started_at_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_millis() as u64;
            let report_metadata = (
                config.path.clone(),
                config.settings.clone(),
                ::probe::Diagnostics {
                    vantage: options.vantage.clone(),
                    period: options.period.clone(),
                    steady_tcp: options.steady_tcp,
                    ..Default::default()
                },
            );
            let future = ::probe::run_with_options(config, options, |phase| match phase {
                Progress::Connecting => eprintln!("Probing connection..."),
                Progress::IdleLatency => eprintln!("Probing idle latency..."),
                Progress::Udp => eprintln!("Probing bidirectional UDP..."),
                Progress::Bandwidth { direction, streams } => eprintln!(
                    "Testing {} · {streams} streams",
                    if direction == "upload" {
                        "upload"
                    } else {
                        "download"
                    }
                ),
                Progress::Diagnostics => eprintln!("Running extended path diagnostics..."),
                Progress::Complete => {}
            });
            let outcome = tokio::select! {
                result = future => result,
                _ = crate::shutdown_signal() => Err("probe cancelled".into()),
            };
            let report = match outcome {
                Ok(report) => report,
                Err(error) if args.output.is_some() => {
                    let (path, settings, diagnostics) = report_metadata;
                    ::probe::Report {
                        schema_version: 1,
                        started_at_unix_ms,
                        endpoint: args.server.to_string(),
                        observed_peer: None,
                        path,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        settings,
                        connect: Default::default(),
                        idle_latency: Default::default(),
                        udp: None,
                        bandwidth: Vec::new(),
                        errors: vec![error],
                        diagnostics: Some(diagnostics),
                    }
                }
                Err(error) => return Err(error),
            };
            let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            if let Some(file) = args.output {
                if let Some(parent) = file.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::write(file, &json).map_err(|e| e.to_string())?;
            }
            if args.json {
                println!("{json}");
            } else {
                println!("Probe: {} ({})", report.endpoint, report.path);
                println!(
                    "Connect: {}/{}",
                    report.connect.succeeded, report.connect.attempted
                );
                println!(
                    "Idle control RTT: median {} ms · P95 {} ms",
                    number(report.idle_latency.median_ms),
                    number(report.idle_latency.p95_ms)
                );
                if let Some(udp) = &report.udp {
                    println!(
                        "UDP echo RTT: median {} ms · P95 {} ms",
                        number(udp.echo_rtt.median_ms),
                        number(udp.echo_rtt.p95_ms)
                    );
                    println!(
                        "UDP loss: upload {:.1}% · download {:.1}%",
                        udp.upload.loss_percent, udp.download.loss_percent
                    );
                }
                for phase in &report.bandwidth {
                    println!(
                        "{} · {} streams: {:.1} Mbps · {:.1} s · loaded P95 {} ms{}",
                        if phase.direction == "upload" {
                            "Upload"
                        } else {
                            "Download"
                        },
                        phase.streams,
                        phase.transfer.mbps,
                        phase.transfer.duration_ms / 1000.0,
                        number(phase.loaded_latency.p95_ms),
                        if !phase.errors.is_empty() {
                            " · incomplete"
                        } else if phase.transfer.byte_limit_reached {
                            " · byte limit reached"
                        } else {
                            ""
                        }
                    );
                    for e in &phase.errors {
                        eprintln!("probe error: {e}");
                    }
                    if let Some(profile) = &phase.tcp_profile {
                        println!(
                            "  startup {} Mbps · steady {} Mbps · termination {:?}",
                            number(profile.startup_mbps),
                            number(profile.steady_mbps),
                            profile.termination,
                        );
                    }
                }
                for e in &report.errors {
                    eprintln!("probe error: {e}");
                }
                if let Some(diagnostics) = &report.diagnostics {
                    print_diagnostics(diagnostics);
                }
            }
            if report.has_errors() {
                return Err("some probe phases did not complete; see report for details".into());
            }
            Ok(())
        }
        Probe::Compare(args) => comparison::run(args),
    }
}

fn direction(direction: PathDirection) -> &'static str {
    match direction {
        PathDirection::Forward => "Forward",
        PathDirection::Reverse => "Reverse",
    }
}

fn print_diagnostics(diagnostics: &::probe::Diagnostics) {
    for route in &diagnostics.routes {
        println!(
            "{} ICMP · target {:?} · {} rounds · {:?}",
            direction(route.direction),
            route.target,
            route.rounds,
            route.stop_reasons
        );
        for hop in &route.hops {
            let addresses: std::collections::BTreeSet<_> = hop
                .samples
                .iter()
                .filter_map(|sample| sample.address)
                .collect();
            let addresses = addresses
                .into_iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "  {:2}  {}  {}/{} replies · P50 {} ms",
                hop.ttl,
                if addresses.is_empty() {
                    "*"
                } else {
                    &addresses
                },
                hop.latency.succeeded,
                hop.latency.attempted,
                number(hop.latency.median_ms)
            );
        }
        if let Some(error) = &route.error {
            eprintln!("route probe error: {error}");
        }
    }
    for mtu in &diagnostics.path_mtu {
        let value = mtu
            .mtu
            .map_or_else(|| "—".into(), |value| value.to_string());
        println!(
            "{} PMTU · target {:?} · {value} B · {}",
            direction(mtu.direction),
            mtu.target,
            mtu.reason
                .as_deref()
                .or(mtu.error.as_deref())
                .unwrap_or("—")
        );
    }
    for stage in diagnostics.udp_rates.iter().chain(&diagnostics.udp_sizes) {
        println!(
            "UDP · {} B · target {:.2} Mbps",
            stage.packet_bytes, stage.requested_mbps
        );
        for (direction, result) in [("upload", &stage.upload), ("download", &stage.download)] {
            println!(
                "  {direction} · sent {} Mbps · recv {}/{} · max loss run {} · interarrival P95 {} ms",
                number(result.send_mbps),
                result
                    .packets
                    .as_ref()
                    .map_or_else(|| "—".into(), |packets| packets.received.to_string()),
                result.sent,
                result
                    .longest_loss_run
                    .map_or_else(|| "—".into(), |n| n.to_string()),
                number(result.interarrival_p95_ms)
            );
            if let Some(error) = &result.error {
                eprintln!("UDP {direction} error: {error}");
            }
        }
    }
}
fn number(value: Option<f64>) -> String {
    value.map_or_else(|| "—".into(), |v| format!("{v:.1}"))
}
