//! CLI entry point and tabular renderer for local protocol benchmarks.
use super::cli::{Bench, BenchProtocol};
use bench::{
    Spread,
    primitives::{Primitive, Unit},
    suite::{Bulk, Latency, Options, Protocol, ProtocolResult, Report},
};
use std::io::{BufRead, IsTerminal, Write};

const MIB: f64 = (1u64 << 20) as f64;
/// Flag results whose inter-round spread exceeds this fraction of the median.
const UNSTABLE: f64 = 0.15;

pub fn run(args: Bench) -> Result<(), String> {
    if !bench::release_build() {
        return Err("benchmarks must be run from a release build".into());
    }
    let options = Options {
        seconds: args.seconds,
        rounds: args.rounds.into(),
    };
    if let Some(protocol) = args.worker {
        return worker(protocol.into(), &options);
    }
    let protocols = if args.protocols.is_empty() {
        Protocol::ALL.to_vec()
    } else {
        args.protocols
            .iter()
            .map(|&protocol| protocol.into())
            .collect()
    };
    let interactive = std::io::stderr().is_terminal();
    let show = |step: String| {
        if interactive {
            eprint!("\r\x1b[2KMeasuring: {step}");
            let _ = std::io::stderr().flush();
        }
    };
    let environment = bench::environment::detect();
    let primitives = bench::primitives::run(
        bench::suite::primitive_duration(&options),
        options.rounds,
        &mut |id| show(primitive_name(id).into()),
    );
    let results = protocols
        .iter()
        .map(|&protocol| {
            child(protocol, &args, &mut |id| {
                show(format!("{} {}", protocol_name(protocol), workload_name(id)))
            })
            .unwrap_or_else(|error| failed(protocol, error))
        })
        .collect();
    if interactive {
        eprint!("\r\x1b[2K");
    }
    let report = Report {
        environment,
        seconds: options.seconds,
        rounds: options.rounds,
        workers: bench::cores(),
        primitives,
        protocols: results,
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
        );
    } else {
        print!("{}", render(&report));
    }
    Ok(())
}

/// Subprocess worker: benchmarks a single protocol and emits progress and results line by line.
fn worker(protocol: Protocol, options: &Options) -> Result<(), String> {
    let emit = |line: serde_json::Value| {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    };
    let result = bench::suite::measure(protocol, options, &mut |id| {
        emit(serde_json::json!({ "progress": id }))
    });
    emit(serde_json::json!({ "result": result }));
    Ok(())
}

fn child(
    protocol: Protocol,
    args: &Bench,
    show: &mut dyn FnMut(&str),
) -> Result<ProtocolResult, String> {
    let name = serde_json::to_value(protocol).map_err(|error| error.to_string())?;
    let program = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut process = std::process::Command::new(program)
        .args([
            "--log-level",
            "off",
            "bench",
            "--seconds",
            &args.seconds.to_string(),
            "--rounds",
        ])
        .arg(args.rounds.to_string())
        .args(["--worker", name.as_str().unwrap_or_default()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| error.to_string())?;
    let stdout = process.stdout.take().ok_or("benchmark worker produced no output")?;
    let mut result = None;
    for line in std::io::BufReader::new(stdout).lines() {
        let line: serde_json::Value =
            serde_json::from_str(&line.map_err(|error| error.to_string())?)
                .map_err(|error| error.to_string())?;
        if let Some(id) = line["progress"].as_str() {
            show(id);
        } else if let Some(value) = line.get("result") {
            result =
                Some(serde_json::from_value(value.clone()).map_err(|error| error.to_string())?);
        }
    }
    let status = process.wait().map_err(|error| error.to_string())?;
    result.ok_or_else(|| format!("benchmark worker exited unexpectedly ({status})"))
}

fn failed(protocol: Protocol, error: String) -> ProtocolResult {
    ProtocolResult {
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
        errors: vec![error],
    }
}

impl From<BenchProtocol> for Protocol {
    fn from(protocol: BenchProtocol) -> Self {
        match protocol {
            BenchProtocol::Direct => Self::Direct,
            BenchProtocol::VlessTls => Self::VlessTls,
            BenchProtocol::Anytls => Self::Anytls,
            BenchProtocol::CageWire => Self::CageWire,
            BenchProtocol::CageWireNoPrewarm => Self::CageWireNoPrewarm,
            BenchProtocol::CageWireKtlsClient => Self::CageWireKtlsClient,
            BenchProtocol::CageWireKtlsServer => Self::CageWireKtlsServer,
            BenchProtocol::CageWireRaw => Self::CageWireRaw,
            BenchProtocol::CageWireChunked => Self::CageWireChunked,
            BenchProtocol::CageWireKtls => Self::CageWireKtls,
            BenchProtocol::CageCableH2 => Self::CageCableH2,
            BenchProtocol::CageCableH3 => Self::CageCableH3,
            BenchProtocol::CageCableCdnH2 => Self::CageCableCdnH2,
            BenchProtocol::CageCableCdnWss => Self::CageCableCdnWss,
            BenchProtocol::Tuic => Self::Tuic,
            BenchProtocol::Hysteria2 => Self::Hysteria2,
        }
    }
}

fn workload_name(id: &str) -> &str {
    match id {
        "download" => "1-stream download",
        "upload" => "1-stream upload",
        "download-8" => "8-stream download",
        "upload-8" => "8-stream upload",
        "download-8-single-core" => "8-stream single-core download",
        "download-200m" => "200 Mbit/s paced TCP",
        "udp-rate" => "UDP 48 Mbit/s paced",
        "latency-stream" => "established stream latency",
        "latency-open" => "first-byte open latency",
        other => other,
    }
}

fn primitive_name(id: &str) -> &str {
    match id {
        "aes-128-gcm" => "AES-128-GCM",
        "aes-256-gcm" => "AES-256-GCM",
        "chacha20-poly1305" => "ChaCha20-Poly1305",
        "tls-handshake" => "TLS handshake",
        "allocation" => "Memory allocation",
        "tcp-loopback" => "Loopback TCP (1 conn)",
        "udp-loopback" => "Loopback UDP (per-packet recv)",
        other => other,
    }
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Direct => "Direct",
        Protocol::VlessTls => "VLESS+TLS",
        Protocol::Anytls => "AnyTLS",
        Protocol::CageWire => "Cage Wire · Adaptive",
        Protocol::CageWireNoPrewarm => "Cage Wire · No Prewarm",
        Protocol::CageWireKtlsClient => "Cage Wire · Client kTLS",
        Protocol::CageWireKtlsServer => "Cage Wire · Server kTLS",
        Protocol::CageWireRaw => "Cage Wire · Raw",
        Protocol::CageWireChunked => "Cage Wire · Chunked",
        Protocol::CageWireKtls => "Cage Wire · Adaptive kTLS",
        Protocol::CageCableH2 => "Cable Direct H2",
        Protocol::CageCableH3 => "Cable Direct H3",
        Protocol::CageCableCdnH2 => "Cable CDN H2",
        Protocol::CageCableCdnWss => "Cable CDN WSS",
        Protocol::Tuic => "TUIC",
        Protocol::Hysteria2 => "Hysteria2",
    }
}

fn render(report: &Report) -> String {
    let environment = &report.environment;
    let mut unstable = false;
    let mut out = String::new();
    // Names resolved from part numbers already include core counts.
    let mut processor = if environment.cpu.contains('×') {
        environment.cpu.clone()
    } else {
        format!("{}, {} cores", environment.cpu, environment.cores)
    };
    if let Some(mhz) = environment.max_frequency_mhz {
        processor += &format!(", up to {:.1} GHz", mhz as f64 / 1000.0);
    }
    if let Some(governor) = &environment.governor {
        processor += &format!(", governor {governor}");
    }
    let features = if environment.features.is_empty() {
        "none".into()
    } else {
        environment.features.join(" ")
    };
    out += &aligned(
        &[],
        &[
            vec!["CPU".into(), processor],
            vec!["Extensions".into(), features],
            vec![
                "OS".into(),
                format!("{}, {}", environment.os, environment.target),
            ],
            vec![
                "Settings".into(),
                format!(
                    "{} s/round, {} rounds, {} worker threads",
                    report.seconds, report.rounds, report.workers
                ),
            ],
        ],
        false,
    );

    let all = format!("All-Core ({})", report.workers);
    let rows: Vec<_> = report
        .primitives
        .iter()
        .map(|primitive| {
            let mut row = vec![primitive_name(primitive.id).to_string()];
            match &primitive.error {
                Some(error) => row.extend([format!("failed: {error}"), String::new()]),
                None => row.extend([
                    rate(primitive, primitive.single, &mut unstable),
                    primitive.all.map_or_else(
                        || "—".into(),
                        |all| rate(primitive, Some(all), &mut unstable),
                    ),
                ]),
            }
            row
        })
        .collect();
    out += &format!("\nPrimitives\n{}", table(&["Metric", "1-Core", &all], &rows));

    let throughput: Vec<_> = report
        .protocols
        .iter()
        .map(|result| {
            let scaling = match (&result.download_8, &result.download_8_single_core) {
                (Some(all), Some(single)) if single.bytes_per_second.median > 0.0 => {
                    format!(
                        "×{:.2}",
                        all.bytes_per_second.median / single.bytes_per_second.median
                    )
                }
                _ => "—".into(),
            };
            vec![
                protocol_name(result.protocol).into(),
                bulk(&result.download, &mut unstable),
                bulk(&result.upload, &mut unstable),
                bulk(&result.download_8, &mut unstable),
                bulk(&result.upload_8, &mut unstable),
                bulk(&result.download_8_single_core, &mut unstable),
                scaling,
            ]
        })
        .collect();
    out += &format!(
        "\nProxy Throughput (MiB/s)\n{}",
        table(
            &[
                "Protocol",
                "1-Stream DL",
                "1-Stream UL",
                "8-Stream DL",
                "8-Stream UL",
                "8-Stream 1C",
                "Scaling"
            ],
            &throughput
        )
    );

    let costs: Vec<_> = report
        .protocols
        .iter()
        .map(|result| {
            let cpu = result
                .download
                .as_ref()
                .and_then(|bulk| bulk.cpu_seconds_per_gib)
                .map_or_else(|| "—".into(), |cpu| format!("{:.2}", cpu.median));
            let memory = result
                .peak_resident_bytes
                .map_or_else(|| "—".into(), |bytes| format!("{:.1}", bytes as f64 / MIB));
            vec![
                protocol_name(result.protocol).into(),
                latency(&result.latency_stream),
                latency(&result.latency_open),
                cpu,
                memory,
            ]
        })
        .collect();
    out += &format!(
        "\nLatency & Resources\n{}",
        table(
            &[
                "Protocol",
                "Stream p50/p95 ms",
                "Open TTFB p50/p95 ms",
                "CPU s/GiB",
                "Peak RSS MiB"
            ],
            &costs
        )
    );

    let paced: Vec<_> = report
        .protocols
        .iter()
        .map(|result| {
            let tcp_rate = result.download_200m.as_ref().map_or_else(
                || "—".into(),
                |item| format!("{:.0}", item.bytes_per_second.median * 8.0 / 1e6),
            );
            let tcp_cpu = result
                .download_200m
                .as_ref()
                .and_then(|item| item.cpu_percent)
                .map_or_else(|| "—".into(), |cpu| format!("{:.1}%", cpu.median));
            let udp_loss = result.udp_rate.as_ref().map_or_else(
                || "—".into(),
                |item| format!("{:.2}%", item.loss_fraction.median * 100.0),
            );
            let udp_lat = result
                .udp_rate
                .as_ref()
                .map_or_else(|| "—".into(), |item| latency(&item.latency));
            let udp_cpu = result
                .udp_rate
                .as_ref()
                .and_then(|item| item.cpu_percent)
                .map_or_else(|| "—".into(), |cpu| format!("{:.1}%", cpu.median));
            vec![
                protocol_name(result.protocol).into(),
                tcp_rate,
                tcp_cpu,
                udp_loss,
                udp_lat,
                udp_cpu,
            ]
        })
        .collect();
    out += &format!(
        "\nPaced TCP & UDP (TCP 200 Mbit/s, UDP 1200 B × 5000 pps)\n{}",
        table(
            &[
                "Protocol",
                "TCP Mbit/s",
                "TCP CPU%",
                "UDP Loss",
                "UDP p50/p95 ms",
                "UDP CPU%"
            ],
            &paced
        )
    );

    out += "\nClient, server, and target run in the same process; results reflect local processing ceilings without network latency or loss. CPU and memory combine all three roles; memory is peak RSS from the all-core run.\n";
    if unstable {
        out += &format!(
            "* Inter-round spread exceeded {:.0}%; interpret with caution.\n",
            UNSTABLE * 100.0
        );
    }
    for result in &report.protocols {
        for error in &result.errors {
            out += &format!(
                "{} benchmark failed: {error}\n",
                protocol_name(result.protocol)
            );
        }
    }
    out
}

fn marked(text: String, spread: &Spread, unstable: &mut bool) -> String {
    if spread.variation() > UNSTABLE {
        *unstable = true;
        text + "*"
    } else {
        text
    }
}

fn mebibytes(bytes_per_second: f64) -> String {
    let value = bytes_per_second / MIB;
    if value >= 100.0 {
        format!("{value:.0}")
    } else {
        format!("{value:.1}")
    }
}

fn rate(primitive: &Primitive, spread: Option<Spread>, unstable: &mut bool) -> String {
    let Some(spread) = spread else {
        return "—".into();
    };
    let text = match (primitive.unit, primitive.id) {
        (Unit::BytesPerSecond, _) => format!("{} MiB/s", mebibytes(spread.median)),
        (Unit::PerSecond, "tls-handshake") => format!("{:.0} /s", spread.median),
        (Unit::PerSecond, "udp-loopback") => format!("{:.1} kpps", spread.median / 1e3),
        (Unit::PerSecond, _) => format!("{:.1} Mops/s", spread.median / 1e6),
    };
    marked(text, &spread, unstable)
}

fn bulk(bulk: &Option<Bulk>, unstable: &mut bool) -> String {
    bulk.as_ref().map_or_else(
        || "—".into(),
        |bulk| {
            marked(
                mebibytes(bulk.bytes_per_second.median),
                &bulk.bytes_per_second,
                unstable,
            )
        },
    )
}

fn latency(latency: &Option<Latency>) -> String {
    let milliseconds = |seconds: f64| {
        let value = seconds * 1000.0;
        if value < 1.0 {
            format!("{value:.3}")
        } else {
            format!("{value:.2}")
        }
    };
    latency.as_ref().map_or_else(
        || "—".into(),
        |latency| {
            format!(
                "{} / {}",
                milliseconds(latency.p50_seconds),
                milliseconds(latency.p95_seconds)
            )
        },
    )
}

/// Terminal display width: CJK characters and full-width punctuation count as two columns.
fn width(text: &str) -> usize {
    text.chars()
        .map(|c| {
            if ('\u{2E80}'..='\u{FFEF}').contains(&c) {
                2
            } else {
                1
            }
        })
        .sum()
}

fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    aligned(header, rows, true)
}

fn aligned(header: &[&str], rows: &[Vec<String>], numeric: bool) -> String {
    let columns = rows
        .iter()
        .map(Vec::len)
        .chain([header.len()])
        .max()
        .unwrap_or(0);
    let mut widths = vec![0; columns];
    for row in rows
        .iter()
        .map(|row| row.iter().map(String::as_str).collect::<Vec<_>>())
        .chain([header.to_vec()])
    {
        for (column, cell) in row.iter().enumerate() {
            widths[column] = widths[column].max(width(cell));
        }
    }
    let mut out = String::new();
    let mut line = |cells: &[&str]| {
        let mut text = String::from(" ");
        for (column, cell) in cells.iter().enumerate() {
            let padding = widths[column] - width(cell);
            // Left-align the first column and right-align numeric columns.
            if column == 0 || !numeric {
                text += &format!(
                    "{}{cell}{}",
                    if column == 0 { " " } else { "  " },
                    " ".repeat(padding)
                );
            } else {
                text += &format!("  {}{cell}", " ".repeat(padding));
            }
        }
        out += text.trim_end();
        out += "\n";
    };
    if !header.is_empty() {
        line(header);
    }
    for row in rows {
        line(&row.iter().map(String::as_str).collect::<Vec<_>>());
    }
    out
}
