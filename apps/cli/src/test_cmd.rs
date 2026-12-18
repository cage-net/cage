//! Rule testing and proxy probe commands; latency and speed tests go directly through the proxy outbound, bypassing routing rules.
use crate::cli;
use engine::{ProxyConfig, latency::LatencyResult, speedtest::Snapshot};
use std::{net::SocketAddr, path::Path, pin::pin, time::Duration};

const POLL_INTERVAL: Duration = Duration::from_millis(500);

pub async fn run(command: cli::Test) -> Result<(), String> {
    match command {
        cli::Test::Rule(args) => crate::rule_test::run(args).await,
        cli::Test::Ech {
            target,
            interface,
            address,
            ech_config,
            json,
        } => ech(target, interface, address.zip(ech_config), json).await,
        cli::Test::Latency { config, json } => latency(load(&config.path)?, json).await,
        cli::Test::Speed {
            config,
            names,
            json,
        } => speed(load(&config.path)?, names, json).await,
    }
}

#[cfg(feature = "ech")]
async fn ech(
    target: String,
    interface: Option<String>,
    manual: Option<(SocketAddr, String)>,
    json: bool,
) -> Result<(), String> {
    use engine::ech_check::{Outcome, Stage};

    let interface_index = interface
        .as_deref()
        .map(|name| {
            outbound::interface_index(name)
                .ok_or_else(|| format!("network interface '{name}' not found"))
        })
        .transpose()?;
    let report = engine::ech_check::run(
        &target,
        outbound::Exit::bound(interface_index),
        manual
            .as_ref()
            .map(|(address, config)| (*address, config.as_str())),
    )
    .await?;
    if json {
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|error| error.to_string())?
        );
    } else {
        println!("Target domain: {}", report.target);
        if let Some(address) = report.endpoint {
            println!("Endpoint: {address}");
        }
        if let Some(interface) = &report.interface {
            println!("Egress interface: {interface}");
        }
        if !report.transparent_proxy_verified {
            println!("Note: local transparent proxy capture was not verified");
        }
        if let Some(baseline) = &report.baseline {
            println!(
                "Plain TLS: {}",
                if baseline.is_success() {
                    "handshake succeeded"
                } else {
                    "handshake failed"
                }
            );
        }
        match &report.ech {
            Outcome::Success => println!("ECH: handshake succeeded"),
            Outcome::Failed { stage, message } => {
                let stage = match stage {
                    Stage::Discovery => "config discovery failed",
                    Stage::Connect => "connection failed",
                    Stage::Handshake => "handshake failed",
                };
                println!("ECH: {stage} ({message})");
            }
        }
    }
    if report.ech.is_success() {
        Ok(())
    } else {
        Err("could not confirm ECH availability".into())
    }
}

#[cfg(not(feature = "ech"))]
async fn ech(
    _: String,
    _: Option<String>,
    _: Option<(SocketAddr, String)>,
    _: bool,
) -> Result<(), String> {
    Err(engine::feature_disabled("ech"))
}

fn load(path: &Path) -> Result<ProxyConfig, String> {
    let json = std::fs::read_to_string(path)
        .map_err(|error| format!("failed to read configuration: {error}"))?;
    serde_json::from_str(&json).map_err(|error| format!("invalid configuration format: {error}"))
}

async fn latency(config: ProxyConfig, json: bool) -> Result<(), String> {
    if config.outbound_names().next().is_none() {
        return Err("no proxies or endpoints found in configuration".into());
    }
    let results = engine::latency::detect(config).await?;
    let failed = results.iter().filter(|r| r.latency_ms.is_none()).count();
    if json {
        println!(
            "{}",
            serde_json::to_string(&results).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", render_latency(&results));
    }
    match failed {
        0 => Ok(()),
        n => Err(format!("{n} outbound latency check(s) failed")),
    }
}

fn render_latency(results: &[LatencyResult]) -> String {
    let mut out = String::new();
    for result in results {
        match (result.latency_ms, &result.error) {
            (Some(ms), _) => out.push_str(&format!("{ms:>6} ms  {}\n", result.name)),
            (None, error) => out.push_str(&format!(
                "  failed   {} ({})\n",
                result.name,
                error.as_deref().unwrap_or("probe failed")
            )),
        }
    }
    out
}

/// Test proxies sequentially; a termination signal cancels the active test and prints partial results.
async fn speed(config: ProxyConfig, names: Vec<String>, json: bool) -> Result<(), String> {
    let names = if names.is_empty() {
        config.outbound_names().map(str::to_owned).collect()
    } else {
        names
    };
    if names.is_empty() {
        return Err("no proxies or endpoints found in configuration".into());
    }
    let total = names.len();
    let mut snapshots = Vec::with_capacity(total);
    let mut signal = pin!(crate::shutdown_signal());
    let mut interrupted = false;
    for (index, name) in names.into_iter().enumerate() {
        let mut snapshot = match engine::speedtest::start(config.clone(), name.clone()) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                snapshots.push(Snapshot {
                    name,
                    phase: "failed".into(),
                    error: Some(error),
                    ..Snapshot::default()
                });
                continue;
            }
        };
        let mut phase = String::new();
        while snapshot.running {
            if !json && snapshot.phase != phase {
                eprintln!(
                    "[{}/{total}] {}: {}",
                    index + 1,
                    snapshot.name,
                    phase_label(&snapshot.phase)
                );
                phase.clone_from(&snapshot.phase);
            }
            tokio::select! {
                _ = &mut signal, if !interrupted => {
                    interrupted = true;
                    engine::speedtest::cancel(&snapshot.id)?;
                }
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
            }
            snapshot = engine::speedtest::get(&snapshot.id)?;
        }
        snapshots.push(snapshot);
        if interrupted {
            break;
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string(&snapshots).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", render_speed(&snapshots));
    }
    if interrupted {
        return Err("cancelled".into());
    }
    match snapshots.iter().filter(|s| s.phase != "complete").count() {
        0 => Ok(()),
        n => Err(format!("{n} outbound speed test(s) failed")),
    }
}

fn phase_label(phase: &str) -> &str {
    match phase {
        "connecting" => "connecting",
        "metadata" => "fetching egress info",
        "latency" => "measuring latency",
        "download" => "testing download",
        "upload" => "testing upload",
        "complete" => "complete",
        "cancelled" => "cancelled",
        "failed" => "failed",
        other => other,
    }
}

fn value(value: Option<f64>, unit: &str) -> String {
    value.map_or_else(|| "—".into(), |v| format!("{v:.1} {unit}"))
}

fn render_speed(snapshots: &[Snapshot]) -> String {
    let mut out = String::new();
    for (index, test) in snapshots.iter().enumerate() {
        let status = match (test.phase.as_str(), test.errors.is_empty()) {
            ("complete", false) => "partial",
            (phase, _) => phase_label(phase),
        };
        out.push_str(&format!("{}. {} ({status})\n", index + 1, test.name));
        if let Some(error) = &test.error {
            out.push_str(&format!("   {error}\n"));
        }
        if test.phase == "failed" && test.latency_samples.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "   Latency {}  Jitter {}  Connect {}\n",
            value(test.latency_ms, "ms"),
            value(test.jitter_ms, "ms"),
            value(test.connection_ms, "ms"),
        ));
        out.push_str(&format!(
            "   Download {}  Upload {}\n   Startup DL {}  Startup UL {}\n",
            value(test.download_sustained.as_ref().map(|s| s.mbps), "Mbps"),
            value(test.upload_sustained.as_ref().map(|s| s.mbps), "Mbps"),
            value(test.download_startup_mbps, "Mbps"),
            value(test.upload_startup_mbps, "Mbps"),
        ));
        if let Some(network) = &test.network {
            let location: Vec<_> = [&network.country, &network.region, &network.city]
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            let mut parts = Vec::new();
            parts.extend(network.client_ip.clone());
            parts.extend(network.asn.map(|asn| format!("AS{asn}")));
            if !location.is_empty() {
                parts.push(location.join(" · "));
            }
            if !parts.is_empty() {
                out.push_str(&format!("   Egress {}\n", parts.join("  ")));
            }
        }
        for error in &test.errors {
            out.push_str(&format!("   {error}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::speedtest::BandwidthSample;

    #[test]
    fn latency_lists_failures_with_reason() {
        let text = render_latency(&[
            LatencyResult {
                name: "Hong Kong".into(),
                latency_ms: Some(32),
                country: None,
                error: None,
            },
            LatencyResult {
                name: "Tokyo".into(),
                latency_ms: None,
                country: None,
                error: Some("probe timed out".into()),
            },
        ]);
        let mut lines = text.lines();
        let success = lines.next().unwrap();
        assert!(success.contains("Hong Kong") && success.contains("32 ms"));
        let failure = lines.next().unwrap();
        assert!(failure.contains("Tokyo") && failure.contains("probe timed out"));
        assert!(lines.next().is_none());
    }

    #[test]
    fn speed_preserves_partial_results_and_skips_metrics_of_unstarted_tests() {
        let partial = render_speed(&[Snapshot {
            phase: "complete".into(),
            latency_ms: Some(30.0),
            download_startup_mbps: Some(7.2),
            download_sustained: Some(BandwidthSample {
                bytes: 44_000_000,
                duration_ms: 4000.0,
                mbps: 88.2,
            }),
            errors: vec!["transfer interrupted".into()],
            ..Snapshot::default()
        }]);
        assert!(partial.contains("30.0 ms"));
        assert!(partial.contains("88.2 Mbps"));
        assert!(partial.contains("7.2 Mbps"));
        assert!(partial.contains("transfer interrupted"));

        let unstarted = render_speed(&[Snapshot {
            phase: "failed".into(),
            error: Some("unknown proxy".into()),
            ..Snapshot::default()
        }]);
        let mut lines = unstarted.lines();
        assert!(lines.next().is_some());
        assert_eq!(lines.next().map(str::trim), Some("unknown proxy"));
        assert!(lines.next().is_none());
    }
}
