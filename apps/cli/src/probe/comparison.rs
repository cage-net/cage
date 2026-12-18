use ::probe::{Report, Settings, UdpDirection, UdpMeasurement};
use clap::Args;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

#[derive(Args)]
pub struct CompareArgs {
    /// Probe JSON report files to compare (may come from different hosts)
    #[arg(required = true)]
    reports: Vec<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Comparison {
    schema_version: u32,
    groups: Vec<Group>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupKey {
    endpoint: String,
    address_family: String,
    path: String,
    vantage: Option<String>,
    period: String,
    settings: Settings,
    steady_tcp: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    #[serde(flatten)]
    key: GroupKey,
    runs: Vec<Run>,
    failed_runs: usize,
    connect_attempted: usize,
    connect_succeeded: usize,
    connect_p95_ms: Range,
    idle_p95_ms: Range,
    udp_upload_loss_percent: Range,
    udp_download_loss_percent: Range,
    tcp: Vec<TcpComparison>,
    udp_stages: Vec<UdpComparison>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Run {
    report: PathBuf,
    started_at_unix_ms: u64,
    failed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TcpComparison {
    direction: String,
    streams: u32,
    goodput_mbps: Range,
    steady_mbps: Range,
    loaded_p95_increase_ms: Range,
    failures: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UdpComparison {
    kind: &'static str,
    packet_bytes: u16,
    requested_mbps: f64,
    runs: usize,
    upload: UdpComparisonDirection,
    download: UdpComparisonDirection,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UdpComparisonDirection {
    send_mbps: Range,
    loss_percent: Range,
    interarrival_p95_ms: Range,
    failures: usize,
}

impl UdpComparisonDirection {
    fn new(stages: &[&UdpMeasurement], direction: fn(&UdpMeasurement) -> &UdpDirection) -> Self {
        let completed = || {
            stages
                .iter()
                .map(|stage| direction(stage))
                .filter(|result| result.error.is_none())
        };
        Self {
            send_mbps: Range::new(completed().filter_map(|result| result.send_mbps)),
            loss_percent: Range::new(completed().filter_map(|result| {
                result
                    .packets
                    .as_ref()
                    .filter(|packets| packets.sent > 0)
                    .map(|packets| packets.loss_percent)
            })),
            interarrival_p95_ms: Range::new(
                completed().filter_map(|result| result.interarrival_p95_ms),
            ),
            failures: stages.len() - completed().count(),
        }
    }
}

#[derive(Serialize)]
struct Range {
    samples: usize,
    min: Option<f64>,
    median: Option<f64>,
    max: Option<f64>,
}

impl Range {
    fn new(values: impl Iterator<Item = f64>) -> Self {
        let mut values: Vec<_> = values.filter(|v| v.is_finite()).collect();
        values.sort_by(f64::total_cmp);
        let middle = values.len() / 2;
        let median = match values.as_slice() {
            [] => None,
            _ if values.len() % 2 == 0 => Some((values[middle - 1] + values[middle]) / 2.0),
            _ => Some(values[middle]),
        };
        Self {
            samples: values.len(),
            min: values.first().copied(),
            median,
            max: values.last().copied(),
        }
    }
}

pub(super) fn run(args: CompareArgs) -> Result<(), String> {
    let reports = args
        .reports
        .into_iter()
        .map(|file| {
            let report: Report = serde_json::from_slice(&super::read(&file)?).map_err(|error| {
                format!("failed to parse probe report {}: {error}", file.display())
            })?;
            if report.schema_version != 1 {
                return Err(format!(
                    "unsupported probe report schema version in {}",
                    file.display()
                ));
            }
            Ok((file, report))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let comparison = compare(reports);
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&comparison).map_err(|e| e.to_string())?
        );
    } else {
        for group in comparison.groups {
            println!(
                "{} · {} · {} · {} · {} · limit {} MiB · {} runs · {} failed",
                group.key.endpoint,
                group.key.address_family,
                group.key.path,
                group.key.vantage.as_deref().unwrap_or("unlabeled"),
                group.key.period,
                group.key.settings.bytes_per_phase / (1024 * 1024),
                group.runs.len(),
                group.failed_runs,
            );
            println!(
                "  connect {}/{} · P95 {} ms · idle P95 {} ms · UDP loss ul {}% / dl {}%",
                group.connect_succeeded,
                group.connect_attempted,
                super::number(group.connect_p95_ms.median),
                super::number(group.idle_p95_ms.median),
                super::number(group.udp_upload_loss_percent.median),
                super::number(group.udp_download_loss_percent.median)
            );
            for phase in group.tcp {
                println!(
                    "  {} {} streams · goodput {} Mbps · steady {} Mbps · loaded P95 +{} ms · {} failed",
                    phase.direction,
                    phase.streams,
                    super::number(phase.goodput_mbps.median),
                    super::number(phase.steady_mbps.median),
                    super::number(phase.loaded_p95_increase_ms.median),
                    phase.failures
                );
            }
            for stage in group.udp_stages {
                println!(
                    "  UDP {} · {} B · target {:.2} Mbps · sent ul {} / dl {} Mbps · loss ul {}% / dl {}%",
                    stage.kind,
                    stage.packet_bytes,
                    stage.requested_mbps,
                    super::number(stage.upload.send_mbps.median),
                    super::number(stage.download.send_mbps.median),
                    super::number(stage.upload.loss_percent.median),
                    super::number(stage.download.loss_percent.median)
                );
            }
        }
    }
    Ok(())
}

fn compare(reports: Vec<(PathBuf, Report)>) -> Comparison {
    let mut groups = BTreeMap::<GroupKey, Vec<(PathBuf, Report)>>::new();
    for (file, report) in reports {
        let diagnostics = report.diagnostics.as_ref();
        let key = GroupKey {
            endpoint: parse_endpoint(&report.endpoint)
                .map_or_else(|| report.endpoint.clone(), |addr| addr.to_string()),
            address_family: address_family(&report.endpoint).into(),
            path: report.path.clone(),
            vantage: diagnostics.and_then(|d| d.vantage.clone()),
            period: diagnostics
                .and_then(|d| d.period.clone())
                .unwrap_or_else(|| {
                    let hour = report.started_at_unix_ms / 3_600_000 % 24;
                    format!("UTC {hour:02}:00")
                }),
            settings: report.settings.clone(),
            steady_tcp: report
                .bandwidth
                .iter()
                .any(|phase| phase.tcp_profile.is_some())
                || diagnostics.is_some_and(|d| d.steady_tcp),
        };
        groups.entry(key).or_default().push((file, report));
    }
    let groups = groups
        .into_iter()
        .map(|(key, mut reports)| {
            reports.sort_by_key(|(_, report)| report.started_at_unix_ms);
            let runs: Vec<_> = reports
                .iter()
                .map(|(file, report)| Run {
                    report: file.clone(),
                    started_at_unix_ms: report.started_at_unix_ms,
                    failed: report.has_errors(),
                })
                .collect();
            let idle_p95_ms = Range::new(
                reports
                    .iter()
                    .filter_map(|(_, report)| report.idle_latency.p95_ms),
            );
            let connect_p95_ms = Range::new(
                reports
                    .iter()
                    .filter_map(|(_, report)| report.connect.p95_ms),
            );
            let connect_attempted = reports
                .iter()
                .map(|(_, report)| report.connect.attempted)
                .sum();
            let connect_succeeded = reports
                .iter()
                .map(|(_, report)| report.connect.succeeded)
                .sum();
            let udp = || reports.iter().filter_map(|(_, report)| report.udp.as_ref());
            let udp_upload_loss_percent = Range::new(
                udp()
                    .filter(|u| u.upload.sent > 0)
                    .map(|u| u.upload.loss_percent),
            );
            let udp_download_loss_percent = Range::new(
                udp()
                    .filter(|u| u.download.sent > 0)
                    .map(|u| u.download.loss_percent),
            );
            let mut phases = BTreeMap::<_, Vec<_>>::new();
            for (_, report) in &reports {
                let mut seen = BTreeSet::new();
                for phase in &report.bandwidth {
                    if seen.insert((phase.direction.as_str(), phase.streams)) {
                        phases
                            .entry((phase.direction.clone(), phase.streams))
                            .or_default()
                            .push(phase);
                    }
                }
            }
            let tcp = phases
                .into_iter()
                .map(|((direction, streams), phases)| {
                    let successful = || phases.iter().filter(|phase| phase.errors.is_empty());
                    TcpComparison {
                        direction,
                        streams,
                        goodput_mbps: Range::new(successful().map(|phase| phase.transfer.mbps)),
                        steady_mbps: Range::new(
                            successful()
                                .filter_map(|phase| phase.tcp_profile.as_ref()?.steady_mbps),
                        ),
                        loaded_p95_increase_ms: Range::new(
                            successful().filter_map(|phase| phase.p95_increase_ms),
                        ),
                        failures: runs.len() - successful().count(),
                    }
                })
                .collect();
            let failed_runs = runs.iter().filter(|run| run.failed).count();
            let udp_stages = compare_udp(reports.iter().map(|(_, report)| report));
            Group {
                key,
                runs,
                failed_runs,
                connect_attempted,
                connect_succeeded,
                connect_p95_ms,
                idle_p95_ms,
                udp_upload_loss_percent,
                udp_download_loss_percent,
                tcp,
                udp_stages,
            }
        })
        .collect();
    Comparison {
        schema_version: 1,
        groups,
    }
}

fn address_family(endpoint: &str) -> &'static str {
    match parse_endpoint(endpoint).map(|addr| addr.ip()) {
        Some(IpAddr::V4(_)) => "IPv4",
        Some(IpAddr::V6(_)) => "IPv6",
        None => "unknown",
    }
}

fn parse_endpoint(endpoint: &str) -> Option<SocketAddr> {
    endpoint.parse().ok().or_else(|| {
        // Early reports formatted IPv6 endpoints without brackets.
        let (ip, port) = endpoint.rsplit_once(':')?;
        Some(SocketAddr::new(ip.parse().ok()?, port.parse().ok()?))
    })
}

fn compare_udp<'a>(reports: impl Iterator<Item = &'a Report>) -> Vec<UdpComparison> {
    let mut stages = BTreeMap::<_, Vec<_>>::new();
    for diagnostics in reports.filter_map(|report| report.diagnostics.as_ref()) {
        let mut seen = BTreeSet::new();
        for (kind, entries) in [
            ("rate", &diagnostics.udp_rates),
            ("size", &diagnostics.udp_sizes),
        ] {
            for stage in entries {
                let key = (
                    kind,
                    stage.packet_bytes,
                    (stage.requested_mbps * 1000.0).round() as u32,
                );
                if seen.insert(key) {
                    stages.entry(key).or_default().push(stage);
                }
            }
        }
    }
    stages
        .into_iter()
        .map(|((kind, packet_bytes, kbps), stages)| UdpComparison {
            kind,
            packet_bytes,
            requested_mbps: f64::from(kbps) / 1000.0,
            runs: stages.len(),
            upload: UdpComparisonDirection::new(&stages, |stage| &stage.upload),
            download: UdpComparisonDirection::new(&stages, |stage| &stage.download),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::probe::{Diagnostics, Latency};

    fn report(endpoint: &str, vantage: &str, period: &str, p95: Option<f64>) -> Report {
        Report {
            schema_version: 1,
            started_at_unix_ms: 3_600_000,
            endpoint: endpoint.into(),
            observed_peer: None,
            path: "direct".into(),
            elapsed_ms: 1000,
            settings: Settings::default(),
            connect: Latency::default(),
            idle_latency: Latency::from_samples(vec![p95]),
            udp: None,
            bandwidth: Vec::new(),
            errors: if p95.is_none() {
                vec!["connection failed".into()]
            } else {
                Vec::new()
            },
            diagnostics: Some(Diagnostics {
                vantage: Some(vantage.into()),
                period: Some(period.into()),
                ..Diagnostics::default()
            }),
        }
    }

    #[test]
    fn comparison_preserves_failed_runs_and_separates_vantages_periods_and_families() {
        let result = compare(vec![
            (
                "a.json".into(),
                report("[::1]:9443", "A", "night", Some(10.0)),
            ),
            (
                "b.json".into(),
                report("::1:9443", "A", "night", Some(20.0)),
            ),
            (
                "failed.json".into(),
                report("[::1]:9443", "A", "night", None),
            ),
            (
                "v4.json".into(),
                report("127.0.0.1:9443", "A", "night", Some(8.0)),
            ),
            (
                "day.json".into(),
                report("[::1]:9443", "A", "day", Some(9.0)),
            ),
            (
                "site-b.json".into(),
                report("[::1]:9443", "B", "night", Some(11.0)),
            ),
        ]);
        assert_eq!(result.groups.len(), 4);
        let group = result
            .groups
            .iter()
            .find(|group| group.runs.len() == 3)
            .unwrap();
        assert_eq!(group.key.address_family, "IPv6");
        assert_eq!(group.failed_runs, 1);
        assert_eq!(group.idle_p95_ms.samples, 2);
        assert_eq!(group.idle_p95_ms.median, Some(15.0));
        assert!(
            group
                .runs
                .iter()
                .any(|run| run.report == PathBuf::from("failed.json") && run.failed)
        );
    }
}
