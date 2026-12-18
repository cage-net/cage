//! Dual-endpoint network probe with authenticated control protocol, UDP probe packets, and versioned reports.
mod client;
mod diagnostics;
mod routes;
mod server;
mod transfer;
mod udp;
mod wire;
pub use client::{ClientConfig, Progress, run, run_with_options};
pub use diagnostics::*;
use serde::{Deserialize, Serialize};
pub use server::{Server, ServerConfig};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Latency {
    pub attempted: usize,
    pub succeeded: usize,
    pub samples_ms: Vec<Option<f64>>,
    pub median_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
}
impl Latency {
    pub fn from_samples(samples_ms: Vec<Option<f64>>) -> Self {
        let values: Vec<_> = samples_ms.iter().flatten().copied().collect();
        let differences: Vec<_> = samples_ms
            .windows(2)
            .filter_map(|p| Some((p[1]? - p[0]?).abs()))
            .collect();
        Self {
            attempted: samples_ms.len(),
            succeeded: values.len(),
            median_ms: median(&values),
            p95_ms: percentile(&values, 0.95),
            jitter_ms: (!differences.is_empty())
                .then(|| differences.iter().sum::<f64>() / differences.len() as f64),
            samples_ms,
        }
    }
}
fn median(values: &[f64]) -> Option<f64> {
    let mut values: Vec<_> = values.iter().copied().filter(|v| v.is_finite()).collect();
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.is_empty() {
        None
    } else if values.len() % 2 == 0 {
        Some((values[mid - 1] + values[mid]) / 2.0)
    } else {
        Some(values[mid])
    }
}
fn percentile(values: &[f64], fraction: f64) -> Option<f64> {
    let mut values: Vec<_> = values.iter().copied().filter(|v| v.is_finite()).collect();
    values.sort_by(f64::total_cmp);
    if values.is_empty() {
        None
    } else {
        Some(values[((values.len() as f64 * fraction).ceil() as usize).saturating_sub(1)])
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transfer {
    pub bytes: u64,
    pub duration_ms: f64,
    pub mbps: f64,
    pub samples: Vec<RateSample>,
    /// Number of intervals exceeding 500 ms between consecutive reads on the receiver; not TCP retransmissions or packet loss.
    pub pauses: u32,
    pub longest_pause_ms: f64,
    pub byte_limit_reached: bool,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateSample {
    pub elapsed_ms: f64,
    pub bytes: u64,
    pub duration_ms: f64,
    pub mbps: f64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketStats {
    pub sent: u32,
    pub received: u32,
    pub loss_percent: f64,
    pub duplicates: u32,
    pub reordered: u32,
}
impl PacketStats {
    fn new(sent: u32, sequences: &[u32]) -> Self {
        let mut unique = std::collections::HashSet::new();
        let mut highest = None;
        let mut reordered = 0;
        let mut duplicates = 0;
        for &seq in sequences.iter().filter(|&&s| s < sent) {
            if !unique.insert(seq) {
                duplicates += 1;
                continue;
            }
            if highest.is_some_and(|h| seq < h) {
                reordered += 1;
            }
            highest = Some(highest.map_or(seq, |h: u32| h.max(seq)));
        }
        let received = unique.len() as u32;
        Self {
            sent,
            received,
            loss_percent: if sent == 0 {
                0.0
            } else {
                100.0 * (sent - received) as f64 / sent as f64
            },
            duplicates,
            reordered,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpReport {
    pub upload: PacketStats,
    pub download: PacketStats,
    pub echo_rtt: Latency,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BandwidthReport {
    pub elapsed_ms: u64,
    pub direction: String,
    pub streams: u32,
    pub transfer: Transfer,
    pub stream_transfers: Vec<Transfer>,
    pub loaded_latency: Latency,
    pub p95_increase_ms: Option<f64>,
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_profile: Option<TcpProfile>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub schema_version: u32,
    pub started_at_unix_ms: u64,
    pub endpoint: String,
    pub observed_peer: Option<String>,
    pub path: String,
    pub elapsed_ms: u64,
    pub settings: Settings,
    pub connect: Latency,
    pub idle_latency: Latency,
    pub udp: Option<UdpReport>,
    pub bandwidth: Vec<BandwidthReport>,
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Diagnostics>,
}
impl Report {
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
            || self.bandwidth.iter().any(|phase| !phase.errors.is_empty())
            || self
                .diagnostics
                .as_ref()
                .is_some_and(Diagnostics::has_errors)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub seconds: u32,
    pub streams: u32,
    pub bytes_per_phase: u64,
    pub latency_samples: u32,
    pub udp_packets: u32,
    pub udp_interval_ms: u32,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            seconds: 5,
            streams: 4,
            bytes_per_phase: 64 * 1024 * 1024,
            latency_samples: 20,
            udp_packets: 200,
            udp_interval_ms: 20,
        }
    }
}
impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_tcp_limit(wire::TCP_BYTES)
    }

    fn validate_with_tcp_limit(&self, max_bytes: u64) -> Result<(), String> {
        if !(1..=30).contains(&self.seconds)
            || !(1..=8).contains(&self.streams)
            || !(65536..=max_bytes).contains(&self.bytes_per_phase)
            || !(2..=100).contains(&self.latency_samples)
            || !(2..=500).contains(&self.udp_packets)
            || !(10..=100).contains(&self.udp_interval_ms)
        {
            return Err("probe parameters out of allowed range".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn statistics_preserve_failures_and_directional_loss() {
        let l = Latency::from_samples(vec![Some(10.0), Some(20.0), None, Some(100.0), Some(120.0)]);
        assert_eq!(
            (l.attempted, l.succeeded, l.median_ms, l.p95_ms, l.jitter_ms),
            (5, 4, Some(60.0), Some(120.0), Some(15.0))
        );
        let p = PacketStats::new(5, &[0, 2, 1, 2, 9]);
        assert_eq!(
            (p.received, p.duplicates, p.reordered, p.loss_percent),
            (3, 1, 1, 40.0)
        );
    }
    #[test]
    fn settings_reject_out_of_range_parameters() {
        let settings = Settings {
            streams: 9,
            ..Settings::default()
        };
        assert!(settings.validate().is_err());
    }
}
