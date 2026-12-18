use crate::{BandwidthReport, Latency, PacketStats, Settings, wire};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouteSelection {
    #[default]
    Off,
    Forward,
    Reverse,
    Both,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub route: RouteSelection,
    pub mtr_rounds: Option<u8>,
    pub udp_rates_mbps: Vec<u16>,
    pub udp_sizes: Vec<u16>,
    pub path_mtu: bool,
    pub steady_tcp: bool,
    pub vantage: Option<String>,
    pub period: Option<String>,
}

impl Options {
    pub(crate) fn validate(&self, settings: &Settings) -> Result<(), String> {
        settings.validate_with_tcp_limit(if self.steady_tcp {
            wire::STEADY_TCP_BYTES
        } else {
            wire::TCP_BYTES
        })?;
        if self.mtr_rounds.is_some_and(|n| !(2..=10).contains(&n))
            || self.udp_rates_mbps.len() > 8
            || self.udp_rates_mbps.iter().any(|n| !(1..=50).contains(n))
            || self.udp_sizes.len() > 8
            || self.udp_sizes.iter().any(|n| !(128..=1472).contains(n))
        {
            return Err(
                "MTR rounds must be 2-10; UDP rates and packet sizes allow at most 8 levels each (1-50 Mbps, 128-1472 bytes)".into(),
            );
        }
        if [&self.vantage, &self.period]
            .into_iter()
            .flatten()
            .any(|label| {
                label.trim().is_empty() || label.len() > 128 || label.chars().any(char::is_control)
            })
        {
            return Err("vantage and period labels must be 1-128 bytes of text".into());
        }
        Ok(())
    }

    pub(crate) fn route_selection(&self) -> RouteSelection {
        match (self.route, self.mtr_rounds) {
            (RouteSelection::Off, Some(_)) => RouteSelection::Both,
            (selection, _) => selection,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostics {
    pub vantage: Option<String>,
    pub period: Option<String>,
    #[serde(default)]
    pub steady_tcp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_mtu: Vec<PathMtuReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp_rates: Vec<UdpMeasurement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp_sizes: Vec<UdpMeasurement>,
}

impl Diagnostics {
    pub fn has_errors(&self) -> bool {
        self.routes.iter().any(|route| route.error.is_some())
            || self.path_mtu.iter().any(|mtu| mtu.error.is_some())
            || self
                .udp_rates
                .iter()
                .chain(&self.udp_sizes)
                .any(|stage| stage.upload.error.is_some() || stage.download.error.is_some())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PathDirection {
    Forward,
    Reverse,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteReport {
    pub direction: PathDirection,
    pub target: Option<IpAddr>,
    pub protocol: String,
    pub rounds: u8,
    pub stop_reasons: Vec<String>,
    pub hops: Vec<RouteHop>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteHop {
    pub ttl: u8,
    pub reached: bool,
    pub latency: Latency,
    pub samples: Vec<RouteSample>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteSample {
    pub round: u8,
    pub address: Option<IpAddr>,
    pub rtt_ms: Option<f64>,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathMtuReport {
    pub direction: PathDirection,
    pub target: Option<IpAddr>,
    pub mtu: Option<u16>,
    pub reported_mtu: Option<u16>,
    pub limiting_router: Option<IpAddr>,
    pub reason: Option<String>,
    pub probes: Vec<PathMtuSample>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathMtuSample {
    pub mtu: u16,
    pub attempts: u8,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpMeasurement {
    pub packet_bytes: u16,
    pub requested_mbps: f64,
    pub upload: UdpDirection,
    pub download: UdpDirection,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpDirection {
    pub sent: u32,
    pub packets: Option<PacketStats>,
    pub duration_ms: Option<f64>,
    pub send_mbps: Option<f64>,
    pub longest_loss_run: Option<u32>,
    pub interarrival_p95_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpProfile {
    pub startup_mbps: Option<f64>,
    pub steady_mbps: Option<f64>,
    pub steady_min_duration_ms: Option<f64>,
    pub termination: TcpTermination,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TcpTermination {
    Duration,
    Bytes,
    Mixed,
    Incomplete,
}

impl TcpProfile {
    pub(crate) fn from_phase(phase: &BandwidthReport) -> Self {
        const STARTUP_MS: f64 = 1000.0;
        const MIN_STEADY_MS: f64 = 1000.0;
        let streams = &phase.stream_transfers;
        let complete = streams.len() == phase.streams as usize
            && streams.iter().all(|transfer| transfer.error.is_none());
        let termination = if !complete {
            TcpTermination::Incomplete
        } else if streams.iter().all(|transfer| transfer.byte_limit_reached) {
            TcpTermination::Bytes
        } else if streams.iter().any(|transfer| transfer.byte_limit_reached) {
            TcpTermination::Mixed
        } else {
            TcpTermination::Duration
        };
        let mut startup_mbps = 0.0;
        let mut startup_observed = complete && !streams.is_empty();
        let mut steady_mbps = 0.0;
        let mut steady_min_duration_ms = f64::INFINITY;
        for stream in streams {
            let (mut startup_bytes, mut startup_ms, mut steady_bytes, mut steady_ms) =
                (0, 0.0, 0, 0.0);
            for sample in &stream.samples {
                if sample.elapsed_ms <= STARTUP_MS {
                    startup_bytes += sample.bytes;
                    startup_ms += sample.duration_ms;
                } else if sample.elapsed_ms - sample.duration_ms >= STARTUP_MS {
                    steady_bytes += sample.bytes;
                    steady_ms += sample.duration_ms;
                }
            }
            startup_mbps += startup_bytes as f64 * 0.008 / startup_ms.max(0.001);
            startup_observed &= startup_ms > 0.0;
            steady_mbps += steady_bytes as f64 * 0.008 / steady_ms.max(0.001);
            steady_min_duration_ms = steady_min_duration_ms.min(steady_ms);
        }
        Self {
            startup_mbps: startup_observed.then_some(startup_mbps),
            steady_mbps: (complete && steady_min_duration_ms >= MIN_STEADY_MS)
                .then_some(steady_mbps),
            steady_min_duration_ms: steady_min_duration_ms
                .is_finite()
                .then_some(steady_min_duration_ms),
            termination,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RateSample, Transfer};

    #[test]
    fn steady_rate_uses_complete_windows_past_the_first_second() {
        let sample = |elapsed_ms, duration_ms, bytes| RateSample {
            elapsed_ms,
            duration_ms,
            bytes,
            mbps: 0.0,
        };
        let phase = BandwidthReport {
            direction: "download".into(),
            streams: 1,
            transfer: Transfer::default(),
            stream_transfers: vec![Transfer {
                samples: vec![
                    sample(750.0, 750.0, 750_000),
                    sample(1250.0, 500.0, 4_500_000),
                    sample(1750.0, 500.0, 1_000_000),
                    sample(2250.0, 500.0, 1_000_000),
                ],
                ..Transfer::default()
            }],
            loaded_latency: Latency::default(),
            p95_increase_ms: None,
            errors: Vec::new(),
            elapsed_ms: 2250,
            tcp_profile: None,
        };
        let profile = TcpProfile::from_phase(&phase);
        assert_eq!(profile.startup_mbps, Some(8.0));
        assert_eq!(profile.steady_mbps, Some(16.0));
        assert_eq!(profile.steady_min_duration_ms, Some(1000.0));
        assert!(matches!(profile.termination, TcpTermination::Duration));
    }
}
