use crate::{
    Latency, PathDirection, PathMtuReport, PathMtuSample, RouteHop, RouteReport, RouteSample,
};
use std::{collections::BTreeMap, net::IpAddr, time::Duration};
use tokio::time::Instant;

fn route_report(direction: PathDirection, target: Option<IpAddr>, rounds: u8) -> RouteReport {
    RouteReport {
        direction,
        target,
        protocol: "icmp".into(),
        rounds,
        stop_reasons: Vec::new(),
        hops: Vec::new(),
        error: None,
    }
}

pub(crate) fn route_unavailable(
    direction: PathDirection,
    target: Option<IpAddr>,
    rounds: u8,
    error: impl ToString,
) -> RouteReport {
    RouteReport {
        error: Some(error.to_string()),
        ..route_report(direction, target, rounds)
    }
}

pub(crate) async fn trace(target: IpAddr, direction: PathDirection, rounds: u8) -> RouteReport {
    let mut report = route_report(direction, Some(target), rounds);
    let mut hops = BTreeMap::new();
    let deadline = Instant::now() + Duration::from_secs(45);
    for round in 1..=rounds {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let budget = if round == 1 && rounds > 1 {
            remaining.min(Duration::from_secs(18))
        } else {
            remaining / u32::from(rounds - round + 1)
        };
        let options = traceroute::Options {
            probes_per_hop: if rounds == 1 { 3 } else { 1 },
            timeout: Duration::from_millis(500),
            interval: Duration::from_millis(50),
            budget,
            ..Default::default()
        };
        let mut sweep = BTreeMap::new();
        let result = traceroute::trace(target, options, |hop| {
            sweep.insert(hop.ttl, hop.clone());
        })
        .await;
        for (ttl, hop) in sweep {
            let summary = hops.entry(ttl).or_insert_with(|| RouteHop {
                ttl,
                reached: false,
                latency: Latency::default(),
                samples: Vec::new(),
            });
            summary.reached |= hop.reached;
            summary
                .samples
                .extend(hop.probes.into_iter().map(|probe| RouteSample {
                    round,
                    address: probe.address,
                    rtt_ms: probe.rtt.map(|rtt| rtt.as_secs_f64() * 1000.0),
                    status: format!("{:?}", probe.status),
                }));
        }
        match result {
            Ok(sweep) => report.stop_reasons.push(format!("{:?}", sweep.reason)),
            Err(error) => {
                report.error = Some(error.to_string());
                break;
            }
        }
    }
    report.hops = hops
        .into_values()
        .map(|mut hop| {
            hop.latency =
                Latency::from_samples(hop.samples.iter().map(|sample| sample.rtt_ms).collect());
            hop
        })
        .collect();
    report
}

pub(crate) fn mtu_unavailable(
    direction: PathDirection,
    target: Option<IpAddr>,
    error: impl ToString,
) -> PathMtuReport {
    PathMtuReport {
        direction,
        target,
        mtu: None,
        reported_mtu: None,
        limiting_router: None,
        reason: None,
        probes: Vec::new(),
        error: Some(error.to_string()),
    }
}

pub(crate) async fn path_mtu(target: IpAddr, direction: PathDirection) -> PathMtuReport {
    let options = traceroute::PathMtuOptions {
        budget: Duration::from_secs(25),
        timeout: Duration::from_millis(500),
        ..Default::default()
    };
    let mut probes = Vec::new();
    let result = traceroute::path_mtu(target, options, |event| {
        if let traceroute::PathMtuEvent::Result(probe) = event {
            probes.push(PathMtuSample {
                mtu: probe.mtu,
                attempts: probe.attempts,
                status: format!("{:?}", probe.status),
            });
        }
    })
    .await;
    match result {
        Ok(result) => PathMtuReport {
            direction,
            target: Some(target),
            mtu: result.mtu,
            reported_mtu: result.reported_mtu,
            limiting_router: result.limiting_router,
            reason: Some(format!("{:?}", result.reason)),
            probes,
            error: None,
        },
        Err(error) => PathMtuReport {
            probes,
            ..mtu_unavailable(direction, Some(target), error)
        },
    }
}
