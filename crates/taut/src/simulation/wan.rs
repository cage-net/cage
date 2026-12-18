//! WAN scenario matrix. Run with `cargo test --release -p taut --lib
//! simulation::wan::matrix -- --exact --ignored --nocapture`. WAN_SEEDS defaults to 3.
//! The low-rate datagram observations parameterize hypotheses about bulk data and ACKs.
//! Only RTT was measured, so each simulated direction gets half the propagation delay.
//! Capacity and FIFO (20 Mbit/s and 50 ms, or 100 Mbit/s and 10 ms), token buckets
//! and finite outages are synthetic. The IW10 control aligns all initial windows to 10 packets.
//!
//! Receiver goodput counts newly received fixed-size packets. There are no stream offsets,
//! retransmitted frames, ACK range limits, handshakes, kernel scheduling or ACK bandwidth
//! contention. The return path preserves order. Controller callbacks can group ACKs within
//! one 100 µs tick. Real QUIC application throughput and recovery can differ.

use super::*;
use crate::{Taut, TautConfig};
use quinn_proto::congestion::{
    Cubic, CubicConfig, QuicheBbr, QuicheBbr2, QuicheBbr2Config, QuicheBbrConfig,
};
use std::sync::Arc;

const SECONDS: usize = 30;
const ALGOS: [&str; 4] = ["taut", "bbr_quiche", "bbr2", "cubic"];

fn controller(name: &str, seed: u64, iw10: bool) -> Box<dyn Controller> {
    let mut taut = TautConfig::default();
    let mut bbr = QuicheBbrConfig::default();
    let mut bbr2 = QuicheBbr2Config::default();
    let mut cubic = CubicConfig::default();
    if iw10 {
        taut.initial_window(10 * MTU);
        bbr.initial_window(10 * MTU);
        bbr2.initial_window(10 * MTU);
        cubic.initial_window(10 * MTU);
    }
    match name {
        "taut" => {
            let mut c = Taut::new(Arc::new(taut), MTU as u16);
            c.rng = Pcg32::seed_from_u64(seed);
            Box::new(c)
        }
        // This real controller seeds its private gain-cycle RNG from system entropy.
        "bbr_quiche" => Box::new(QuicheBbr::new(Arc::new(bbr), MTU as u16)),
        "bbr2" => Box::new(QuicheBbr2::new(Arc::new(bbr2), MTU as u16)),
        "cubic" => Box::new(Cubic::new(Arc::new(cubic), Instant::now(), MTU as u16)),
        _ => unreachable!(),
    }
}

fn path(rtt_ms: u64, data: f64, ack: f64) -> Path {
    Path {
        rate: 2_500_000,
        queue: 125_000,
        one_way: Duration::from_micros(rtt_ms * 500),
        delayed_ack: true,
        burst_pacing: true,
        wan: Some(Wan {
            data: WireLoss {
                probability: data,
                ..WireLoss::default()
            },
            ack: WireLoss {
                probability: ack,
                ..WireLoss::default()
            },
        }),
        ..Path::default()
    }
}

fn report(label: &str, path: Path, algos: &[&str], iw10: bool) {
    let mut controllers = algos
        .iter()
        .enumerate()
        .map(|(i, name)| controller(name, path.seed * 16 + i as u64, iw10))
        .collect::<Vec<_>>();
    let mut peers = controllers
        .iter_mut()
        .map(|c| &mut **c as &mut dyn Controller)
        .collect::<Vec<_>>();
    let out = path.run_shared(&mut peers, Duration::from_secs(SECONDS as u64));
    let mut total = Interval::default();
    let mut rates = Vec::new();
    for flow in out.flows {
        let mut steady = Interval::default();
        for second in &flow.per_second[SECONDS / 2..] {
            steady.add(second);
        }
        rates.push(steady.received as f64 * 8e-6 / (SECONDS / 2) as f64);
        total.add(&steady);
    }
    let sum = rates.iter().sum::<f64>();
    let squares = rates.iter().map(|x| x * x).sum::<f64>();
    let fairness = if squares == 0. {
        0.
    } else {
        sum * sum / (rates.len() as f64 * squares)
    };
    let wan = path.wan.unwrap();
    println!(
        "WAN,{label},{},{},{},{},{},{:.6},{:.6},{:.5},{:.5},{:.5},{},{},{},{},{},{},{},{}",
        (path.one_way * 2).as_millis(),
        path.rate / 125_000,
        if iw10 { "iw10" } else { "default" },
        path.seed,
        algos.join("+"),
        wan.data.probability,
        wan.ack.probability,
        rates[0],
        rates.get(1).copied().unwrap_or(0.),
        fairness,
        total.sent,
        total.drops.random,
        total.drops.queue,
        total.drops.policer,
        total.ack_sent,
        total.ack_lost,
        total.loss_only_events,
        total.probes,
    );
}

#[test]
#[ignore = "WAN congestion-controller comparison"]
fn matrix() {
    let seeds: u64 =
        std::env::var("WAN_SEEDS").map_or(3, |s| s.parse().expect("WAN_SEEDS must be an integer"));
    assert!(seeds > 0);
    println!(
        "WAN,scenario,rtt_ms,rate_mbps,iw,seed,controllers,data_p,ack_p,rx1_mbps,rx2_mbps,jain,sent_bytes,random_bytes,queue_bytes,policer_bytes,ack_sent,ack_lost,loss_only_events,pto_probes"
    );
    for rtt in [171, 202] {
        let down = path(rtt, 24. / 196., 4. / 200.);
        let up = path(rtt, 4. / 200., 24. / 196.);
        let mut cases = vec![
            ("clean", path(rtt, 0., 0.)),
            ("up-A", path(rtt, 0., 12. / 100.)),
            ("down-A", path(rtt, 12. / 100., 0.)),
            ("up-B", up),
            ("down-B", down),
            (
                "policed-down-B",
                Path {
                    policer: Some((1_250_000, 32_768)),
                    ..down
                },
            ),
        ];
        // Four misses on 200 ms-spaced probes do not determine an outage duration.
        // Sweep finite outages on the direction where the larger loss rate was observed.
        for (label, millis, mut path, reverse) in [
            ("data-stall-200ms", 200, down, false),
            ("data-stall-800ms", 800, down, false),
            ("ack-stall-200ms", 200, up, true),
            ("ack-stall-800ms", 800, up, true),
        ] {
            let wan = path.wan.as_mut().unwrap();
            let side = if reverse { &mut wan.ack } else { &mut wan.data };
            side.blackout = Some((Duration::from_secs(20), Duration::from_millis(millis)));
            cases.push((label, path));
        }
        for (label, path) in cases {
            for seed in 0..seeds {
                let path = Path { seed, ..path };
                for algo in ALGOS {
                    report(label, path, &[algo], false);
                    if matches!(label, "clean" | "up-B" | "down-B") {
                        // The same 125 KB FIFO corresponds to 10 ms at the higher rate.
                        report(
                            label,
                            Path {
                                rate: 12_500_000,
                                ..path
                            },
                            &[algo],
                            false,
                        );
                        report(label, path, &[algo], true);
                    }
                    if rtt == 202 && matches!(label, "clean" | "up-B" | "down-B" | "policed-down-B")
                    {
                        report(label, path, &["taut", algo], false);
                    }
                }
            }
        }
    }
}
