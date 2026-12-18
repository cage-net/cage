//! Shared-bottleneck competition diagnostics: `cargo test -p taut --release coexistence:: -- --ignored --nocapture`

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, QuicheBbr, QuicheBbrConfig};
use rand::SeedableRng;

use crate::simulation::Path;
use crate::{Knobs, Mode, Recovery, Taut, TautConfig};

/// Records Taut's internal state per ACK event.
#[derive(Debug, Clone, Default)]
pub(crate) struct Stats {
    pub(crate) events: u64,
    pub(crate) conservation_entries: u64,
    pub(crate) recovery_events: u64,
    pub(crate) window_limited_events: u64,
    pub(crate) policer_events: u64,
    pub(crate) probe_rtt_events: u64,
    bandwidth: f64,
    window: f64,
    recovery_window: f64,
    in_flight: f64,
}

impl Stats {
    fn mean(&self, value: f64) -> f64 {
        value / self.events.max(1) as f64
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Traced {
    pub(crate) inner: Taut,
    pub(crate) stats: Stats,
    measure_from: Option<Instant>,
    start: Option<Instant>,
}

impl Traced {
    pub(crate) fn new(inner: Taut) -> Self {
        Self {
            inner,
            stats: Stats::default(),
            measure_from: None,
            start: None,
        }
    }
}

impl Controller for Traced {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        let start = *self.start.get_or_insert(now);
        self.measure_from
            .get_or_insert(start + Duration::from_secs(60));
        self.inner.on_sent(now, bytes, last)
    }
    fn on_packet_sent(&mut self, now: Instant, number: u64, bytes: u64, prior: u64) {
        self.inner.on_packet_sent(now, number, bytes, prior)
    }
    fn on_packet_acked(&mut self, now: Instant, number: u64, bytes: u64, sent: Instant) {
        self.inner.on_packet_acked(now, number, bytes, sent)
    }
    fn on_packet_lost(&mut self, now: Instant, number: u64, bytes: u64) {
        self.inner.on_packet_lost(now, number, bytes)
    }
    fn on_ack_event_end(&mut self, now: Instant, in_flight: u64, least: u64) {
        let before = self.inner.recovery;
        self.inner.on_ack_event_end(now, in_flight, least);
        if self.measure_from.is_none_or(|from| now < from) {
            return;
        }
        let s = &mut self.stats;
        let inner = &self.inner;
        s.events += 1;
        s.conservation_entries +=
            u64::from(before == Recovery::Idle && inner.recovery != Recovery::Idle);
        s.recovery_events += u64::from(inner.in_recovery());
        s.window_limited_events += u64::from(in_flight + 1200 > inner.window());
        s.policer_events += u64::from(inner.policer.bandwidth().is_some());
        s.probe_rtt_events += u64::from(inner.mode == Mode::ProbeRtt);
        s.bandwidth += inner.bandwidth() as f64;
        s.window += inner.window() as f64;
        s.recovery_window += if inner.in_recovery() {
            inner.recovery_window.min(inner.cwnd) as f64
        } else {
            inner.cwnd as f64
        };
        s.in_flight += in_flight as f64;
    }
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app: bool, rtt: &RttEstimator) {
        self.inner.on_ack(now, sent, bytes, app, rtt)
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        self.inner.on_congestion_event(now, sent, persistent, lost)
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.inner.on_mtu_update(mtu)
    }
    fn window(&self) -> u64 {
        self.inner.window()
    }
    fn pacing_rate(&self) -> Option<u64> {
        self.inner.pacing_rate()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

pub(crate) fn taut(seed: u64, knobs: Knobs) -> Taut {
    let mut sender = Taut::new(Arc::new(TautConfig::default()), 1200);
    sender.rng = rand_pcg::Pcg32::seed_from_u64(seed);
    sender.knobs = knobs;
    sender.policer.legacy_downgrade = knobs.legacy_downgrade;
    sender.policer.legacy_backoff = knobs.legacy_backoff;
    sender.policer.legacy_sampling = knobs.legacy_sampling;
    sender.enter_startup_mode();
    sender
}

fn quiche() -> QuicheBbr {
    QuicheBbr::new(Arc::new(QuicheBbrConfig::default()), 1200)
}

fn variants() -> Vec<(&'static str, Knobs)> {
    let base = Knobs::default();
    vec![
        ("current", base),
        (
            "round-loss",
            Knobs {
                round_loss_recovery: true,
                ..base
            },
        ),
        (
            "legacy",
            Knobs {
                round_loss_recovery: true,
                legacy_startup: true,
                legacy_downgrade: true,
                legacy_backoff: true,
                legacy_sampling: true,
                ..base
            },
        ),
        (
            "no-recovery",
            Knobs {
                no_recovery: true,
                ..base
            },
        ),
        (
            "no-policer",
            Knobs {
                no_policer: true,
                ..base
            },
        ),
    ]
}

fn report(
    label: &str,
    path: Path,
    seeds: u64,
    build: &dyn Fn(u64) -> (Traced, Box<dyn Controller>),
) {
    let mut sum = [0.0; 14];
    for seed in 0..seeds {
        let (mut ours, mut peer) = build(seed);
        let out = Path { seed, ..path }
            .run_shared(&mut [&mut ours, &mut *peer], Duration::from_secs(120));
        let s = &ours.stats;
        let e = s.events.max(1) as f64;
        for (total, value) in sum.iter_mut().zip([
            out.flows[0].utilization,
            out.flows[1].utilization,
            out.fairness,
            out.flows[0].loss,
            out.flows[1].loss,
            s.conservation_entries as f64,
            s.recovery_events as f64 / e,
            s.window_limited_events as f64 / e,
            s.policer_events as f64 / e,
            s.probe_rtt_events as f64 / e,
            s.mean(s.bandwidth) * 8e-6,
            s.mean(s.window) / 1200.0,
            s.mean(s.in_flight) / 1200.0,
            s.mean(s.recovery_window) / 1200.0,
        ]) {
            *total += value / seeds as f64;
        }
    }
    println!(
        "{label:40} share {:.3}/{:.3} Jain {:.3} loss {:.3}/{:.3} | entries {:.0} recov {:.2} wlim {:.2} policer {:.2} probertt {:.2} bw {:.1}M win {:.0} inflight {:.0} cwnd {:.0}",
        sum[0],
        sum[1],
        sum[2],
        sum[3],
        sum[4],
        sum[5],
        sum[6],
        sum[7],
        sum[8],
        sum[9],
        sum[10],
        sum[11],
        sum[12],
        sum[13]
    );
}

#[test]
#[ignore]
fn diagnose() {
    let seeds = std::env::var("SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);
    for queue in [125_000, 1_250_000] {
        let path = Path {
            queue,
            ..Path::default()
        };
        for (name, knobs) in variants() {
            report(
                &format!("q{queue} {name} vs quiche"),
                path,
                seeds,
                &|seed| (Traced::new(taut(seed, knobs)), Box::new(quiche())),
            );
            report(&format!("q{queue} {name} vs self"), path, seeds, &|seed| {
                (
                    Traced::new(taut(seed, knobs)),
                    Box::new(taut(seed + 100, knobs)),
                )
            });
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Peer {
    Taut(Knobs),
    Quiche,
    Cubic,
}

impl Peer {
    pub(crate) fn build(self, seed: u64) -> Box<dyn Controller> {
        match self {
            Peer::Taut(knobs) => Box::new(Traced::new(taut(seed, knobs))),
            Peer::Quiche => Box::new(quiche()),
            Peer::Cubic => Box::new(quinn_proto::congestion::Cubic::new(
                Arc::new(quinn_proto::congestion::CubicConfig::default()),
                Instant::now(),
                1200,
            )),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Summary {
    pub(crate) shares: Vec<Vec<f64>>,
    pub(crate) losses: Vec<Vec<f64>>,
    pub(crate) queues: Vec<Vec<f64>>,
    pub(crate) jain: Vec<f64>,
    pub(crate) total: Vec<f64>,
    pub(crate) entries: Vec<f64>,
    /// Per-flow bandwidth share over the first N seconds, averaged across seeds per second.
    pub(crate) timeline: Vec<Vec<f64>>,
}

fn mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len().max(1) as f64
}

impl Summary {
    pub(crate) fn line(&self) -> String {
        let shares = self
            .shares
            .iter()
            .map(|s| format!("{:.3}", mean(s)))
            .collect::<Vec<_>>()
            .join("/");
        let losses = self
            .losses
            .iter()
            .map(|s| format!("{:.3}", mean(s)))
            .collect::<Vec<_>>()
            .join("/");
        let queues = self
            .queues
            .iter()
            .map(|s| format!("{:.1}", mean(s)))
            .collect::<Vec<_>>()
            .join("/");
        let first = &self.shares[0];
        let min = first.iter().cloned().fold(f64::MAX, f64::min);
        let max = first.iter().cloned().fold(0.0, f64::max);
        format!(
            "share {shares} (first {min:.2}..{max:.2}) total {:.3} Jain {:.3} loss {losses} queue {queues}ms entries {:.0}",
            mean(&self.total),
            mean(&self.jain),
            mean(&self.entries)
        )
    }
}

/// Runs all seeds in parallel and returns a per-flow summary.
pub(crate) fn run(path: Path, secs: u64, peers: &[Peer], seeds: u64) -> Summary {
    let results = std::thread::scope(|scope| {
        let handles = (0..seeds)
            .map(|seed| {
                scope.spawn(move || {
                    let mut controllers = peers
                        .iter()
                        .enumerate()
                        .map(|(i, p)| p.build(seed * 16 + i as u64))
                        .collect::<Vec<_>>();
                    let mut refs = controllers
                        .iter_mut()
                        .map(|c| &mut **c as &mut dyn Controller)
                        .collect::<Vec<_>>();
                    let out =
                        Path { seed, ..path }.run_shared(&mut refs, Duration::from_secs(secs));
                    let entries = controllers
                        .into_iter()
                        .next()
                        .and_then(|c| c.into_any().downcast::<Traced>().ok())
                        .map_or(0.0, |t| t.stats.conservation_entries as f64);
                    (out, entries)
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let n = peers.len();
    let mut summary = Summary {
        shares: vec![Vec::new(); n],
        losses: vec![Vec::new(); n],
        queues: vec![Vec::new(); n],
        timeline: vec![vec![0.0; secs as usize]; n],
        ..Summary::default()
    };
    for (out, entries) in &results {
        for (i, flow) in out.flows.iter().enumerate() {
            summary.shares[i].push(flow.utilization);
            summary.losses[i].push(flow.loss);
            summary.queues[i].push(flow.mean_queue.as_secs_f64() * 1000.0);
            for (second, interval) in flow.per_second.iter().enumerate() {
                summary.timeline[i][second] += interval.utilization() / seeds as f64;
            }
        }
        summary.jain.push(out.fairness);
        summary.total.push(out.utilization);
        summary.entries.push(*entries);
    }
    summary
}

fn seeds() -> u64 {
    std::env::var("SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8)
}

const SHALLOW: Path = Path {
    queue: 125_000,
    ..crate::simulation::DEFAULT_PATH
};

/// Share evolution over time and the effect of staggered flow starts.
#[test]
#[ignore]
fn timeline_and_stagger() {
    let current = Peer::Taut(Knobs::default());
    for (label, peers) in [
        ("taut/quiche", [current, Peer::Quiche]),
        ("quiche/taut", [Peer::Quiche, current]),
        ("quiche/quiche", [Peer::Quiche, Peer::Quiche]),
        ("taut/taut", [current, current]),
    ] {
        for stagger in [0, 5, 20] {
            let path = Path {
                stagger: Duration::from_secs(stagger),
                ..SHALLOW
            };
            let s = run(path, 120, &peers, seeds());
            println!("{label} stagger {stagger}s: {}", s.line());
            if stagger == 0 {
                let at = [1usize, 2, 3, 5, 8, 12, 20, 30, 45, 60, 90, 119];
                let row = |i: usize| {
                    at.iter()
                        .map(|&t| format!("{:.2}", s.timeline[i][t]))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                println!("  t={at:?}\n  first  {}\n  second {}", row(0), row(1));
            }
        }
    }
}

/// Effect of simulator time discretization and arrival-time jitter.
#[test]
#[ignore]
fn discretization() {
    let current = Peer::Taut(Knobs::default());
    for (step, arrival) in [(100, 0), (20, 0), (100, 1000), (100, 5000), (20, 1000)] {
        let path = Path {
            step: Duration::from_micros(step),
            arrival_jitter: Duration::from_micros(arrival),
            ..SHALLOW
        };
        for (label, peers) in [
            ("taut/quiche", [current, Peer::Quiche]),
            ("quiche/quiche", [Peer::Quiche, Peer::Quiche]),
            ("taut/taut", [current, current]),
        ] {
            let s = run(path, 120, &peers, seeds());
            println!("step {step}us arrival {arrival}us {label}: {}", s.line());
        }
    }
}

fn parse_peer(name: &str) -> Peer {
    let mut knobs = Knobs::default();
    match name {
        "quiche" => return Peer::Quiche,
        "cubic" => return Peer::Cubic,
        _ => {}
    }
    let mut parts = name.split(':');
    assert_eq!(parts.next(), Some("taut"), "{name}");
    for knob in parts {
        match knob {
            "round-loss" => knobs.round_loss_recovery = true,
            "legacy-startup" => knobs.legacy_startup = true,
            "q-exit" => knobs.quiche_startup_exit = true,
            "no-rec" => knobs.no_recovery = true,
            "no-pol" => knobs.no_policer = true,
            "no-capacity" => knobs.no_capacity_response = true,
            "legacy-down" => knobs.legacy_downgrade = true,
            "legacy-backoff" => knobs.legacy_backoff = true,
            "legacy-sampling" => knobs.legacy_sampling = true,
            "legacy" => {
                knobs.round_loss_recovery = true;
                knobs.legacy_startup = true;
                knobs.legacy_downgrade = true;
                knobs.legacy_backoff = true;
                knobs.legacy_sampling = true;
            }
            other => panic!("unknown knob {other}"),
        }
    }
    Peer::Taut(knobs)
}

fn list(name: &str, default: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_owned())
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// Environment-driven sweep. PAIRS is whitespace-separated; each group lists comma-separated flows.
#[test]
#[ignore]
fn matrix() {
    let secs: u64 = list("SECS", "120")[0].parse().unwrap();
    for rate in list("RATES", "100") {
        for rtt in list("RTTS", "190") {
            for queue in list("QUEUES", "10") {
                for arrival in list("ARRIVAL", "0") {
                    for stagger in list("STAGGER", "0") {
                        for loss in list("LOSS", "0") {
                            for policer in list("POLICER", "none") {
                                let policer_spec = (policer != "none").then(|| {
                                    let (rate, bucket) = policer.split_once('/').unwrap();
                                    (
                                        rate.parse::<u64>().unwrap() * 125_000,
                                        bucket.parse::<u64>().unwrap() * 1000,
                                    )
                                });
                                let rate_bytes = rate.parse::<u64>().unwrap() * 125_000;
                                let path = Path {
                                    rate: rate_bytes,
                                    one_way: Duration::from_micros(
                                        rtt.parse::<u64>().unwrap() * 500,
                                    ),
                                    // Queue size is specified in milliseconds
                                    queue: (rate_bytes as f64 * queue.parse::<f64>().unwrap()
                                        / 1000.0) as u64,
                                    arrival_jitter: Duration::from_micros(arrival.parse().unwrap()),
                                    stagger: Duration::from_secs(stagger.parse().unwrap()),
                                    loss: loss.parse().unwrap(),
                                    policer: policer_spec,
                                    burst_pacing: std::env::var("BURST")
                                        .is_ok_and(|v| !v.is_empty()),
                                    delayed_ack: std::env::var("DELACK")
                                        .is_ok_and(|v| !v.is_empty()),
                                    rtt_skew: Duration::from_millis(
                                        std::env::var("SKEW")
                                            .ok()
                                            .and_then(|v| v.parse().ok())
                                            .unwrap_or(0),
                                    ),
                                    ..Path::default()
                                };
                                for pair in list("PAIRS", "taut,quiche") {
                                    let peers = pair.split(',').map(parse_peer).collect::<Vec<_>>();
                                    let s = run(path, secs, &peers, seeds());
                                    println!(
                                        "rate {rate}M rtt {rtt}ms queue {queue}ms arrival {arrival}us stagger {stagger}s loss {loss} policer {policer} burst {} delack {} skew {}ms {pair}: {}",
                                        path.burst_pacing,
                                        path.delayed_ack,
                                        path.rtt_skew.as_millis(),
                                        s.line()
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Policer detection triggers and rate-adjustment paths in a shared shallow queue.
#[test]
#[ignore]
fn policer_paths() {
    for arrival in [0, 1000] {
        for peer in ["quiche", "taut", "cubic"] {
            let path = Path {
                arrival_jitter: Duration::from_micros(arrival),
                ..SHALLOW
            };
            let mut sum = [0.0f64; 14];
            let n = seeds();
            for seed in 0..n {
                let mut ours = Traced::new(taut(seed, Knobs::default()));
                let mut other = parse_peer(peer).build(seed + 100);
                let out = Path { seed, ..path }
                    .run_shared(&mut [&mut ours, &mut *other], Duration::from_secs(120));
                let d = &ours.inner.policer.diagnostics;
                for (total, value) in sum.iter_mut().zip([
                    out.flows[0].utilization,
                    out.flows[1].utilization,
                    ours.inner.policer.activations as f64,
                    d.trials as f64,
                    d.trial_confirms as f64,
                    d.verify_passes as f64,
                    d.verify_failures as f64,
                    d.resumes as f64,
                    d.downgrades as f64,
                    d.raises as f64,
                    d.collapses as f64,
                    d.expiries as f64,
                    d.persistent_losses as f64,
                    ours.stats.policer_events as f64 / ours.stats.events.max(1) as f64,
                ]) {
                    *total += value / n as f64;
                }
            }
            println!(
                "arrival {arrival}us vs {peer:6}: share {:.3}/{:.3} activations {:.1} trials {:.1} trial-ok {:.1} verify ok/fail {:.1}/{:.1} resumes {:.1} down {:.1} up {:.1} collapse {:.1} expiry {:.1} persistent {:.1} active-frac {:.2}",
                sum[0],
                sum[1],
                sum[2],
                sum[3],
                sum[4],
                sum[5],
                sum[6],
                sum[7],
                sum[8],
                sum[9],
                sum[10],
                sum[11],
                sum[12],
                sum[13]
            );
        }
    }
}

/// Single-flow comparison across variants; VARIANTS is whitespace-separated.
#[test]
#[ignore]
fn single_flow() {
    let mut cases = crate::comparison::cases();
    let base = Path::default();
    for (name, policer, loss) in [
        ("policer 30M/64K +3%", (3_750_000, 65_536), 0.03),
        ("policer 50M/1M +3%", (6_250_000, 1_000_000), 0.03),
        ("policer 50M/64K +5%", (6_250_000, 65_536), 0.05),
        ("policer 10M/16K", (1_250_000, 16_000), 0.0),
        ("policer 80M/256K", (10_000_000, 256_000), 0.0),
    ] {
        cases.push((
            name,
            Path {
                policer: Some(policer),
                loss,
                ..base
            },
        ));
    }
    for (name, rtt, jitter) in [
        ("policer 50M/64K rtt 40ms", 20, 0),
        ("policer 50M/64K jitter 20ms", 95, 20),
    ] {
        cases.push((
            name,
            Path {
                policer: Some((6_250_000, 65_536)),
                one_way: Duration::from_millis(rtt),
                jitter: Duration::from_millis(jitter),
                ..base
            },
        ));
    }
    let variants = list("VARIANTS", "taut:legacy-down taut");
    let seeds = std::env::var("SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16u64);
    for (name, path) in cases {
        for secs in [10u64, 40] {
            let mut line = format!("{name:28} {secs:>3}s");
            for variant in &variants {
                let peer = parse_peer(variant);
                let results = std::thread::scope(|scope| {
                    (0..seeds)
                        .map(|seed| {
                            scope.spawn(move || {
                                let mut c = peer.build(seed);
                                let o =
                                    Path { seed, ..path }.run(&mut *c, Duration::from_secs(secs));
                                (
                                    o.utilization,
                                    o.loss,
                                    o.startup_dropped as f64,
                                    o.mean_rtt.as_secs_f64() * 1000.0,
                                )
                            })
                        })
                        .collect::<Vec<_>>()
                        .into_iter()
                        .map(|h| h.join().unwrap())
                        .collect::<Vec<_>>()
                });
                let n = results.len() as f64;
                let (u, l, d, r) = results.iter().fold((0.0, 0.0, 0.0, 0.0), |a, x| {
                    (a.0 + x.0 / n, a.1 + x.1 / n, a.2 + x.2 / n, a.3 + x.3 / n)
                });
                line += &format!(
                    " | {variant}: util {u:.3} loss {l:.4} startup {:.0}K rtt {r:.0}ms",
                    d / 1000.0
                );
            }
            println!("{line}");
        }
    }
}
