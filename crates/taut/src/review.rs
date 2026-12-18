//! Targeted review experiments. All switches are test-only; production defaults are unchanged.

use crate::{Taut, TautConfig, simulation::Path};
use quinn_proto::congestion::{Controller, Cubic, CubicConfig, QuicheBbr, QuicheBbrConfig};
use rand::SeedableRng;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

fn taut(seed: u64) -> Taut {
    let mut sender = Taut::new(Arc::new(TautConfig::default()), 1200);
    sender.rng = rand_pcg::Pcg32::seed_from_u64(seed);
    sender
}
fn quiche() -> QuicheBbr {
    QuicheBbr::new(Arc::new(QuicheBbrConfig::default()), 1200)
}
fn cubic(equal_window: bool) -> Cubic {
    let mut config = CubicConfig::default();
    if equal_window {
        config.initial_window(200 * 1200);
    }
    Cubic::new(Arc::new(config), Instant::now(), 1200)
}

#[test]
#[ignore]
fn policer_jitter() {
    for rtt in [20, 190] {
        for jitter in [20, 50] {
            for bucket in [65_536, 1_000_000] {
                let mut sum = [0.0; 7];
                for seed in 0..8 {
                    let path = Path {
                        seed,
                        one_way: Duration::from_millis(rtt / 2),
                        jitter: Duration::from_millis(jitter),
                        policer: Some((6_250_000, bucket)),
                        ..Path::default()
                    };
                    let mut sender = taut(seed);
                    sender.legacy_queue_check =
                        std::env::var_os("CAGE_LEGACY_QUEUE_CHECK").is_some();
                    let out = path.run(&mut sender, Duration::from_secs(60));
                    let diag = &sender.policer.diagnostics;
                    for (total, value) in sum.iter_mut().zip([
                        out.utilization,
                        out.loss,
                        sender.policer.activations as f64,
                        diag.active_queue_resets as f64,
                        diag.queue_resets as f64,
                        diag.trials as f64,
                        diag.trial_duration(out.finished_at).as_secs_f64(),
                    ]) {
                        *total += value / 8.0;
                    }
                }
                println!(
                    "policer RTT {rtt}ms jitter {jitter}ms bucket {bucket}: util {:.4} loss {:.4} activations {:.1} active-resets {:.1} limited-resets {:.1} trials {:.1} trial-seconds {:.2}",
                    sum[0], sum[1], sum[2], sum[3], sum[4], sum[5], sum[6]
                );
            }
        }
    }
}

#[test]
#[ignore]
fn trial_cost() {
    for loss in [0.03, 0.05, 0.1] {
        for disabled in [false, true] {
            let mut sum = [0.0; 5];
            for seed in 0..16 {
                let mut sender = taut(seed);
                sender.policer.disable_trials = disabled;
                let out = Path {
                    seed,
                    loss,
                    ..Path::default()
                }
                .run(&mut sender, Duration::from_secs(60));
                let diag = &sender.policer.diagnostics;
                for (total, value) in sum.iter_mut().zip([
                    out.utilization,
                    out.loss,
                    diag.trials as f64,
                    diag.trial_duration(out.finished_at).as_secs_f64(),
                    diag.trial_rounds as f64,
                ]) {
                    *total += value / 16.0;
                }
            }
            println!(
                "random {loss} trials {}: util {:.5} loss {:.5} trials {:.2} seconds {:.3} rounds {:.2}",
                !disabled, sum[0], sum[1], sum[2], sum[3], sum[4]
            );
        }
    }
}

#[test]
#[ignore]
fn shared_bottleneck() {
    for queue in [125_000, 1_250_000] {
        for peer in [
            "taut",
            "quiche",
            "cubic",
            "quiche-cubic",
            "quiche-quiche",
            "cubic-equal",
            "quiche-cubic-equal",
        ] {
            // Compare against the previous rule that entered recovery based on per-round loss ratio
            for round_loss in [false, true] {
                if round_loss && peer.starts_with("quiche-") {
                    continue;
                }
                let mut sum = [0.0; 10];
                for seed in 0..8 {
                    let mut first: Box<dyn Controller> = if peer.starts_with("quiche-") {
                        Box::new(quiche())
                    } else {
                        let mut sender = taut(seed);
                        sender.knobs.round_loss_recovery = round_loss;
                        Box::new(sender)
                    };
                    let mut second: Box<dyn Controller> = match peer {
                        "taut" => {
                            let mut sender = taut(seed + 1);
                            sender.knobs.round_loss_recovery = round_loss;
                            Box::new(sender)
                        }
                        "quiche" | "quiche-quiche" => Box::new(quiche()),
                        _ => Box::new(cubic(peer.ends_with("equal"))),
                    };
                    let path = Path {
                        seed,
                        queue,
                        ..Path::default()
                    };
                    let out =
                        path.run_shared(&mut [&mut *first, &mut *second], Duration::from_secs(120));
                    for (total, value) in sum.iter_mut().zip([
                        out.flows[0].utilization,
                        out.flows[1].utilization,
                        out.utilization,
                        out.fairness,
                        out.flows[0].loss,
                        out.flows[1].loss,
                        out.flows[0].mean_queue.as_secs_f64() * 1000.0,
                        out.flows[1].mean_queue.as_secs_f64() * 1000.0,
                        out.flows[0].per_second[60..]
                            .iter()
                            .map(|i| i.delivered)
                            .sum::<u64>() as f64
                            / 1_000_000.0,
                        out.flows[1].per_second[60..]
                            .iter()
                            .map(|i| i.delivered)
                            .sum::<u64>() as f64
                            / 1_000_000.0,
                    ]) {
                        *total += value / 8.0;
                    }
                }
                println!(
                    "shared queue {queue} peer {peer:18} round-loss {round_loss}: first {:.4} second {:.4} total {:.4} Jain {:.4} loss {:.4}/{:.4} queue {:.2}/{:.2}ms delivered {:.2}/{:.2}MB",
                    sum[0], sum[1], sum[2], sum[3], sum[4], sum[5], sum[6], sum[7], sum[8], sum[9]
                );
            }
        }
    }
}

#[test]
#[ignore]
fn capacity_transient() {
    for name in ["before", "taut", "quiche"] {
        let mut controller: Box<dyn Controller> = if name != "quiche" {
            let mut sender = taut(7);
            sender.knobs.no_capacity_response = name == "before";
            Box::new(sender)
        } else {
            Box::new(quiche())
        };
        let path = Path {
            rate_change: Some((
                Duration::from_secs(8),
                std::env::var("RATE_AFTER")
                    .ok()
                    .map(|s| s.parse::<u64>().unwrap() * 125_000)
                    .unwrap_or(3_125_000),
            )),
            ..Path::default()
        };
        let out = path.run_shared(&mut [&mut *controller], Duration::from_secs(40));
        println!(
            "{name} recovery {:?}",
            out.recovery_time(Duration::from_secs(8))
        );
        for (second, interval) in out.flows[0].per_second.iter().enumerate().skip(7).take(15) {
            println!(
                "{name} {second:2}s util {:.4} loss {:.4} rtt {:.1}ms queue {:.1}ms drops Q/P/R {}/{}/{}",
                interval.utilization(),
                interval.loss(),
                interval.mean_rtt().as_secs_f64() * 1000.0,
                interval.mean_queue().as_secs_f64() * 1000.0,
                interval.drops.queue,
                interval.drops.policer,
                interval.drops.random
            );
        }
    }
}

/// Same seeded sender and path, changing only early capacity response.
#[test]
#[ignore]
fn capacity_response_matrix() {
    for rtt in [20, 190, 600] {
        for rate in [6_250_000, 3_125_000, 1_250_000] {
            for loss in [0.0, 0.01] {
                let mut totals = [[0.0; 5]; 2];
                for seed in 0..8 {
                    for (i, disabled) in [true, false].into_iter().enumerate() {
                        let mut sender = taut(seed);
                        sender.knobs.no_capacity_response = disabled;
                        let path = Path {
                            seed,
                            one_way: Duration::from_millis(rtt / 2),
                            loss,
                            rate_change: Some((Duration::from_secs(8), rate)),
                            ..Path::default()
                        };
                        let out = path.run_shared(&mut [&mut sender], Duration::from_secs(40));
                        let flow = &out.flows[0];
                        let recovery = out.recovery_time(Duration::from_secs(8));
                        assert!(
                            recovery.is_some(),
                            "RTT {rtt} rate {rate} loss {loss} seed {seed}"
                        );
                        totals[i][0] += recovery.unwrap().as_secs_f64() / 8.0;
                        totals[i][1] += flow.per_second[8..16]
                            .iter()
                            .map(|s| s.drops.congestion())
                            .sum::<u64>() as f64
                            / 8e6;
                        totals[i][2] += flow.per_second[8..16]
                            .iter()
                            .map(|s| s.mean_queue().as_secs_f64())
                            .sum::<f64>()
                            * 1000.0
                            / 64.0;
                        totals[i][3] += flow.utilization / 8.0;
                        totals[i][4] += flow.loss / 8.0;
                    }
                }
                println!(
                    "RTT {rtt}ms rate {}M loss {loss}: before {:?} after {:?} [recovery_s, first8s_drop_MB, first8s_queue_ms, steady_util, steady_loss]",
                    rate / 125_000,
                    totals[0],
                    totals[1]
                );
            }
        }
    }
}

#[test]
fn capacity_drop_reduces_transient_drops_and_recovery_time() {
    for rate in [3_125_000, 1_250_000] {
        let mut totals = [[0.0; 3]; 2];
        for seed in 0..8 {
            for (i, disabled) in [true, false].into_iter().enumerate() {
                let mut sender = taut(seed);
                sender.knobs.no_capacity_response = disabled;
                let out = Path {
                    seed,
                    rate_change: Some((Duration::from_secs(8), rate)),
                    ..Path::default()
                }
                .run_shared(&mut [&mut sender], Duration::from_secs(40));
                totals[i][0] += out
                    .recovery_time(Duration::from_secs(8))
                    .expect("must recover")
                    .as_secs_f64();
                totals[i][1] += out.flows[0].per_second[8..16]
                    .iter()
                    .map(|s| s.drops.congestion())
                    .sum::<u64>() as f64;
                totals[i][2] += out.utilization;
            }
        }
        assert!(totals[1][0] < totals[0][0] * 0.8, "rate {rate}: {totals:?}");
        assert!(totals[1][1] < totals[0][1] * 0.6, "rate {rate}: {totals:?}");
        assert!(
            totals[1][2] >= totals[0][2] - 0.16,
            "rate {rate}: {totals:?}"
        );
    }
}

#[test]
fn one_delayed_ack_does_not_revoke_a_policer() {
    let mut sender = taut(7);
    sender.min_rtt = Duration::from_millis(100);
    assert!(!sender.update_queue_growth(true, Some(Duration::from_millis(100))));
    assert!(!sender.update_queue_growth(false, Some(Duration::from_millis(150))));
    assert!(!sender.update_queue_growth(true, Some(Duration::from_millis(150))));
    // An entire elevated round remains valid evidence, and is judged only at its end.
    assert!(!sender.update_queue_growth(false, Some(Duration::from_millis(140))));
    assert!(sender.update_queue_growth(true, Some(Duration::from_millis(100))));
    assert!(!sender.update_queue_growth(true, None));
}

#[test]
fn round_minimum_preserves_active_detection_under_ack_jitter() {
    let mut totals = [[0.0; 3]; 2];
    for (index, legacy) in [true, false].into_iter().enumerate() {
        for seed in 0..8 {
            let path = Path {
                seed,
                jitter: Duration::from_millis(50),
                policer: Some((6_250_000, 1_000_000)),
                ..Path::default()
            };
            let mut sender = taut(seed);
            sender.legacy_queue_check = legacy;
            // The old check only false-revoked when sampling started during Startup; this test isolates the queue check itself.
            sender.policer.legacy_sampling = true;
            let out = path.run(&mut sender, Duration::from_secs(60));
            totals[index][0] += out.utilization;
            totals[index][1] += out.loss;
            totals[index][2] += sender.policer.diagnostics.active_queue_resets as f64;
        }
    }
    assert!(
        totals[0][2] > 0.0,
        "legacy case must exercise revocation: {totals:?}"
    );
    assert_eq!(totals[1][2], 0.0, "{totals:?}");
    assert!(totals[1][1] < totals[0][1], "{totals:?}");
    assert!(totals[1][0] >= totals[0][0] - 0.08, "{totals:?}");
}

#[test]
fn random_loss_trial_cost_is_measured_and_bounded() {
    for loss in [0.03, 0.05, 0.1] {
        let mut totals = [[0.0; 3]; 2];
        for (index, disabled) in [false, true].into_iter().enumerate() {
            for seed in 0..16 {
                let mut sender = taut(seed);
                sender.policer.disable_trials = disabled;
                let out = Path {
                    seed,
                    loss,
                    ..Path::default()
                }
                .run(&mut sender, Duration::from_secs(60));
                assert_eq!(sender.policer.activations, 0);
                totals[index][0] += out.utilization / 16.0;
                totals[index][1] += sender.policer.diagnostics.trials as f64;
                totals[index][2] += sender
                    .policer
                    .diagnostics
                    .trial_duration(out.finished_at)
                    .as_secs_f64()
                    / 16.0;
            }
        }
        if loss >= 0.05 {
            assert!(totals[0][1] > 0.0, "exercise the trial branch: {totals:?}");
        }
        assert_eq!(totals[1][1], 0.0);
        assert!(
            totals[1][0] - totals[0][0] < 0.01,
            "loss {loss}: {totals:?}"
        );
        assert!(totals[0][2] < 6.0, "trial duty cycle <10%: {totals:?}");
    }
}
