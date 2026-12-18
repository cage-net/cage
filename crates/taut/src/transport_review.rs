//! Comparison of the chunked/paused supply model and two high-risk candidates; candidate knobs exist in test builds only.
use super::*;
use crate::simulation::Path;
use quinn_proto::congestion::{Cubic, CubicConfig, QuicheBbr, QuicheBbrConfig};

fn sender(variant: &str, seed: u64) -> Taut {
    let mut s = Taut::new(Arc::new(TautConfig::default()), 1200);
    s.rng = Pcg32::seed_from_u64(seed);
    s.knobs.legacy_app_limited = variant == "before";
    s.policer.legacy_pause = variant == "before";
    s.knobs.cap_lossy_recovery = variant == "cap";
    s.knobs.reset_lossy_bandwidth = variant == "reset";
    s
}
fn cases() -> Vec<(&'static str, Path)> {
    let base = Path::default();
    let limited = Path {
        one_way: Duration::from_millis(140),
        policer: Some((5_625_000, 1_500_000)),
        ..base
    };
    vec![
        ("clean", base),
        ("random10", Path { loss: 0.1, ..base }),
        ("random20", Path { loss: 0.2, ..base }),
        ("policer", limited),
        (
            "chunks",
            Path {
                app_limited_every: 14,
                ..limited
            },
        ),
        (
            "pauses",
            Path {
                app_limited_every: 14,
                supply_pause: Some((Duration::from_millis(700), Duration::from_millis(80))),
                ..limited
            },
        ),
        (
            "jitter",
            Path {
                jitter: Duration::from_millis(50),
                app_limited_every: 14,
                ..limited
            },
        ),
        (
            "capacity-drop",
            Path {
                rate_change: Some((Duration::from_secs(15), 3_750_000)),
                ..base
            },
        ),
    ]
}

#[test]
fn chunked_and_paused_supply_reduce_loss_without_losing_delivery() {
    // Regression for callbacks previously missing from the simulator: delivery cannot rely on sending multiples of wasted traffic.
    for (name, path) in cases()
        .into_iter()
        .filter(|(name, _)| matches!(*name, "chunks" | "pauses"))
    {
        let mut results = [[0.; 2]; 2];
        for (index, variant) in ["before", "safe"].into_iter().enumerate() {
            for seed in 0..3 {
                let out =
                    Path { seed, ..path }.run(&mut sender(variant, seed), Duration::from_secs(40));
                results[index][0] += out.utilization;
                results[index][1] += out.loss;
            }
        }
        assert!(results[1][0] >= results[0][0] * 0.98, "{name}: {results:?}");
        assert!(results[1][1] < results[0][1] * 0.5, "{name}: {results:?}");
    }
}
#[test]
#[ignore]
fn transport_policy_matrix() {
    let variants =
        std::env::var("CAGE_POLICY_VARIANTS").unwrap_or("before,safe,cap,reset".into());
    let seeds = std::env::var("CAGE_POLICY_SEEDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3);
    for variant in variants.split(',') {
        for (name, path) in cases() {
            let mut result = [0.; 3];
            for seed in 0..seeds {
                let mut s = sender(variant, seed);
                let out = Path { seed, ..path }.run(&mut s, Duration::from_secs(40));
                result[0] += out.utilization / seeds as f64;
                result[1] += out.loss / seeds as f64;
                result[2] += s.policer.activations as f64 / seeds as f64;
            }
            println!(
                "POLICY {variant} {name} utilization={:.5} loss={:.5} activations={:.2}",
                result[0], result[1], result[2]
            );
        }
        // Share a bottleneck with self, BBR, and Cubic to ensure lower single-flow loss does not cause undue yielding.
        for peer in ["taut", "bbr", "cubic"] {
            let mut result = [0.; 4];
            for seed in 0..seeds {
                let mut first = sender(variant, seed);
                let mut second: Box<dyn Controller> = match peer {
                    "taut" => Box::new(sender(variant, seed + 1)),
                    "bbr" => Box::new(QuicheBbr::new(Arc::new(QuicheBbrConfig::default()), 1200)),
                    _ => Box::new(Cubic::new(
                        Arc::new(CubicConfig::default()),
                        Instant::now(),
                        1200,
                    )),
                };
                let out = Path {
                    seed,
                    queue: 65_536,
                    ..Path::default()
                }
                .run_shared(&mut [&mut first, &mut *second], Duration::from_secs(120));
                result[0] += out.flows[0].utilization / seeds as f64;
                result[1] += out.flows[1].utilization / seeds as f64;
                result[2] += out.fairness / seeds as f64;
                result[3] += out.flows[0].loss / seeds as f64;
            }
            println!(
                "POLICY {variant} peer-{peer} first={:.5} second={:.5} fairness={:.5} loss={:.5}",
                result[0], result[1], result[2], result[3]
            );
        }
    }
}
