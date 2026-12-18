//! Compares against quinn-proto's `bbr_quiche` across simulated paths to evaluate improvements:
//! `cargo test -p taut --release -- --ignored --nocapture comparison`

use rand::SeedableRng;
use std::sync::Arc;
use std::time::Duration;

use quinn_proto::congestion::{Controller, QuicheBbr, QuicheBbrConfig};

use crate::simulation::Path;
use crate::{Taut, TautConfig};

pub(crate) fn cases() -> Vec<(&'static str, Path)> {
    let base = Path::default();
    vec![
        ("clean", base),
        ("loss 3%", Path { loss: 0.03, ..base }),
        ("loss 5%", Path { loss: 0.05, ..base }),
        ("loss 10%", Path { loss: 0.10, ..base }),
        (
            "jitter 50ms",
            Path {
                jitter: Duration::from_millis(50),
                ..base
            },
        ),
        (
            "policer 50M/64K",
            Path {
                policer: Some((6_250_000, 65_536)),
                ..base
            },
        ),
        (
            "policer 50M/1M",
            Path {
                policer: Some((6_250_000, 1_000_000)),
                ..base
            },
        ),
        (
            "policer 30M/64K +1%",
            Path {
                policer: Some((3_750_000, 65_536)),
                loss: 0.01,
                ..base
            },
        ),
        (
            "shallow queue 10ms",
            Path {
                queue: 125_000,
                ..base
            },
        ),
        (
            "short RTT 20ms",
            Path {
                one_way: Duration::from_millis(10),
                ..base
            },
        ),
        (
            "long RTT 600ms",
            Path {
                one_way: Duration::from_millis(300),
                queue: 3_750_000,
                ..base
            },
        ),
        (
            "jitter + loss 10%",
            Path {
                jitter: Duration::from_millis(50),
                loss: 0.1,
                ..base
            },
        ),
        (
            "capacity 100->25M",
            Path {
                rate_change: Some((Duration::from_secs(3), 3_125_000)),
                ..base
            },
        ),
        (
            "RTT 190->300ms",
            Path {
                delay_change: Some((Duration::from_secs(3), Duration::from_millis(150))),
                ..base
            },
        ),
    ]
}

fn average(
    path: Path,
    secs: u64,
    build: &dyn Fn(u64) -> Box<dyn Controller>,
) -> (f64, f64, f64, f64, f64, f64, f64) {
    let (mut u, mut l, mut dropped, mut rtt, mut random) = (0.0, 0.0, 0.0, 0.0, 0.0);
    let seeds = 16;
    let (mut queued, mut policed) = (0.0, 0.0);
    for seed in 0..seeds {
        let o = Path { seed, ..path }.run(&mut *build(seed), Duration::from_secs(secs));
        u += o.utilization;
        l += o.loss;
        dropped += o.startup_dropped as f64;
        rtt += o.mean_rtt.as_secs_f64() * 1000.0;
        random += o.startup_drops.random as f64;
        queued += o.startup_drops.queue as f64;
        policed += o.startup_drops.policer as f64;
    }
    (
        u / seeds as f64,
        l / seeds as f64,
        dropped / seeds as f64,
        rtt / seeds as f64,
        random / seeds as f64,
        queued / seeds as f64,
        policed / seeds as f64,
    )
}

#[test]
#[ignore]
fn comparison() {
    for (name, path) in cases() {
        for secs in [10, 40] {
            let base = average(path, secs, &|_| {
                Box::new(QuicheBbr::new(Arc::new(QuicheBbrConfig::default()), 1200))
            });
            let ours = average(path, secs, &|seed| {
                let mut sender = Taut::new(Arc::new(TautConfig::default()), 1200);
                sender.rng = rand_pcg::Pcg32::seed_from_u64(seed);
                Box::new(sender)
            });
            println!(
                "{name:22} {secs:>3}s  base util {:.3} loss {:.4} startup Q/P/R/total {:.0}/{:.0}/{:.0}/{:.0}K rtt {:.1}ms   ours util {:.3} loss {:.4} startup Q/P/R/total {:.0}/{:.0}/{:.0}/{:.0}K rtt {:.1}ms",
                base.0,
                base.1,
                base.5 / 1000.0,
                base.6 / 1000.0,
                base.4 / 1000.0,
                (base.2 + base.4) / 1000.0,
                base.3,
                ours.0,
                ours.1,
                ours.5 / 1000.0,
                ours.6 / 1000.0,
                ours.4 / 1000.0,
                (ours.2 + ours.4) / 1000.0,
                ours.3
            );
        }
    }
}
