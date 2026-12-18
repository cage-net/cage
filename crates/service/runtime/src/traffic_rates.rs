//! Volatile rate samples owned by one runtime, independent of management clients.
use crate::Controller;
use session::{RateSample, SessionManager, TrafficCounters};
use std::{
    collections::VecDeque,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

const OVERVIEW_WINDOW: u64 = 300_000;
const OVERVIEW_SAMPLES: usize = 300;
const CONNECTION_WINDOW: u64 = 60_000;
const CONNECTION_SAMPLES: usize = 60;
const CONNECTION_SLOTS: usize = 512;
const BASELINE_SLOTS: usize = 8192;
const MAX_SAMPLE_GAP: u64 = 3000;

#[derive(Clone, Copy, Default)]
struct Baseline {
    id: u64,
    time: u64,
    upload: u64,
    download: u64,
}

impl Baseline {
    fn rate(self, current: Self) -> Option<RateSample> {
        let elapsed = current.time.saturating_sub(self.time);
        if !(1..=MAX_SAMPLE_GAP).contains(&elapsed) {
            return None;
        }
        let per_second = |bytes: u64| {
            (u128::from(bytes) * 1000 / u128::from(elapsed)).min(u128::from(u64::MAX)) as u64
        };
        Some(RateSample {
            time: current.time,
            upload: per_second(current.upload.checked_sub(self.upload)?),
            download: per_second(current.download.checked_sub(self.download)?),
        })
    }
}

#[derive(Clone)]
struct Series {
    points: [RateSample; CONNECTION_SAMPLES],
    next: usize,
    last_traffic: u64,
    baseline: Baseline,
}

impl Default for Series {
    fn default() -> Self {
        Self {
            points: [RateSample::default(); CONNECTION_SAMPLES],
            next: 0,
            last_traffic: 0,
            baseline: Baseline::default(),
        }
    }
}

impl Series {
    fn push(&mut self, point: RateSample) {
        if point.upload != 0 || point.download != 0 {
            self.last_traffic = point.time;
        }
        self.points[self.next] = point;
        self.next = (self.next + 1) % CONNECTION_SAMPLES;
    }
}

struct Connections {
    baselines: Box<[Baseline]>,
    series: Box<[Series]>,
    // Sorted by connection ID. Slots are reused when the least recently active series is evicted.
    index: Vec<(u64, usize)>,
    time: u64,
    all_recent: bool,
}

const _: () = assert!(
    size_of::<TrafficRates>()
        + OVERVIEW_SAMPLES * size_of::<RateSample>()
        + BASELINE_SLOTS * size_of::<Baseline>()
        + CONNECTION_SLOTS * (size_of::<Series>() + size_of::<(u64, usize)>())
        <= 1024 * 1024
);

impl Connections {
    fn new() -> Self {
        Self {
            baselines: vec![Baseline::default(); BASELINE_SLOTS].into_boxed_slice(),
            series: vec![Series::default(); CONNECTION_SLOTS].into_boxed_slice(),
            index: Vec::with_capacity(CONNECTION_SLOTS),
            time: 0,
            all_recent: false,
        }
    }

    fn sample(&mut self, previous: u64, now: u64, counters: TrafficCounters) {
        // Ended connections may still be in the list, including ones sampled at the previous tick.
        let current = Baseline {
            id: counters.id,
            time: counters.ended_at.unwrap_or(now),
            upload: counters.upload,
            download: counters.download,
        };
        if current.time > now || counters.started_at > now {
            return;
        }
        if let Ok(position) = self
            .index
            .binary_search_by_key(&current.id, |entry| entry.0)
        {
            let series = &mut self.series[self.index[position].1];
            if let Some(point) = series.baseline.rate(current) {
                series.push(point);
            }
            series.baseline = current;
            return;
        }

        // Only admitted series need a private baseline. The bounded table observes other
        // connections; a collision can delay admission but cannot affect recorded series.
        let candidate = &mut self.baselines[(current.id % BASELINE_SLOTS as u64) as usize];
        let old = std::mem::replace(candidate, current);
        let baseline = if old.id == current.id && old.time == previous {
            old
        } else if previous != 0 && (previous..current.time).contains(&counters.started_at) {
            Baseline {
                time: counters.started_at,
                ..Baseline::default()
            }
        } else {
            return;
        };
        let Some(point) = baseline.rate(current) else {
            return;
        };
        if point.upload == 0 && point.download == 0 {
            return;
        }
        let slot = if self.index.len() < CONNECTION_SLOTS {
            self.index.len()
        } else {
            if self.all_recent {
                return;
            }
            let (victim, &(_, slot)) = self
                .index
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| self.series[entry.1].last_traffic)
                .unwrap();
            // Keep busy connections and avoid churning through multiple owners in one tick.
            if self.series[slot].last_traffic > now.saturating_sub(2000) {
                self.all_recent = true;
                return;
            }
            self.index.remove(victim);
            slot
        };
        let position = self.index.partition_point(|entry| entry.0 < current.id);
        self.index.insert(position, (current.id, slot));
        let series = &mut self.series[slot];
        *series = Series {
            baseline: current,
            ..Series::default()
        };
        series.push(point);
    }

    fn rates(&self, id: u64, now: u64) -> Option<Vec<RateSample>> {
        let position = self.index.binary_search_by_key(&id, |entry| entry.0).ok()?;
        let series = &self.series[self.index[position].1];
        let points: Vec<_> = series.points[series.next..]
            .iter()
            .chain(&series.points[..series.next])
            .copied()
            .filter(|point| recent(*point, now, CONNECTION_WINDOW))
            .collect();
        (!points.is_empty()).then_some(points)
    }
}

fn recent(point: RateSample, now: u64, window: u64) -> bool {
    point.time > now.saturating_sub(window) && point.time <= now
}

pub(crate) struct TrafficRates {
    previous: Baseline,
    overview: VecDeque<RateSample>,
    connections: Option<Connections>,
}

impl Default for TrafficRates {
    fn default() -> Self {
        Self {
            previous: Baseline::default(),
            overview: VecDeque::with_capacity(OVERVIEW_SAMPLES),
            connections: None,
        }
    }
}

impl TrafficRates {
    pub(crate) fn set_connections_enabled(&mut self, enabled: bool) {
        if enabled {
            self.connections.get_or_insert_with(Connections::new);
        } else {
            self.connections = None;
        }
    }

    fn sample(&mut self, sessions: &SessionManager, now: u64) {
        let current = Baseline {
            id: 0,
            time: now,
            upload: sessions.total_upload_bytes.load(Ordering::Relaxed),
            download: sessions.total_download_bytes.load(Ordering::Relaxed),
        };
        if now <= self.previous.time {
            self.overview.clear();
            if self.connections.is_some() {
                self.connections = None;
                self.connections = Some(Connections::new());
            }
        }
        while self
            .overview
            .front()
            .is_some_and(|point| !recent(*point, now, OVERVIEW_WINDOW))
        {
            self.overview.pop_front();
        }
        if let Some(point) = self.previous.rate(current) {
            if self.overview.len() == OVERVIEW_SAMPLES {
                self.overview.pop_front();
            }
            self.overview.push_back(point);
        }
        self.previous = current;

        if let Some(connections) = &mut self.connections {
            let previous = connections.time;
            connections.time = now;
            connections.all_recent = false;
            sessions.visit_traffic_counters(previous, |counters| {
                connections.sample(previous, now, counters)
            });
        }
    }

    pub(crate) fn overview(&self, now: u64) -> Vec<RateSample> {
        self.overview
            .iter()
            .copied()
            .filter(|point| recent(*point, now, OVERVIEW_WINDOW))
            .collect()
    }

    pub(crate) fn current(&self, now: u64) -> Option<RateSample> {
        self.overview
            .back()
            .copied()
            .filter(|point| recent(*point, now, MAX_SAMPLE_GAP))
    }

    pub(crate) fn connection(&self, id: u64, now: u64) -> Option<Vec<RateSample>> {
        self.connections.as_ref()?.rates(id, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flow::Transport;
    use session::ConnectionMeta;

    #[test]
    fn overview_keeps_five_minutes_without_reads() {
        let sessions = SessionManager::default();
        let mut rates = TrafficRates::default();
        for time in 1..=350 {
            sessions
                .total_upload_bytes
                .store(time * 123, Ordering::Relaxed);
            rates.sample(&sessions, time * 1000);
        }
        let overview = rates.overview(350_000);
        assert_eq!(overview.len(), 300);
        assert_eq!(overview[0].time, 51_000);
        assert_eq!(
            overview[299],
            RateSample {
                time: 350_000,
                upload: 123,
                download: 0
            }
        );
        assert!(rates.overview(650_000).is_empty());
        assert!(rates.connections.is_none());
    }

    #[test]
    fn established_connection_is_sampled_only_while_enabled() {
        let sessions = SessionManager::default();
        let connection =
            sessions.create_active(Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
        let id = sessions.snapshot().active[0].id.parse().unwrap();
        let start = crate::events::now() + 1000;
        let mut rates = TrafficRates::default();
        connection.record_upload_bytes(1000, &sessions);
        rates.sample(&sessions, start);
        assert!(rates.connection(id, start).is_none());

        rates.set_connections_enabled(true);
        rates.sample(&sessions, start + 1000);
        connection.record_upload_bytes(200, &sessions);
        connection.record_download(500, &sessions);
        rates.sample(&sessions, start + 2000);
        assert_eq!(
            rates.connection(id, start + 2000),
            Some(vec![RateSample {
                time: start + 2000,
                upload: 200,
                download: 500
            },])
        );
        assert!(rates.connection(id, start + 62_000).is_none());

        rates.set_connections_enabled(false);
        assert!(rates.connections.is_none());
        rates.set_connections_enabled(true);
        assert!(rates.connection(id, start + 2000).is_none());
    }

    #[test]
    fn full_cache_reuses_idle_slots_and_keeps_recent_transfers() {
        let mut rates = Connections::new();
        let upload = |id, upload| TrafficCounters {
            id,
            upload,
            download: 0,
            started_at: 10_100,
            ended_at: None,
        };
        for id in 1..=CONNECTION_SLOTS as u64 {
            rates.sample(10_000, 11_000, upload(id, 200));
        }
        let busy = CONNECTION_SLOTS as u64;
        rates.sample(11_000, 12_000, upload(busy, 400));
        let next = busy + 1;
        rates.sample(
            15_000,
            16_000,
            TrafficCounters {
                id: next,
                started_at: 15_100,
                ended_at: Some(15_900),
                upload: 400,
                download: 0,
            },
        );
        assert_eq!(rates.index.len(), CONNECTION_SLOTS);
        assert!(rates.rates(1, 16_000).is_none());
        assert!(rates.rates(busy, 16_000).is_some());
        assert_eq!(rates.rates(next, 16_000).unwrap()[0].upload, 500);
        assert!(
            size_of_val(&rates)
                + size_of_val(rates.baselines.as_ref())
                + size_of_val(rates.series.as_ref())
                + rates.index.capacity() * size_of::<(u64, usize)>()
                <= 1024 * 1024
        );
    }

    #[test]
    fn controller_samples_without_clients_and_applies_the_switch() {
        let directory = std::env::temp_dir().join(session::instance_id());
        let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
        let call = |action| {
            let response = controller.handle(crate::Request {
                protocol_version: crate::PROTOCOL_VERSION,
                request_id: session::instance_id(),
                action,
            });
            assert!(response.error.is_none(), "{:?}", response.error);
            response
        };
        let apply = |enabled, expected_revision| {
            call(crate::Action::Apply {
                config: serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"observability":{"connectionRateHistory":enabled}}))
                .unwrap(),
                expected_revision,
            });
        };

        let sessions = SessionManager::global();
        let instance_id = sessions.instance_id().to_owned();
        let connection = sessions.create_active(
            Transport::Tcp,
            ConnectionMeta {
                target_host: "traffic-rates.test".into(),
                ..Default::default()
            },
            "DIRECT",
            false,
        );
        let id = sessions
            .snapshot()
            .active
            .into_iter()
            .find(|item| item.flow.target_host == "traffic-rates.test")
            .unwrap()
            .id
            .parse()
            .unwrap();
        let read = |instance_id| {
            let response = call(crate::Action::ConnectionRates { id, instance_id });
            serde_json::from_str::<Option<Vec<RateSample>>>(&response.answer.unwrap()).unwrap()
        };
        assert_eq!(read(instance_id.clone()), None);
        apply(true, 0);
        let wait = |condition: &dyn Fn() -> bool| {
            let start = std::time::Instant::now();
            while !condition() {
                assert!(start.elapsed() < Duration::from_secs(8));
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        wait(&|| {
            controller
                .traffic_rates
                .lock()
                .unwrap()
                .connections
                .as_ref()
                .unwrap()
                .time
                != 0
        });
        connection.record_upload_bytes(4096, sessions);
        wait(&|| {
            controller
                .traffic_rates
                .lock()
                .unwrap()
                .connection(id, crate::events::now())
                .is_some()
        });

        assert!(
            read(instance_id.clone())
                .unwrap()
                .iter()
                .any(|sample| sample.upload > 0)
        );
        assert!(read(session::instance_id()).is_none());
        let snapshot = call(crate::Action::Snapshot).snapshot.unwrap();
        assert!(
            snapshot
                .rate_history
                .unwrap()
                .iter()
                .any(|sample| sample.upload > 0)
        );
        apply(false, 1);
        assert!(read(instance_id).is_none());
        sessions.close_active(id, "Closed");
        call(crate::Action::Shutdown);
        drop(controller);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

pub(crate) fn start(controller: &Arc<Controller>) {
    let controller = Arc::downgrade(controller);
    std::thread::Builder::new()
        .name("cage-traffic-rates".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            loop {
                {
                    let Some(controller) = controller.upgrade() else {
                        break;
                    };
                    if controller.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    controller
                        .traffic_rates
                        .lock()
                        .unwrap()
                        .sample(SessionManager::global(), crate::events::now());
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        })
        .expect("Failed to start traffic rate sampler");
}
