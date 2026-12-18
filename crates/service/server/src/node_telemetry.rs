#![cfg_attr(not(feature = "agent"), allow(dead_code))]
use flow::Transport;
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

const TOP_REGIONS: usize = 8;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Metrics {
    uptime_secs: u64,
    active_tcp_sessions: usize,
    active_udp_sessions: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_rss_bytes: Option<u64>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RegionTraffic {
    country: String,
    rx_bytes: u64,
    tx_bytes: u64,
    connections: u64,
}

struct ActiveSession {
    connection: Arc<session::Connection>,
    country: Option<String>,
    reported_rx: u64,
    reported_tx: u64,
}

impl ActiveSession {
    fn account(&mut self, totals: &mut BTreeMap<String, RegionTraffic>) {
        let Some(country) = &self.country else { return };
        let rx = self.connection.upload_bytes();
        let tx = self.connection.download_bytes();
        if rx != self.reported_rx || tx != self.reported_tx {
            let total = totals.entry(country.clone()).or_default();
            total.rx_bytes += rx.saturating_sub(self.reported_rx);
            total.tx_bytes += tx.saturating_sub(self.reported_tx);
            self.reported_rx = rx;
            self.reported_tx = tx;
        }
    }
}

#[derive(Default)]
struct Sessions {
    active: HashMap<u64, ActiveSession>,
    regions: BTreeMap<String, RegionTraffic>,
}

pub(super) struct Telemetry {
    started: Instant,
    geo: Option<geo::IpLookup>,
    sessions: Mutex<Sessions>,
}

impl Telemetry {
    pub(super) fn new() -> Self {
        let started = Instant::now();
        let geo = match geo::IpLookup::regions() {
            Ok(lookup) => Some(lookup),
            Err(error) => {
                tracing::warn!(%error, "GeoIP data unavailable; node will omit source region stats");
                None
            }
        };
        Self {
            started,
            geo,
            sessions: Mutex::default(),
        }
    }

    pub(super) fn track(
        self: &Arc<Self>,
        connection: Arc<session::Connection>,
        peer: IpAddr,
    ) -> Arc<TrackedSession> {
        let country = self
            .geo
            .as_ref()
            .and_then(|geo| geo.country(peer.to_canonical()))
            .filter(|code| code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase()));
        let id = connection.id;
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(country) = &country {
            sessions
                .regions
                .entry(country.clone())
                .or_default()
                .connections += 1;
        }
        sessions.active.insert(
            id,
            ActiveSession {
                connection,
                country,
                reported_rx: 0,
                reported_tx: 0,
            },
        );
        Arc::new(TrackedSession {
            telemetry: self.clone(),
            id,
        })
    }

    pub(super) fn metrics(&self) -> Metrics {
        let mut tcp = 0;
        let mut udp = 0;
        for active in self.sessions.lock().unwrap().active.values() {
            match active.connection.transport() {
                Transport::Tcp => tcp += 1,
                Transport::Udp => udp += 1,
            }
        }
        Metrics {
            uptime_secs: self.started.elapsed().as_secs(),
            active_tcp_sessions: tcp,
            active_udp_sessions: udp,
            memory_rss_bytes: memory_rss_bytes(),
        }
    }

    pub(super) fn take_source_traffic(&self) -> Option<Vec<RegionTraffic>> {
        self.geo.as_ref()?;
        let mut sessions = self.sessions.lock().unwrap();
        let mut regions = std::mem::take(&mut sessions.regions);
        for active in sessions.active.values_mut() {
            active.account(&mut regions);
        }
        drop(sessions);
        let mut regions: Vec<_> = regions
            .into_iter()
            .map(|(country, totals)| RegionTraffic { country, ..totals })
            .collect();
        regions.sort_by_key(|entry| {
            std::cmp::Reverse((
                entry.rx_bytes.saturating_add(entry.tx_bytes),
                entry.connections,
            ))
        });
        regions.truncate(TOP_REGIONS);
        Some(regions)
    }
}

/// Settles remaining bytes from the session counters once the final relay task drops.
pub(super) struct TrackedSession {
    telemetry: Arc<Telemetry>,
    id: u64,
}

impl Drop for TrackedSession {
    fn drop(&mut self) {
        let mut sessions = self.telemetry.sessions.lock().unwrap();
        if let Some(mut active) = sessions.active.remove(&self.id) {
            active.account(&mut sessions.regions);
        }
    }
}

fn memory_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let kib: u64 = status.lines().find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })?;
        kib.checked_mul(1024)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
