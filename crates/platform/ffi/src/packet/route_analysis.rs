use serde::Serialize;
use session::{ConnectionSnapshot, RouteKind};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RECENT: Duration = Duration::from_secs(20);
const MAX_RATE_INTERVAL: Duration = Duration::from_secs(4);

#[derive(Default)]
pub(super) struct Sampler {
    previous: HashMap<String, u64>,
    sampled_at: Option<Instant>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Analysis {
    outbounds: Vec<Group>,
    regions: Vec<Group>,
    proxied: usize,
    direct: usize,
    speed: Option<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_kind: Option<RouteKind>,
    connections: usize,
    speed: Option<f64>,
    peers: BTreeSet<String>,
}

#[derive(Default)]
struct Totals {
    connections: usize,
    delta: u64,
    peers: BTreeSet<String>,
}

impl Totals {
    fn add(&mut self, active: bool, delta: u64, peer: Option<&str>) {
        self.connections += usize::from(active);
        self.delta = self.delta.saturating_add(delta);
        if let Some(peer) = peer {
            self.peers.insert(peer.to_owned());
        }
    }
}

fn outbound_key(kind: RouteKind, name: &str) -> String {
    if kind == RouteKind::Direct {
        "direct".to_owned()
    } else {
        format!("proxy:{name}")
    }
}

impl Sampler {
    pub(super) fn sample(
        &mut self,
        snapshot: ConnectionSnapshot,
        mut country: impl FnMut(IpAddr) -> Option<String>,
    ) -> Analysis {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        self.sample_at(
            snapshot,
            Instant::now(),
            now.as_millis() as u64,
            &mut country,
        )
    }

    fn sample_at(
        &mut self,
        snapshot: ConnectionSnapshot,
        now: Instant,
        unix_millis: u64,
        country: &mut impl FnMut(IpAddr) -> Option<String>,
    ) -> Analysis {
        let interval = self
            .sampled_at
            .map(|previous| now.saturating_duration_since(previous))
            .filter(|elapsed| !elapsed.is_zero() && *elapsed <= MAX_RATE_INTERVAL);
        let rate = |bytes: u64| interval.map(|elapsed| bytes as f64 / elapsed.as_secs_f64());
        let cutoff = unix_millis.saturating_sub(RECENT.as_millis() as u64);
        let mut outbounds = BTreeMap::<(RouteKind, String), Totals>::new();
        let mut regions = BTreeMap::<String, Totals>::new();
        let mut addresses = HashMap::<IpAddr, Option<String>>::new();
        let mut current = HashMap::new();
        let mut proxied = 0;
        let mut direct = 0;
        let mut delta_total = 0u64;

        for item in snapshot.active.into_iter().chain(snapshot.closed) {
            let active = item.end_time.is_none();
            if !item.capabilities.traffic
                || item.end_time.is_some_and(|end| end < cutoff)
                || matches!(
                    item.flow.matched_rule.as_deref(),
                    Some("DNS" | "CONTROLLER")
                )
            {
                continue;
            }
            let (kind, outbound) = match item.route_kind() {
                RouteKind::Direct | RouteKind::Pass => {
                    (RouteKind::Direct, RouteKind::Direct.label())
                }
                RouteKind::Proxy => {
                    let name = item
                        .flow
                        .outbound_name
                        .as_deref()
                        .filter(|name| !name.is_empty())
                        .unwrap_or(RouteKind::Proxy.label());
                    (RouteKind::Proxy, name)
                }
                _ => continue,
            };
            let bytes = item.upload_bytes.saturating_add(item.download_bytes);
            let delta = bytes.saturating_sub(self.previous.get(&item.id).copied().unwrap_or(0));
            current.insert(item.id, bytes);
            delta_total = delta_total.saturating_add(delta);
            if active {
                if kind == RouteKind::Direct {
                    direct += 1;
                } else {
                    proxied += 1;
                }
            }
            let region = item
                .flow
                .target_host
                .parse::<IpAddr>()
                .ok()
                .and_then(|host| {
                    addresses
                        .entry(host)
                        .or_insert_with(|| country(host))
                        .as_deref()
                });
            outbounds
                .entry((kind, outbound.to_owned()))
                .or_default()
                .add(active, delta, region);
            if let Some(region) = region {
                regions.entry(region.to_owned()).or_default().add(
                    active,
                    delta,
                    Some(&outbound_key(kind, outbound)),
                );
            }
        }

        self.sampled_at = Some(now);
        self.previous = current;
        let group = |key, total: Totals| Group {
            key,
            name: None,
            route_kind: None,
            connections: total.connections,
            speed: rate(total.delta),
            peers: total.peers,
        };
        let sort_groups = |mut groups: Vec<Group>| {
            groups.sort_by(|a, b| {
                b.speed
                    .unwrap_or(0.0)
                    .total_cmp(&a.speed.unwrap_or(0.0))
                    .then_with(|| b.connections.cmp(&a.connections))
                    .then_with(|| a.key.cmp(&b.key))
            });
            groups
        };
        Analysis {
            outbounds: sort_groups(
                outbounds
                    .into_iter()
                    .map(|((kind, name), total)| {
                        let key = outbound_key(kind, &name);
                        Group {
                            name: Some(name),
                            route_kind: Some(kind),
                            ..group(key, total)
                        }
                    })
                    .collect(),
            ),
            regions: sort_groups(
                regions
                    .into_iter()
                    .map(|(key, total)| group(key, total))
                    .collect(),
            ),
            proxied,
            direct,
            speed: rate(delta_total),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use session::{ConnectionMeta, SessionManager};

    #[test]
    fn routes_named_like_direct_keep_distinct_groups() {
        let manager = SessionManager::default();
        for (name, is_proxy) in [("DIRECT", false), ("Direct", true)] {
            manager.create_active(
                flow::Transport::Tcp,
                ConnectionMeta {
                    target_host: "1.1.1.1".into(),
                    ..Default::default()
                },
                name,
                is_proxy,
            );
        }
        let analysis = Sampler::default().sample(manager.snapshot(), |_| Some("AU".into()));
        assert_eq!((analysis.direct, analysis.proxied), (1, 1));
        assert_eq!(analysis.outbounds.len(), 2);
        assert_eq!(
            analysis.regions[0].peers,
            BTreeSet::from(["direct".into(), "proxy:Direct".into()])
        );
    }

    #[test]
    fn counts_short_connections_once_and_leaves_missing_regions_unlocated() {
        let manager = SessionManager::default();
        let anchor = Instant::now();
        let mut sampler = Sampler::default();
        let mut lookup = |ip: IpAddr| (ip.to_string() == "1.1.1.1").then(|| "AU".to_owned());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let sample = |sampler: &mut Sampler, offset, lookup: &mut _| {
            sampler.sample_at(
                manager.snapshot(),
                anchor + Duration::from_secs(offset),
                now + offset * 1000,
                lookup,
            )
        };
        assert!(sample(&mut sampler, 0, &mut lookup).speed.is_none());

        let flow = manager.create_active(
            flow::Transport::Tcp,
            ConnectionMeta {
                target_host: "1.1.1.1".into(),
                ..Default::default()
            },
            "DIRECT",
            false,
        );
        flow.record_upload_bytes(25, &manager);
        flow.record_download(75, &manager);
        manager.close_cancelled(flow.id);
        let unknown = manager.create_active(
            flow::Transport::Tcp,
            ConnectionMeta {
                target_host: "192.168.1.12".into(),
                ..Default::default()
            },
            "DIRECT",
            false,
        );
        unknown.record_upload_bytes(10, &manager);
        let observed = sample(&mut sampler, 1, &mut lookup);
        assert_eq!((observed.direct, observed.proxied), (1, 0));
        assert_eq!(observed.speed, Some(110.0));
        assert_eq!(observed.outbounds[0].name.as_deref(), Some("Direct"));
        assert_eq!(observed.outbounds[0].route_kind, Some(RouteKind::Direct));
        assert_eq!(observed.regions.len(), 1);
        assert_eq!(observed.regions[0].key, "AU");
        assert_eq!(observed.regions[0].speed, Some(100.0));
        assert_eq!(sample(&mut sampler, 2, &mut lookup).speed, Some(0.0));
        let resumed = sample(&mut sampler, 25, &mut lookup);
        assert!(resumed.speed.is_none());
        assert!(resumed.regions.is_empty());
    }
}
