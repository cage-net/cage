//! Use the proxy group's current node for new upstream DNS connections while keeping existing connections on their original node.
use crate::{ProxyConfig, auto_group};
use outbound::{Connecting, Exit, Outbound, Target, UdpConnecting};
use std::sync::Arc;

struct GroupOutbound {
    slot: Option<Arc<auto_group::Slot>>,
    strategy: Option<crate::BalanceStrategy>,
    loads: Vec<auto_group::LoadMember>,
    members: Vec<(String, Arc<dyn Outbound>)>,
}

/// Keep a stable `Arc` per member so connection pool keys do not change on every query.
struct DnsMember {
    inner: Arc<dyn Outbound>,
    node: Arc<outbound::bandwidth::Node>,
    activity: Arc<outbound::bandwidth::Activity>,
}
impl Outbound for DnsMember {
    fn request_guard(&self) -> Option<outbound::bandwidth::RequestGuard> {
        Some(outbound::bandwidth::RequestGuard::new(
            &self.node,
            self.activity.clone(),
        ))
    }
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        self.inner.connect_tcp(target, exit)
    }
    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        self.inner.udp_session(exit)
    }
    fn notify_network_change<'a>(
        &'a self,
        exit: Exit,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.inner.notify_network_change(exit)
    }
}

impl GroupOutbound {
    fn current(&self, host: &str) -> Result<Arc<dyn Outbound>, outbound::Error> {
        if let (Some(strategy), Some(slot)) = (self.strategy, &self.slot) {
            let names: Vec<&str> = self.members.iter().map(|(name, _)| name.as_str()).collect();
            return slot
                .pick_with_load(strategy, &names, host, true, &self.loads)
                .map(|index| self.members[index].1.clone())
                .ok_or_else(|| {
                    outbound::Error::Protocol("No available members in DNS proxy group".into())
                });
        }
        let current = self.slot.as_ref().and_then(|slot| slot.get());
        current
            .as_ref()
            .and_then(|name| {
                self.members
                    .iter()
                    .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            })
            .or_else(|| self.members.first())
            .map(|(_, outbound)| outbound.clone())
            .ok_or_else(|| {
                outbound::Error::Protocol("No available members in DNS proxy group".into())
            })
    }
}

impl Outbound for GroupOutbound {
    fn selected_outbound(&self) -> Option<Arc<dyn Outbound>> {
        self.current("").ok()
    }

    fn selected_outbound_for(&self, host: &str) -> Option<Arc<dyn Outbound>> {
        self.current(host).ok()
    }

    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            let primary = self.current(&target.host)?;
            let attempt = outbound::submission::Tracker::default();
            let err = match attempt.scope(primary.connect_tcp(target, exit)).await {
                Ok(stream) => return Ok(stream),
                Err(err) => err,
            };
            if self.members.len() > 1 && attempt.may_failover_node(&err) {
                for (_, candidate) in &self.members {
                    if !Arc::ptr_eq(candidate, &primary) {
                        return candidate.connect_tcp(target, exit).await;
                    }
                }
            }
            Err(err)
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { self.current("")?.udp_session(exit).await })
    }

    fn notify_network_change<'a>(
        &'a self,
        exit: Exit,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            for (_, member) in &self.members {
                member.notify_network_change(exit).await;
            }
        })
    }
}

pub(crate) fn resolve(
    config: &ProxyConfig,
    outbounds: &[Arc<dyn Outbound>],
    direct: &Arc<dyn Outbound>,
    name: &str,
) -> Result<Arc<dyn Outbound>, String> {
    if name.eq_ignore_ascii_case("DIRECT") {
        return Ok(direct.clone());
    }
    let lookup = |name: &str| {
        config
            .outbound_names()
            .position(|candidate| candidate.eq_ignore_ascii_case(name))
            .map(|index| outbounds[index].clone())
    };
    if let Some(outbound) = lookup(name) {
        return Ok(outbound);
    }
    let group = config
        .proxy_groups
        .iter()
        .find(|group| group.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| format!("DNS outbound does not exist: {name}"))?;
    let members = if group.kind.is_auto() {
        group.members(&config.proxies)
    } else {
        group.selected_proxy(&config.proxies).into_iter().collect()
    };
    let identities = config.quality_identities();
    let loads: Vec<_> = members
        .iter()
        .filter_map(|proxy| {
            let index = config
                .proxies
                .iter()
                .position(|item| std::ptr::eq(item, *proxy))?;
            Some(auto_group::LoadMember::new(proxy, &identities[index]))
        })
        .collect();
    let balanced = matches!(group.strategy, Some(crate::BalanceStrategy::LeastLoad));
    Ok(Arc::new(GroupOutbound {
        strategy: matches!(group.kind, crate::GroupType::LoadBalance)
            .then(|| group.strategy.unwrap_or_default()),
        slot: group.kind.is_auto().then(|| auto_group::slot(&group.name)),
        members: members
            .into_iter()
            .zip(loads.iter())
            .filter_map(|(proxy, load)| {
                lookup(&proxy.name).map(|outbound| {
                    let member = if balanced {
                        Arc::new(DnsMember {
                            inner: outbound,
                            node: load.node.clone(),
                            activity: Arc::default(),
                        }) as Arc<dyn Outbound>
                    } else {
                        outbound
                    };
                    (proxy.name.clone(), member)
                })
            })
            .collect(),
        loads,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Engine;
    use serde_json::json;

    struct Marker(&'static str);
    impl Outbound for Marker {
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> Connecting<'a> {
            Box::pin(async { Err(outbound::Error::Protocol(self.0.into())) })
        }
        fn udp_session<'a>(&'a self, _: Exit) -> UdpConnecting<'a> {
            Box::pin(async { Err(outbound::Error::Protocol(self.0.into())) })
        }
    }

    #[tokio::test]
    async fn dns_groups_select_manual_and_live_auto_members_for_tcp_and_udp() {
        let mut value = json!({"dns":{"upstreams":[{"name":"dns","type":"tcp","server":"127.0.0.1","outbound":"DNS-GROUP-TEST"}]},"proxies":[{"name":"a","type":"socks5","server":"127.0.0.1","port":1},{"name":"b","type":"socks5","server":"127.0.0.1","port":2}],"groups":[{"name":"dns-group-test","source":{"type":"all"},"selected":"b","type":"select"}]});
        let outbounds: Vec<Arc<dyn Outbound>> = vec![Arc::new(Marker("a")), Arc::new(Marker("b"))];
        let direct: Arc<dyn Outbound> = Arc::new(Marker("direct"));
        let target = Target {
            host: "127.0.0.1".into(),
            port: 53,
        };
        for kind in ["select", "fallback", "latency"] {
            value["groups"][0]["type"] = json!(kind);
            if kind != "select" {
                value["groups"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("selected");
            }
            let config: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
            Engine::new(&config).unwrap();
            auto_group::slot("dns-group-test").set(None);
            let group = resolve(&config, &outbounds, &direct, "DNS-GROUP-TEST").unwrap();
            let expected = if kind == "select" { 1 } else { 0 };
            assert!(Arc::ptr_eq(
                &group.selected_outbound().unwrap(),
                &outbounds[expected]
            ));
            auto_group::slot("dns-group-test").set(Some("B"));
            assert!(
                group
                    .connect_tcp(&target, Exit::default())
                    .await
                    .err()
                    .unwrap()
                    .to_string()
                    .contains('b')
            );
            assert!(
                group
                    .udp_session(Exit::default())
                    .await
                    .err()
                    .unwrap()
                    .to_string()
                    .contains('b')
            );
            if kind != "select" {
                auto_group::slot("dns-group-test").set(Some("removed"));
                assert!(Arc::ptr_eq(
                    &group.selected_outbound().unwrap(),
                    &outbounds[0]
                ));
            }
        }
        value["groups"][0]["source"] = json!("manual");
        value["groups"][0]["members"] = json!([]);
        let config: ProxyConfig = crate::fixtures::parse(value).unwrap();
        let empty = resolve(&config, &outbounds, &direct, "dns-group-test").unwrap();
        assert!(empty.connect_tcp(&target, Exit::default()).await.is_err());
        assert!(empty.udp_session(Exit::default()).await.is_err());
        assert!(resolve(&config, &outbounds, &direct, "missing").is_err());
    }
    #[tokio::test]
    async fn dns_balancing_pins_selected_member_and_filters_health() {
        let config: ProxyConfig = crate::fixtures::parse(json!({"proxies":[{"name":"a","type":"socks5","server":"localhost","port":1080},{"name":"b","type":"socks5","server":"localhost","port":1081}],"groups":[{"name":"dns-balance-test","type":"load-balance","strategy":"round-robin","source":{"type":"all"}}]})).unwrap();
        let members: Vec<Arc<dyn Outbound>> = vec![Arc::new(Marker("a")), Arc::new(Marker("b"))];
        let direct: Arc<dyn Outbound> = Arc::new(Marker("direct"));
        let group = resolve(&config, &members, &direct, "dns-balance-test").unwrap();
        let first = group.selected_outbound_for("dns.example").unwrap();
        assert!(Arc::ptr_eq(&first, &members[0]));
        assert!(Arc::ptr_eq(
            &group.selected_outbound_for("dns.example").unwrap(),
            &members[1]
        ));
        // Once a member is selected, this connection stays on it even if its health state changes.
        let mut down = auto_group::Health::default();
        for i in 0..3 {
            down.record(None, i);
        }
        auto_group::slot("dns-balance-test").publish_health(&[auto_group::Candidate {
            name: "a",
            health: &down,
            bandwidth: 0,
        }]);
        let target = Target {
            host: "127.0.0.1".into(),
            port: 53,
        };
        assert!(
            first
                .connect_tcp(&target, Exit::default())
                .await
                .err()
                .unwrap()
                .to_string()
                .contains('a')
        );
        for _ in 0..4 {
            assert!(Arc::ptr_eq(
                &group.selected_outbound_for("dns.example").unwrap(),
                &members[1]
            ));
        }
        let hash = GroupOutbound {
            loads: Vec::new(),
            slot: Some(Arc::new(auto_group::Slot::default())),
            strategy: Some(crate::BalanceStrategy::ConsistentHash),
            members: vec![
                ("a".into(), members[0].clone()),
                ("b".into(), members[1].clone()),
            ],
        };
        let chosen = hash.selected_outbound_for("DNS.EXAMPLE.").unwrap();
        assert!(Arc::ptr_eq(
            &chosen,
            &hash.selected_outbound_for("dns.example").unwrap()
        ));
    }
    #[tokio::test]
    async fn least_load_dns_fixes_member_and_counts_each_request_until_drop() {
        let config: ProxyConfig = crate::fixtures::parse(json!({"proxies":[{"id":"dns-load-a","name":"a","type":"socks5","server":"localhost","port":1080},{"id":"dns-load-b","name":"b","type":"socks5","server":"localhost","port":1081}],"groups":[{"name":"dns-load-test","type":"load-balance","strategy":"least-load","source":{"type":"all"}}]})).unwrap();
        let members: Vec<Arc<dyn Outbound>> = vec![Arc::new(Marker("a")), Arc::new(Marker("b"))];
        let direct: Arc<dyn Outbound> = Arc::new(Marker("direct"));
        let group = resolve(&config, &members, &direct, "dns-load-test").unwrap();
        let identities = config.quality_identities();
        let first = group.selected_outbound_for("dns.example").unwrap();
        let guard = first.request_guard().unwrap();
        let second = group.selected_outbound_for("dns.example").unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        let other = second.request_guard().unwrap();
        for identity in &identities {
            let view = outbound::bandwidth::node(identity).snapshot(outbound::bandwidth::now());
            assert_eq!((view.active, view.pending), (1, 0));
        }
        drop(guard);
        assert!(Arc::ptr_eq(
            &group.selected_outbound_for("dns.example").unwrap(),
            &first
        ));
        drop(other);
        for identity in &identities {
            assert_eq!(
                outbound::bandwidth::node(identity)
                    .snapshot(outbound::bandwidth::now())
                    .active,
                0
            );
        }
    }

    #[tokio::test]
    async fn dns_group_fails_over_only_when_submission_proves_target_was_unattempted() {
        use outbound::submission::{State, StatusCode, UnprocessedTransport, advance};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Primary<F>(F);
        impl<F: Fn() -> outbound::Error + Send + Sync> Outbound for Primary<F> {
            fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> Connecting<'a> {
                Box::pin(async move { Err((self.0)()) })
            }
            fn udp_session<'a>(&'a self, _: Exit) -> UdpConnecting<'a> {
                Box::pin(async { Err(outbound::Error::Unsupported) })
            }
        }

        struct Backup(Arc<AtomicUsize>);
        impl Outbound for Backup {
            fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> Connecting<'a> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(Box::new(tokio::io::empty()) as outbound::BoxStream) })
            }
            fn udp_session<'a>(&'a self, _: Exit) -> UdpConnecting<'a> {
                Box::pin(async { Err(outbound::Error::Unsupported) })
            }
        }

        let config: ProxyConfig = crate::fixtures::parse(json!({
            "proxies": [
                {"name": "a", "type": "socks5", "server": "localhost", "port": 1080},
                {"name": "b", "type": "socks5", "server": "localhost", "port": 1081}
            ],
            "groups": [
                {"name": "dns-failover-test", "type": "fallback", "source": {"type": "all"}}
            ]
        }))
        .unwrap();
        auto_group::slot("dns-failover-test").set(Some("a"));
        let direct: Arc<dyn Outbound> = Arc::new(Marker("direct"));
        let target = Target {
            host: "127.0.0.1".into(),
            port: 53,
        };

        let run_case = |f: Box<dyn Fn() -> outbound::Error + Send + Sync>| {
            let config = config.clone();
            let direct = direct.clone();
            let target = target.clone();
            async move {
                let hits = Arc::new(AtomicUsize::new(0));
                let outbounds: Vec<Arc<dyn Outbound>> =
                    vec![Arc::new(Primary(f)), Arc::new(Backup(hits.clone()))];
                let group = resolve(&config, &outbounds, &direct, "dns-failover-test").unwrap();
                let res = group.connect_tcp(&target, Exit::default()).await;
                (res.is_ok(), hits.load(Ordering::SeqCst))
            }
        };

        // Allowed failovers: pre-submission failure, Direct transport refusal, Draining/ProxyFailed with NO_TARGET_ATTEMPT.
        assert_eq!(
            run_case(Box::new(|| {
                advance(State::NotSubmitted);
                outbound::Error::Connect(std::io::ErrorKind::ConnectionRefused.into())
            }))
            .await,
            (true, 1)
        );
        assert_eq!(
            run_case(Box::new(|| {
                advance(State::PossiblySubmitted);
                outbound::Error::Connect(
                    UnprocessedTransport::new("Direct H2 REFUSED_STREAM")
                        .into_io_error(std::io::ErrorKind::ConnectionRefused),
                )
            }))
            .await,
            (true, 1)
        );
        for code in [StatusCode::Draining, StatusCode::ProxyFailed] {
            assert_eq!(
                run_case(Box::new(move || {
                    advance(State::PossiblySubmitted);
                    outbound::Error::Connect(code.rejection(true))
                }))
                .await,
                (true, 1)
            );
        }

        // Forbidden failovers: missing NO_TARGET_ATTEMPT, AuthRevoked, PolicyDenied, target fault, timeout, or Confirmed.
        for err_fn in [
            Box::new(|| {
                advance(State::PossiblySubmitted);
                outbound::Error::Connect(StatusCode::ProxyFailed.rejection(false))
            }) as Box<dyn Fn() -> outbound::Error + Send + Sync>,
            Box::new(|| {
                advance(State::PossiblySubmitted);
                outbound::Error::Connect(StatusCode::AuthRevoked.rejection(true))
            }),
            Box::new(|| {
                advance(State::PossiblySubmitted);
                outbound::Error::Connect(StatusCode::PolicyDenied.rejection(true))
            }),
            Box::new(|| {
                advance(State::PossiblySubmitted);
                outbound::Error::Connect(StatusCode::Refused.rejection(true))
            }),
            Box::new(|| {
                advance(State::PossiblySubmitted);
                outbound::Error::Connect(std::io::ErrorKind::TimedOut.into())
            }),
            Box::new(|| {
                advance(State::Confirmed);
                outbound::Error::Connect(StatusCode::ProxyFailed.rejection(true))
            }),
        ] {
            assert_eq!(run_case(err_fn).await, (false, 0));
        }
    }
}
