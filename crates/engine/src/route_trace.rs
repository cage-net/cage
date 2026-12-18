//! Record route traces only at decision time; static rule text and outbound chains are shared within an engine generation.
use crate::{ProxyConfig, Route};
use flow::{RouteHop, RoutePolicy, RouteTrace, TagAssignment};
use policy::{Policy, rule};
use std::{collections::HashMap, sync::Arc};

pub(crate) struct Recorder {
    chains: Vec<Arc<[RouteHop]>>,
    groups: Vec<Option<(Arc<str>, Arc<str>)>>,
    tags: Vec<Vec<Arc<TagAssignment>>>,
    direct: Arc<[RouteHop]>,
    pass: Arc<[RouteHop]>,
    blocked: Arc<[RouteHop]>,
}
impl Recorder {
    pub fn new(
        config: &ProxyConfig,
        policy: &Policy,
        protocols: &[outbound::QualityIdentity],
        rule_texts: &[String],
    ) -> Self {
        let nodes: Vec<_> = config
            .proxies
            .iter()
            .map(|p| (&p.name, p.dialer.as_deref()))
            .chain(
                config
                    .endpoints
                    .iter()
                    .map(|p| (&p.name, p.dialer.as_deref())),
            )
            .collect();
        let indices: HashMap<_, _> = nodes
            .iter()
            .enumerate()
            .map(|(i, (name, _))| (name.to_lowercase(), i))
            .collect();
        let chains = (0..nodes.len())
            .map(|start| {
                let mut result = Vec::new();
                let mut current = Some(start);
                // Cycles and the 64-hop limit were already validated when building outbounds; record hop names along the fixed dependency chain for this generation.
                while let Some(i) = current {
                    if result.len() >= 64 {
                        break;
                    }
                    let protocol =
                        protocols
                            .get(i)
                            .map(|p| p.protocol.clone())
                            .unwrap_or_else(|| {
                                serde_json::to_value(
                                    &config.endpoints[i - config.proxies.len()].kind,
                                )
                                .expect("endpoint should serialize")["type"]
                                    .as_str()
                                    .expect("endpoint should have type")
                                    .to_owned()
                            });
                    result.push(RouteHop {
                        name: nodes[i].0.as_str().into(),
                        protocol: protocol.into(),
                    });
                    current = nodes[i]
                        .1
                        .filter(|n| !n.eq_ignore_ascii_case("DIRECT"))
                        .and_then(|n| indices.get(&n.to_lowercase()).copied());
                }
                Arc::from(result)
            })
            .collect();
        let mut targets: Vec<String> = if config
            .routing
            .as_ref()
            .is_some_and(|r| r.mode != crate::RoutingMode::Rule)
        {
            Vec::new()
        } else {
            rule_texts.iter()
                .filter_map(|s| rule::Expression::parse(s).ok().map(|(_, t)| t.to_owned()))
                .collect()
        };
        let default = config
            .routing
            .as_ref()
            .and_then(|r| match r.mode {
                crate::RoutingMode::Global => r.global.outbound.as_deref(),
                crate::RoutingMode::Direct => r.direct.outbound.as_deref(),
                crate::RoutingMode::Rule => None,
            })
            .unwrap_or("DIRECT");
        targets.push(default.into());
        let groups = targets
            .iter()
            .map(|target| {
                config
                    .proxy_groups
                    .iter()
                    .find(|g| g.name.eq_ignore_ascii_case(target))
                    .map(|g| {
                        let kind =
                            serde_json::to_string(&g.kind).expect("group type should serialize");
                        (
                            Arc::from(g.name.as_str()),
                            Arc::from(kind.trim_matches('"')),
                        )
                    })
            })
            .collect();
        let tags = policy.classifier.iter().map(|classification| {
            let label: Arc<str> = classification.label.as_str().into();
            classification.set.iter().map(|(key, value)| Arc::new(TagAssignment {
                rule: label.clone(),
                key: key.as_str().into(),
                value: value.clone(),
            })).collect()
        }).collect();
        Self {
            chains,
            groups,
            tags,
            direct: Arc::from([RouteHop {
                name: "DIRECT".into(),
                protocol: "direct".into(),
            }]),
            pass: Arc::from([RouteHop {
                name: "PASS".into(),
                protocol: "direct".into(),
            }]),
            blocked: Arc::from([]),
        }
    }
    pub fn record(&self, route: Route, evaluation: &policy::Evaluation) -> Arc<RouteTrace> {
        let outbounds = self.outbounds(route);
        let index = evaluation.matched.unwrap_or(self.groups.len() - 1);
        let policy = self
            .groups
            .get(index)
            .and_then(|g| g.as_ref())
            .map(|(name, kind)| RoutePolicy {
                name: name.clone(),
                kind: kind.clone(),
                selected: outbounds.first().map(|hop| hop.name.clone()),
            });
        Arc::new(RouteTrace {
            tag_rules: evaluation
                .assignments
                .iter()
                .flat_map(|&index| self.tags[index].iter().cloned())
                .take(64)
                .collect(),
            policy,
            outbounds,
            complete: !evaluation.assignments_truncated,
        })
    }
    pub fn outbounds(&self, route: Route) -> Arc<[RouteHop]> {
        match route {
            Route::Proxy(i) => self.chains[i].clone(),
            Route::Direct => self.direct.clone(),
            Route::Pass => self.pass.clone(),
            Route::Block => self.blocked.clone(),
        }
    }
}

#[cfg(test)]
#[path = "route_trace_tests.rs"]
mod tests;
