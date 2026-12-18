use crate::ProxyNode;
use crate::config::{label_error, node_name_error};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupType {
    #[default]
    Select,
    /// Use the first healthy member in order.
    Fallback,
    /// Use the member with the lowest probed latency.
    Latency,
    /// Distribute connections across healthy members.
    LoadBalance,
}

impl GroupType {
    /// Whether background member health checks are required.
    pub fn is_auto(self) -> bool {
        !matches!(self, Self::Select)
    }
}

/// Scheduling strategy for load-balance groups.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BalanceStrategy {
    #[default]
    ConsistentHash,
    RoundRobin,
    LeastLoad,
}

/// Health-check settings for automatic selection groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupCheck {
    pub url: String,
    pub expected_status: u16,
    pub interval_seconds: u64,
}

impl Default for GroupCheck {
    fn default() -> Self {
        Self {
            url: "https://www.gstatic.com/generate_204".into(),
            expected_status: 204,
            interval_seconds: 300,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupFilter {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "camelCase", deny_unknown_fields)]
pub enum GroupSource {
    All,
    Manual { members: Vec<String> },
    Filter { filter: GroupFilter },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct ProxyGroup {
    pub name: String,
    /// Icon identifier for display in the management UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(rename = "type", default)]
    pub kind: GroupType,
    #[serde(flatten)]
    pub source: GroupSource,
    /// Currently selected member for manual select groups; unused by automatic groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    /// Health-check settings for automatic groups; uses defaults when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<GroupCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<BalanceStrategy>,
}

impl ProxyGroup {
    /// Manual members preserve their listed order; other sources follow proxy list order. Values within a field are ORed; different fields are ANDed.
    pub fn members<'a>(&self, proxies: &'a [ProxyNode]) -> Vec<&'a ProxyNode> {
        match &self.source {
            GroupSource::All => proxies.iter().collect(),
            GroupSource::Manual { members } => members
                .iter()
                .filter_map(|name| proxies.iter().find(|proxy| same(&proxy.name, name)))
                .collect(),
            GroupSource::Filter { filter } => proxies
                .iter()
                .filter(|proxy| {
                    (filter.countries.is_empty()
                        || proxy.country.as_ref().is_some_and(|country| {
                            filter
                                .countries
                                .iter()
                                .any(|candidate| same(candidate, country))
                        }))
                        && (filter.tags.is_empty()
                            || filter
                                .tags
                                .iter()
                                .any(|tag| proxy.tags.iter().any(|candidate| same(candidate, tag))))
                })
                .collect(),
        }
    }

    pub fn selected_proxy<'a>(&self, proxies: &'a [ProxyNode]) -> Option<&'a ProxyNode> {
        let members = self.members(proxies);
        members
            .iter()
            .copied()
            .find(|proxy| {
                self.selected
                    .as_ref()
                    .is_some_and(|selected| same(&proxy.name, selected))
            })
            .or_else(|| members.first().copied())
    }

    pub(crate) fn normalize_selection(&mut self, proxies: &[ProxyNode]) {
        self.selected = if self.kind.is_auto() {
            None
        } else {
            self.selected_proxy(proxies).map(|proxy| proxy.name.clone())
        };
    }

    /// Effective health-check settings for an automatic group.
    pub fn check(&self) -> GroupCheck {
        self.check.clone().unwrap_or_default()
    }

    pub(crate) fn validate(&self, proxies: &[ProxyNode]) -> Result<(), String> {
        if let Some(error) = node_name_error(&self.name, "Proxy group") {
            return Err(error);
        }
        if self.strategy.is_some() && !matches!(self.kind, GroupType::LoadBalance) {
            return Err(format!(
                "Proxy group '{}': strategy is only supported for load-balance groups",
                self.name
            ));
        }
        if let Some(check) = &self.check {
            if !self.kind.is_auto() {
                return Err(format!(
                    "Proxy group '{}': manual select groups cannot configure check",
                    self.name
                ));
            }
            crate::link_check::validate_url(&check.url)
                .map_err(|error| format!("Proxy group '{}' check URL: {error}", self.name))?;
            if !(30..=3600).contains(&check.interval_seconds) {
                return Err(format!(
                    "Proxy group '{}' check interval must be between 30 and 3600 seconds",
                    self.name
                ));
            }
            if !(200..=299).contains(&check.expected_status) {
                return Err(format!(
                    "Proxy group '{}' expected status code must be between 200 and 299",
                    self.name
                ));
            }
        }
        let unique = |values: &[String], what: &str| -> Result<(), String> {
            let mut seen = HashSet::new();
            for value in values {
                if let Some(error) = label_error(value, what) {
                    return Err(error);
                }
                if !seen.insert(value.to_lowercase()) {
                    return Err(format!(
                        "Proxy group '{}' has duplicate {what}: {value}",
                        self.name
                    ));
                }
            }
            Ok(())
        };
        match &self.source {
            GroupSource::All => {}
            GroupSource::Manual { members } => {
                unique(members, "member")?;
                for member in members {
                    if !proxies.iter().any(|proxy| same(&proxy.name, member)) {
                        return Err(format!(
                            "Proxy group '{}' member does not exist: {member}",
                            self.name
                        ));
                    }
                }
            }
            GroupSource::Filter { filter } => {
                unique(&filter.tags, "tag")?;
                unique(&filter.countries, "country or region")?;
                for country in &filter.countries {
                    if country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_alphabetic())
                    {
                        return Err(format!(
                            "Proxy group '{}' has invalid country or region code: {country}",
                            self.name
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{Engine, LiveEngine, ProxyConfig, Route};
    use flow::{Endpoint, FlowDescriptor, NetworkContext, Transport};
    use serde_json::{Value, json};
    use std::sync::Arc;

    fn config(group: Value) -> ProxyConfig {
        crate::fixtures::parse(json!({"rules":["MATCH,work"],"proxies":[{"name":"hk","type":"socks5","server":"localhost","port":1080,"country":"HK","tags":["work"]},{"name":"jp","type":"socks5","server":"localhost","port":1081,"country":"JP","tags":["work","backup"]},{"name":"us","type":"socks5","server":"localhost","port":1082,"country":"US","tags":["backup"]},{"name":"unknown","type":"socks5","server":"localhost","port":1083}],"groups":[group]})).unwrap()
    }

    fn flow() -> FlowDescriptor {
        FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 1,
            transport: Transport::Tcp,
            source: None,
            destination: Endpoint {
                host: "1.1.1.1".into(),
                port: 443,
            },
            domain: None,
            domain_source: None,
            query_domain: None,
            tags: Default::default(),
            protocol: None,
            application: None,
            network: NetworkContext {
                interface: None,
                interface_type: None,
                service: None,
                is_bound: None,
            },
            inbound: None,
        }
    }

    #[test]
    fn group_sources_preserve_order_and_filter_with_and_between_fields() {
        for (source, expected) in [
            (
                json!({"source":{"type":"all"},"type":"select"}),
                vec!["hk", "jp", "us", "unknown"],
            ),
            (
                json!({"source":{"type":"manual","members":["US","hk"]},"type":"select"}),
                vec!["us", "hk"],
            ),
            (
                json!({"source":{"type":"filter","countries":["hk","JP"],"tags":["BACKUP","other"]},"type":"select"}),
                vec!["jp"],
            ),
            (
                json!({"source":{"type":"filter","tags":["work","backup"]},"type":"select"}),
                vec!["hk", "jp", "us"],
            ),
            (
                json!({"source":{"type":"filter"},"type":"select"}),
                vec!["hk", "jp", "us", "unknown"],
            ),
        ] {
            let mut group = source;
            group["name"] = json!("work");
            let config = config(group);
            config.validate().unwrap();
            let names: Vec<_> = config.proxy_groups[0]
                .members(&config.proxies)
                .into_iter()
                .map(|proxy| proxy.name.as_str())
                .collect();
            assert_eq!(names, expected);
        }
    }

    #[test]
    fn group_selection_resolves_to_real_outbound_and_old_flows_keep_snapshot() {
        let first =
            config(json!({"name":"work","type":"select","source":{"type":"all"},"selected":"JP"}));
        let live = LiveEngine::new(Arc::new(Engine::new(&first).unwrap()), 1);
        let old = live.snapshot();
        assert_eq!(old.engine.decide(&flow()), Route::Proxy(1));
        assert_eq!(old.engine.proxy_name(1), Some("jp"));
        let next =
            config(json!({"name":"work","source":{"type":"all"},"selected":"us","type":"select"}));
        live.publish(Arc::new(Engine::new(&next).unwrap()), 2);
        assert_eq!(old.engine.decide(&flow()), Route::Proxy(1));
        assert_eq!(
            live.snapshot().engine.decide_with_rule(&flow()),
            (Route::Proxy(2), Some("MATCH,work"))
        );
    }

    #[test]
    fn removed_selection_falls_back_and_empty_groups_block_tcp_and_udp() {
        let config = config(
            json!({"name":"work","source":{"type":"filter","countries":["JP"]},"selected":"hk","type":"select"}),
        );
        assert_eq!(config.proxy_groups[0].selected.as_deref(), Some("jp"));
        let mut empty = serde_json::to_value(&config).unwrap();
        empty["groups"][0]["source"]["countries"] = json!(["DE"]);
        let empty: ProxyConfig = crate::fixtures::parse(empty).unwrap();
        assert!(empty.proxy_groups[0].selected.is_none());
        let engine = Engine::new(&empty).unwrap();
        for transport in [Transport::Tcp, Transport::Udp] {
            let mut flow = flow();
            flow.transport = transport;
            assert_eq!(engine.decide(&flow), Route::Block);
        }
    }

    #[test]
    fn group_validation_rejects_conflicts_missing_members_and_invalid_filters() {
        for group in [
            json!({"name":"HK","source":{"type":"all"},"type":"select"}),
            json!({"name":"DIRECT","source":{"type":"all"},"type":"select"}),
            json!({"name":"work","source":{"type":"manual","members":["work"]},"type":"select"}),
            json!({"name":"work","source":{"type":"manual","members":["hk","HK"]},"type":"select"}),
            json!({"name":"work","source":{"type":"filter","countries":["Japan"]},"type":"select"}),
            json!({"name":"work","source":{"type":"filter","tags":["work","WORK"]},"type":"select"}),
        ] {
            assert!(config(group).validate().is_err());
        }
        let config = config(
            json!({"name":"work","source":{"type":"filter","countries":["JP"]},"type":"select"}),
        );
        let saved = serde_json::to_value(&config).unwrap();
        let restored: ProxyConfig = crate::fixtures::parse(saved).unwrap();
        assert_eq!(restored.proxy_groups[0].selected.as_deref(), Some("jp"));
        restored.validate().unwrap();
    }

    #[test]
    fn auto_groups_route_to_registered_member_without_rebuilding() {
        let config = config(
            json!({"name":"work","type":"fallback","source":{"type":"filter","tags":["work"]}}),
        );
        assert!(config.proxy_groups[0].selected.is_none());
        let slot = crate::auto_group::slot("work");
        slot.set(None);
        let engine = Engine::new(&config).unwrap();
        // Falls back to the first member before a selection is made.
        assert_eq!(engine.decide(&flow()), Route::Proxy(0));
        slot.set(Some("JP"));
        assert_eq!(engine.decide(&flow()), Route::Proxy(1));
        // A member not in the group is treated as unselected.
        slot.set(Some("us"));
        assert_eq!(engine.decide(&flow()), Route::Proxy(0));
        slot.set(None);
        // Policy revision does not change when the active member changes.
        let policy = config.policy().unwrap();
        assert_eq!(
            policy.rules[0].action,
            policy::Decision::Proxy {
                outbound: "work".into()
            }
        );
    }

    #[test]
    fn group_checks_are_validated_for_auto_groups_only() {
        let checked = |kind: &str, check: Value| {
            let config:ProxyConfig = serde_json::from_value(json!({"groups":[{"name":"work","type":kind,"source":{"type":"all"},"check":check}]})).map_err(|e|e.to_string())?;
            config.validate()
        };
        assert!(checked("latency", json!({})).is_ok());
        assert!(checked("select", json!({})).unwrap_err().contains("check"));
        assert!(
            checked("fallback", json!({"intervalSecs":10}))
                .unwrap_err()
                .contains("30")
        );
        assert!(checked("fallback", json!({"url":"http://example.com"})).is_err());
        assert!(checked("fallback", json!({"expectedStatus":301})).is_err());
    }
    #[test]
    fn balancing_routes_and_preview_do_not_consume_round_robin() {
        let mut config = config(
            json!({"name":"balance-engine-test","type":"load-balance","strategy":"round-robin","source":{"type":"manual","members":["hk","jp"]}}),
        );
        config.rules = vec![
            "PROTOCOL,tls,balance-engine-test".into(),
            "MATCH,balance-engine-test".into(),
        ];
        let engine = Engine::new(&config).unwrap();
        let flow = flow();
        for _ in 0..5 {
            assert!(!engine.depends_on_protocol(&flow));
        }
        assert_eq!(engine.decide(&flow), Route::Proxy(0));
        assert_eq!(engine.decide(&flow), Route::Proxy(1));
        assert_eq!(engine.decide(&flow), Route::Proxy(0));
        let mut down = crate::auto_group::Health::default();
        for i in 0..3 {
            down.record(None, i);
        }
        crate::auto_group::slot("balance-engine-test").publish_health(&[
            crate::auto_group::Candidate {
                name: "hk",
                health: &down,
                bandwidth: 0,
            },
        ]);
        for _ in 0..4 {
            assert_eq!(engine.decide(&flow), Route::Proxy(1));
        }
        let saved = serde_json::to_value(&config).unwrap();
        assert_eq!(saved["groups"][0]["strategy"], "round-robin");
        assert!(config.proxy_groups[0].selected.is_none());
        let invalid = super::ProxyGroup {
            strategy: Some(super::BalanceStrategy::RoundRobin),
            kind: super::GroupType::Select,
            ..config.proxy_groups[0].clone()
        };
        assert!(invalid.validate(&config.proxies).is_err());
    }
    #[test]
    fn balance_hash_uses_domain_across_ports_and_empty_groups_block() {
        let mut config = config(
            json!({"name":"balance-hash-test","type":"load-balance","source":{"type":"manual","members":["hk","jp"]}}),
        );
        config.rules = vec!["MATCH,balance-hash-test".into()];
        let engine = Engine::new(&config).unwrap();
        let mut descriptor = flow();
        descriptor.domain = Some("EXAMPLE.COM.".into());
        let selected = engine.decide(&descriptor);
        descriptor.domain = Some("example.com".into());
        descriptor.destination.host = "203.0.113.19".into();
        descriptor.destination.port = 8443;
        descriptor.transport = Transport::Udp;
        assert_eq!(
            engine.decide_with_rule(&descriptor),
            (selected, Some("MATCH,balance-hash-test"))
        );
        for strategy in [
            super::BalanceStrategy::ConsistentHash,
            super::BalanceStrategy::RoundRobin,
        ] {
            config.proxy_groups[0].source = super::GroupSource::Manual {
                members: Vec::new(),
            };
            config.proxy_groups[0].strategy = Some(strategy);
            let empty = Engine::new(&config).unwrap();
            for transport in [Transport::Tcp, Transport::Udp] {
                descriptor.transport = transport;
                assert_eq!(empty.decide(&descriptor), Route::Block);
            }
        }
    }
}

impl serde::Serialize for ProxyGroup {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct Normalized<'a>(#[serde(with = "ProxyGroup")] &'a ProxyGroup);
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(Normalized(self)).map_err(serde::ser::Error::custom)?,
        );
        config_model::v1::convert::group_encode(&mut value);
        let document: config_model::v1::Group =
            serde_json::from_value(serde_json::Value::Object(value))
                .map_err(serde::ser::Error::custom)?;
        document.serialize(serializer)
    }
}
impl<'de> serde::Deserialize<'de> for ProxyGroup {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let document = config_model::v1::Group::deserialize(deserializer)?;
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(document).map_err(serde::de::Error::custom)?,
        );
        config_model::v1::convert::group_decode(&mut value);
        Self::deserialize(serde_json::Value::Object(value)).map_err(serde::de::Error::custom)
    }
}
