//! Routing modes and DNS resolution overrides; saved configs do not flatten inheritance.
use super::{EndpointKind, ProxyConfig};
use crate::{ProxyGroup, ProxyNode};
use policy::Decision;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    Global,
    #[default]
    Rule,
    Direct,
}

impl RoutingMode {
    pub fn label(self) -> Option<&'static str> {
        match self {
            Self::Global => Some("Global mode"),
            Self::Rule => None,
            Self::Direct => Some("Direct mode"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Routing {
    pub mode: RoutingMode,
    pub global: OutboundMode,
    pub rule: RuleMode,
    pub direct: OutboundMode,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct OutboundMode {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsOverride>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleMode {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsOverride>,
}

/// Mode overrides apply only to resolution settings; listen, hijack, and Fake IP are configured in base DNS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<Vec<dns::Upstream>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing: Option<DnsRoutingOverride>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_inflight: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsRoutingOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<dns::RoutingMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<dns::RoutingRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<Vec<String>>,
}

impl Routing {
    pub(crate) fn dns(&self) -> Option<&DnsOverride> {
        match self.mode {
            RoutingMode::Global => self.global.dns.as_ref(),
            RoutingMode::Rule => self.rule.dns.as_ref(),
            RoutingMode::Direct => self.direct.dns.as_ref(),
        }
    }

    pub(crate) fn decision(&self, config: &ProxyConfig) -> Result<Option<Decision>, String> {
        // Always validate configured outbounds so renames or deletions do not leave dangling references.
        for (settings, direct) in [(&self.global, false), (&self.direct, true)] {
            if let Some(name) = &settings.outbound {
                let exists = if direct {
                    name.eq_ignore_ascii_case("DIRECT")
                        || config.endpoints.iter().any(|endpoint| {
                            endpoint.name.eq_ignore_ascii_case(name)
                                && matches!(endpoint.kind, EndpointKind::Interface { .. })
                        })
                } else {
                    config
                        .outbound_names()
                        .any(|candidate| candidate.eq_ignore_ascii_case(name))
                        || config
                            .proxy_groups
                            .iter()
                            .any(|group| group.name.eq_ignore_ascii_case(name))
                };
                if !exists {
                    return Err(if direct {
                        format!(
                            "Direct mode outbound '{name}' must be DIRECT or a configured interface endpoint"
                        )
                    } else {
                        format!(
                            "Global mode outbound '{name}' does not exist; choose a proxy, endpoint, or proxy group"
                        )
                    });
                }
            }
        }
        let name = match self.mode {
            RoutingMode::Rule => return Ok(None),
            RoutingMode::Global => self
                .global
                .outbound
                .as_deref()
                .ok_or("Please select an outbound for Global mode")?,
            RoutingMode::Direct => self.direct.outbound.as_deref().unwrap_or("DIRECT"),
        };
        if name.eq_ignore_ascii_case("DIRECT") {
            return Ok(Some(Decision::Direct));
        }
        if let Some(group) = config
            .proxy_groups
            .iter()
            .find(|group| !group.kind.is_auto() && group.name.eq_ignore_ascii_case(name))
        {
            return Ok(Some(group.selected_proxy(&config.proxies).map_or(
                Decision::Block,
                |proxy| Decision::Proxy {
                    outbound: proxy.name.clone(),
                },
            )));
        }
        Ok(Some(Decision::Proxy {
            outbound: name.to_owned(),
        }))
    }
}

impl ProxyConfig {
    pub(crate) fn apply_mode_dns(&mut self) -> Result<(), String> {
        let Some(patch) = self.routing.as_ref().and_then(Routing::dns) else {
            return Ok(());
        };
        let replace_routing = patch
            .routing
            .as_ref()
            .and_then(|routing| routing.mode)
            .zip(
                self.dns
                    .as_ref()
                    .and_then(|dns| dns.routing.as_ref())
                    .map(|routing| routing.mode),
            )
            .is_some_and(|(next, current)| next != current);
        let patch = serde_json::to_value(patch).map_err(|error| error.to_string())?;
        if self.dns.is_none() && patch.as_object().is_some_and(|fields| fields.is_empty()) {
            return Ok(());
        }
        let mut document = self
            .dns
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|error| error.to_string())?
            .unwrap_or_else(|| serde_json::json!({}));
        // DNS routing is a tagged document variant. Changing its mode must not
        // carry rules or fallback from the old variant into the new one.
        if replace_routing && let Some(fields) = document.as_object_mut() {
            fields.remove("routing");
        }
        super::platforms::merge(&mut document, &patch);
        self.dns = Some(
            serde_json::from_value(document)
                .map_err(|error| format!("Invalid DNS configuration for current mode: {error}"))?,
        );
        Ok(())
    }
}

impl ProxyConfig {
    /// Evaluate the DNS routing and Fake IP policy matched by a domain in the given scope (`None` for the base default).
    pub fn detect_dns(
        &self,
        mode: Option<RoutingMode>,
        domain: &str,
    ) -> Result<dns::Detection, String> {
        self.detect_dns_query(mode, domain, "A")
    }

    pub fn detect_dns_query(
        &self,
        mode: Option<RoutingMode>,
        domain: &str,
        record_type: &str,
    ) -> Result<dns::Detection, String> {
        let mut config = self.clone();
        match mode {
            None => config.routing = None,
            Some(mode) => {
                config.routing.get_or_insert_with(Default::default).mode = mode;
                config.apply_mode_dns()?;
            }
        }
        let dns = config.dns.as_ref().ok_or("DNS is not enabled")?;
        let exempt = crate::engine::server_hosts(&config);
        let files = crate::providers::geo_data_files(&config)?;
        dns::detect_query_with_geo(dns, domain, record_type, &exempt, &files)
    }

    /// Build the cross-platform quick-switch summary (for iOS Live Activities, Android notifications/tiles, desktop tray, and CLI).
    ///
    /// Call `effective()` beforehand so platform overrides and provider resources are expanded.
    pub fn quick_switch(&self, preferred_rule_group: Option<&str>) -> QuickSwitchSummary {
        let mode = self
            .routing
            .as_ref()
            .map_or(RoutingMode::Rule, |routing| routing.mode);
        let remote_titles = self.provider_proxy_titles();
        let manual_groups: Vec<&ProxyGroup> = self
            .proxy_groups
            .iter()
            .filter(|group| !group.kind.is_auto())
            .collect();
        let (default_group, default_from_fallback, last_match_group) =
            self.resolve_default_rule_group(&manual_groups);

        let global_options = self.build_global_quick_options(&remote_titles);
        let has_global_outbound = !global_options.is_empty();

        let (scope, selected, selected_country, options) = match mode {
            RoutingMode::Rule => {
                let preferred = preferred_rule_group
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .and_then(|name| {
                        manual_groups
                            .iter()
                            .copied()
                            .find(|group| group.name.eq_ignore_ascii_case(name))
                    });
                let bound = preferred.map(|group| {
                    let from_fallback = last_match_group
                        .as_deref()
                        .is_some_and(|target| group.name.eq_ignore_ascii_case(target));
                    (group, from_fallback)
                }).or_else(|| default_group.map(|group| (group, default_from_fallback)));

                if let Some((group, from_fallback_rule)) = bound {
                    let members = group.members(&self.proxies);
                    let options: Vec<QuickSwitchOption> = members
                        .iter()
                        .map(|proxy| {
                            let raw_title = remote_titles
                                .get(proxy.name.as_str())
                                .copied()
                                .unwrap_or(proxy.name.as_str());
                            let (title, country) =
                                normalize_node_display(raw_title, proxy.country.as_deref());
                            QuickSwitchOption {
                                name: proxy.name.clone(),
                                title,
                                country,
                                is_group: false,
                            }
                        })
                        .collect();
                    let selected_proxy = group.selected_proxy(&self.proxies);
                    let selected = selected_proxy.map(|proxy| proxy.name.clone());
                    let selected_country = selected_proxy.and_then(|proxy| {
                        let raw_title = remote_titles
                            .get(proxy.name.as_str())
                            .copied()
                            .unwrap_or(proxy.name.as_str());
                        normalize_node_display(raw_title, proxy.country.as_deref()).1
                    });
                    (
                        QuickSwitchScope::RuleGroup {
                            group: group.name.clone(),
                            from_fallback_rule,
                        },
                        selected,
                        selected_country,
                        options,
                    )
                } else {
                    (
                        QuickSwitchScope::Unavailable {
                            reason: QuickSwitchUnavailableReason::NoManualGroup,
                        },
                        None,
                        None,
                        Vec::new(),
                    )
                }
            }
            RoutingMode::Global => {
                if global_options.is_empty() {
                    (
                        QuickSwitchScope::Unavailable {
                            reason: QuickSwitchUnavailableReason::NoGlobalOutbound,
                        },
                        None,
                        None,
                        Vec::new(),
                    )
                } else {
                    let configured = self
                        .routing
                        .as_ref()
                        .and_then(|routing| routing.global.outbound.as_deref())
                        .map(str::trim)
                        .filter(|name| !name.is_empty());
                    let matched = configured
                        .and_then(|target| {
                            global_options
                                .iter()
                                .find(|item| item.name.eq_ignore_ascii_case(target))
                        })
                        .or_else(|| global_options.first());
                    let selected = matched
                        .map(|item| item.name.clone())
                        .or_else(|| configured.map(str::to_owned));
                    let selected_country = matched.and_then(|item| item.country.clone());
                    (
                        QuickSwitchScope::GlobalOutbound,
                        selected,
                        selected_country,
                        global_options,
                    )
                }
            }
            RoutingMode::Direct => {
                let configured = self
                    .routing
                    .as_ref()
                    .and_then(|routing| routing.direct.outbound.as_deref())
                    .map(str::trim)
                    .filter(|name| !name.is_empty() && !name.eq_ignore_ascii_case("DIRECT"))
                    .map(str::to_owned);
                (QuickSwitchScope::Direct, configured, None, Vec::new())
            }
        };

        QuickSwitchSummary {
            mode,
            scope,
            selected,
            selected_country,
            options,
            manual_groups: manual_groups
                .iter()
                .map(|group| group.name.clone())
                .collect(),
            default_rule_group: default_group.map(|group| group.name.clone()),
            has_global_outbound,
        }
    }

    fn provider_proxy_titles(&self) -> HashMap<String, &str> {
        let mut map = HashMap::new();
        for (provider_id, resources) in &self.provider_resources {
            for node in &resources.proxies {
                let reference = format!(
                    "{provider_id}/{}",
                    node.id.as_deref().unwrap_or(&node.name)
                );
                map.insert(reference, node.name.as_str());
            }
        }
        map
    }

    fn resolve_default_rule_group<'a>(
        &self,
        manual_groups: &[&'a ProxyGroup],
    ) -> (Option<&'a ProxyGroup>, bool, Option<String>) {
        if manual_groups.is_empty() {
            return (None, false, None);
        }
        let mut last_match_outbound: Option<String> = None;
        let mut ref_counts = vec![0usize; manual_groups.len()];

        for entry in &self.rules {
            let Ok(Some(compiled)) = policy::rule::v1::compile_rule(entry) else {
                continue;
            };
            let is_match_rule = matches!(
                &compiled.when,
                policy::rule::Expression::And { expressions } if expressions.is_empty()
            );
            if let Decision::Proxy { outbound } = &compiled.action {
                if let Some(index) = manual_groups
                    .iter()
                    .position(|group| group.name.eq_ignore_ascii_case(outbound))
                {
                    ref_counts[index] += 1;
                }
                if is_match_rule {
                    last_match_outbound = Some(outbound.clone());
                }
            } else if is_match_rule {
                last_match_outbound = None;
            }
        }

        if let Some(target) = last_match_outbound.as_deref()
            && let Some(group) = manual_groups
                .iter()
                .copied()
                .find(|group| group.name.eq_ignore_ascii_case(target))
        {
            return (Some(group), true, Some(group.name.clone()));
        }

        if let Some((best_index, &count)) = ref_counts
            .iter()
            .enumerate()
            .max_by(|(idx_a, count_a), (idx_b, count_b)| {
                count_a.cmp(count_b).then_with(|| idx_b.cmp(idx_a))
            })
            && count > 0
        {
            return (Some(manual_groups[best_index]), false, None);
        }

        (Some(manual_groups[0]), false, None)
    }

    fn build_global_quick_options(
        &self,
        remote_titles: &HashMap<String, &str>,
    ) -> Vec<QuickSwitchOption> {
        let mut seen = HashSet::new();
        let mut options = Vec::new();
        for proxy in &self.proxies {
            if proxy.name.is_empty() || !seen.insert(proxy.name.to_lowercase()) {
                continue;
            }
            let raw_title = remote_titles
                .get(proxy.name.as_str())
                .copied()
                .unwrap_or(proxy.name.as_str());
            let (title, country) = normalize_node_display(raw_title, proxy.country.as_deref());
            options.push(QuickSwitchOption {
                name: proxy.name.clone(),
                title,
                country,
                is_group: false,
            });
        }
        for endpoint in &self.endpoints {
            if endpoint.name.is_empty() || !seen.insert(endpoint.name.to_lowercase()) {
                continue;
            }
            let (title, country) = normalize_node_display(&endpoint.name, None);
            options.push(QuickSwitchOption {
                name: endpoint.name.clone(),
                title,
                country,
                is_group: false,
            });
        }
        for group in &self.proxy_groups {
            if group.name.is_empty() || !seen.insert(group.name.to_lowercase()) {
                continue;
            }
            let inherited_country = (!group.kind.is_auto())
                .then(|| group.selected_proxy(&self.proxies))
                .flatten()
                .and_then(|proxy: &ProxyNode| {
                    let raw_title = remote_titles
                        .get(proxy.name.as_str())
                        .copied()
                        .unwrap_or(proxy.name.as_str());
                    normalize_node_display(raw_title, proxy.country.as_deref()).1
                });
            let (title, country) =
                normalize_node_display(&group.name, inherited_country.as_deref());
            options.push(QuickSwitchOption {
                name: group.name.clone(),
                title,
                country,
                is_group: true,
            });
        }
        options
    }
}

/// Active target scope for cross-platform quick-switch surfaces (lock-screen Live Activities, tray, Android notifications/tiles, CLI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum QuickSwitchScope {
    /// Rule mode: bound to a manual proxy group (defaulting to the target of the last enabled MATCH fallback rule).
    #[serde(rename_all = "camelCase")]
    RuleGroup {
        group: String,
        from_fallback_rule: bool,
    },
    /// Global mode: switches the global outbound directly.
    GlobalOutbound,
    /// Direct mode.
    Direct,
    /// No quick-switch target is available in the current mode (e.g., rule mode with no manual proxy groups).
    #[serde(rename_all = "camelCase")]
    Unavailable {
        reason: QuickSwitchUnavailableReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum QuickSwitchUnavailableReason {
    NoManualGroup,
    NoGlobalOutbound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickSwitchOption {
    /// Raw outbound/node identifier passed back to the switch API.
    pub name: String,
    /// Display title after stripping provider prefixes and flag emojis.
    pub title: String,
    /// Two-letter uppercase ISO 3166-1 alpha-2 country code (e.g., "HK", "JP") for consistent vector flag rendering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Whether this option is a proxy group.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_group: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickSwitchSummary {
    pub mode: RoutingMode,
    pub scope: QuickSwitchScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_country: Option<String>,
    #[serde(default)]
    pub options: Vec<QuickSwitchOption>,
    #[serde(default)]
    pub manual_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_rule_group: Option<String>,
    pub has_global_outbound: bool,
}

/// Strip flag emojis from a node name and extract a two-letter uppercase ISO country code; explicit `country` takes precedence.
pub fn normalize_node_display(raw: &str, explicit_country: Option<&str>) -> (String, Option<String>) {
    let chars: Vec<char> = raw.chars().collect();
    let mut flag_code: Option<String> = None;
    let mut stripped = String::with_capacity(raw.len());
    let mut idx = 0;
    while idx < chars.len() {
        let c1 = chars[idx] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&c1) && idx + 1 < chars.len() {
            let c2 = chars[idx + 1] as u32;
            if (0x1F1E6..=0x1F1FF).contains(&c2) {
                if flag_code.is_none() {
                    let a = (b'A' + (c1 - 0x1F1E6) as u8) as char;
                    let b = (b'A' + (c2 - 0x1F1E6) as u8) as char;
                    flag_code = Some(format!("{a}{b}"));
                }
                idx += 2;
                if idx < chars.len() && chars[idx] == '\u{FE0F}' {
                    idx += 1;
                }
                continue;
            }
        }
        stripped.push(chars[idx]);
        idx += 1;
    }

    let explicit = explicit_country
        .map(str::trim)
        .filter(|code| code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase);
    let resolved_country = explicit.or_else(|| flag_code.clone());
    let cleaned = stripped.trim();
    let display = if flag_code.is_some() {
        if cleaned.is_empty() {
            resolved_country
                .clone()
                .unwrap_or_else(|| raw.trim().to_owned())
        } else {
            cleaned.to_owned()
        }
    } else {
        raw.trim().to_owned()
    };
    (display, resolved_country)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Engine, Route};
    use serde_json::json;

    #[test]
    fn dns_inherits_nested_fields_and_preserves_saved_document() {
        let value = json!({"dns":{"listen":["127.0.0.1:5353"],"hijack":["udp:53"],"timeoutMs":1234,"routing":{"rules":[{"upstreams":["base"],"match":{"type":"domain.name","value":["example.com"]}}],"fallback":["base"],"mode":"dns-rules"},"upstreams":[{"name":"base","type":"udp","server":"127.0.0.1"}]},"routing":{"mode":"direct","direct":{"dns":{"maxInflight":12,"routing":{"rules":[],"fallback":["base"],"mode":"dns-rules"}}}}});
        let config: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
        let before = serde_json::to_value(&config).unwrap();
        let effective = config.effective().unwrap();
        let dns = effective.dns.as_ref().unwrap();
        assert_eq!(dns.timeout_ms, 1234);
        assert_eq!(dns.max_inflight, 12);
        assert_eq!(dns.listen.len(), 1);
        assert_eq!(dns.hijack, [dns::Hijack::Udp53]);
        assert!(dns.routing.as_ref().unwrap().rules.is_empty());
        assert_eq!(dns.routing.as_ref().unwrap().fallback, ["base"]);
        assert_eq!(serde_json::to_value(&config).unwrap(), before);
        assert_eq!(
            effective
                .effective()
                .unwrap()
                .dns
                .as_ref()
                .unwrap()
                .max_inflight,
            12
        );
        config.validate().unwrap();
    }

    #[test]
    fn dns_arrays_replace_and_stale_inherited_references_fail_validation() {
        let mut value = json!({"dns":{"routing":{"fallback":["old"],"mode":"dns-rules"},"upstreams":[{"name":"old","type":"system"}]},"routing":{"mode":"direct","direct":{"dns":{"upstreams":[{"name":"new","type":"system"}]}}}});
        let config: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
        assert!(config.validate().unwrap_err().contains("old"));
        value["routing"]["direct"]["dns"]["routing"] =
            json!({"fallback":["new"],"mode":"dns-rules"});
        let config: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
        config.validate().unwrap();
        value["routing"]["direct"]["dns"]["upstreams"] = json!([]);
        let err = crate::fixtures::parse(value)
            .unwrap()
            .validate()
            .unwrap_err();
        assert!(
            err.to_ascii_lowercase().contains("at least one"),
            "{err}"
        );
        for field in ["listen", "hijack", "fakeIp"] {
            assert!(
                crate::fixtures::parse(json!({"routing":{"direct":{"dns":{field:null}}}})).is_err()
            );
        }
    }

    #[test]
    fn platform_overrides_precede_mode_dns_and_old_configs_need_no_migration() {
        let old: ProxyConfig = crate::fixtures::parse(json!({"rules":["MATCH,DIRECT"]})).unwrap();
        assert!(old.routing.is_none());
        old.validate().unwrap();
        let config: ProxyConfig = crate::fixtures::parse(json!({"dns":{"timeoutMs":1000,"upstreams":[{"name":"base","type":"system"}]},"routing":{"mode":"rule","direct":{"dns":{"timeoutMs":3000}}},"platforms":{"linux":{"routing":{"mode":"direct"},"dns":{"timeoutMs":2000}}}}))
        .unwrap();
        assert_eq!(
            config
                .effective_for_platform("linux")
                .unwrap()
                .dns
                .as_ref()
                .unwrap()
                .timeout_ms,
            3000
        );
        assert_eq!(
            config
                .effective_for_platform("windows")
                .unwrap()
                .dns
                .as_ref()
                .unwrap()
                .timeout_ms,
            1000
        );
    }

    #[test]
    fn mode_routes_override_rules_and_validate_outlets() {
        let mut value = json!({"dns":{"hijack":["udp:53"],"upstreams":[{"name":"dns","type":"system"}]},"rules":["PROCESS-NAME,curl,PASS","MATCH,REJECT"],"routing":{"mode":"global","global":{"outbound":"GROUP"},"direct":{"outbound":"wired"}},"proxies":[{"name":"proxy","type":"socks5","server":"127.0.0.1","port":1080}],"endpoints":[{"name":"wired","type":"interface","interface":"en0"}],"groups":[{"name":"group","source":{"type":"all"},"type":"select"}]});
        let flow = flow::FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 0,
            transport: flow::Transport::Tcp,
            source: None,
            destination: flow::Endpoint {
                host: "example.com".into(),
                port: 443,
            },
            domain: Some("example.com".into()),
            domain_source: None,
            query_domain: None,
            tags: Default::default(),
            protocol: None,
            application: None,
            network: flow::NetworkContext {
                interface: None,
                interface_type: None,
                service: None,
                is_bound: None,
            },
            inbound: None,
        };
        for (mode, expected, label) in [
            ("global", Route::Proxy(0), Some("Global mode")),
            ("direct", Route::Proxy(1), Some("Direct mode")),
            ("rule", Route::Block, Some("MATCH,REJECT")),
        ] {
            value["routing"]["mode"] = json!(mode);
            let config: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
            let engine = Engine::new(&config).unwrap();
            assert_eq!(engine.decide_with_rule(&flow), (expected, label));
            if mode != "rule" {
                assert!(engine.netfilter_process_rules().unwrap().is_empty());
                engine.validate_packet_rules().unwrap();
            }
            let mut dns_flow = flow.clone();
            dns_flow.transport = flow::Transport::Udp;
            dns_flow.destination.port = 53;
            assert_eq!(
                engine.decide_with_rule(&dns_flow),
                (Route::Direct, Some("DNS"))
            );
            assert_eq!(config.rules.len(), 2);
        }
        let old_config: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
        let live =
            crate::LiveEngine::new(std::sync::Arc::new(Engine::new(&old_config).unwrap()), 1);
        let existing = live.snapshot();
        value["routing"]["mode"] = json!("direct");
        value["routing"]["direct"]["dns"] = json!({"timeoutMs":4321});
        let next: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
        assert!(!crate::requires_restart(&old_config, &next));
        live.publish(std::sync::Arc::new(Engine::new(&next).unwrap()), 2);
        assert_eq!(existing.engine.decide(&flow), Route::Block);
        assert_eq!(live.snapshot().engine.decide(&flow), Route::Proxy(1));
        assert_eq!(
            live.snapshot().engine.dns().unwrap().config().timeout_ms,
            4321
        );
        assert_eq!(existing.engine.dns().unwrap().config().timeout_ms, 5000);
        assert_eq!(next.dns.as_ref().unwrap().timeout_ms, 5000);
        value["routing"]["mode"] = json!("direct");
        value["routing"]["direct"]["outbound"] = json!("proxy");
        assert!(
            crate::fixtures::parse(value.clone())
                .unwrap()
                .validate()
                .unwrap_err()
                .contains("interface endpoint")
        );
        value["routing"]["direct"]["outbound"] = json!("DIRECT");
        value["routing"]["mode"] = json!("global");
        value["routing"]["global"] = json!({});
        assert!(
            crate::fixtures::parse(value)
                .unwrap()
                .validate()
                .unwrap_err()
                .contains("Global mode")
        );
    }
    #[test]
    fn empty_dns_override_inherits_absent_dns_and_mode_can_supply_upstreams() {
        for patch in [serde_json::json!({})] {
            let config: ProxyConfig = crate::fixtures::parse(
                serde_json::json!({"routing":{"direct":{"dns":patch},"mode":"direct"}}),
            )
            .unwrap();
            assert!(config.effective().unwrap().dns.is_none());
            config.validate().unwrap();
        }
        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"dns":{"hijack":["udp:53"],"upstreams":[]},"routing":{"mode":"direct","direct":{"dns":{"upstreams":[{"name":"system","type":"system"}]}}}})).unwrap();
        config.validate().unwrap();
        assert!(config.dns.as_ref().unwrap().upstream.is_empty());
        assert_eq!(
            config
                .effective()
                .unwrap()
                .dns
                .as_ref()
                .unwrap()
                .upstream
                .len(),
            1
        );
    }
    #[cfg(feature = "script")]
    #[test]
    fn dns_detection_passes_query_type_and_applies_scope_overrides() {
        let config: ProxyConfig = crate::fixtures::parse(json!({"dns":{"routing":{"rules":[{"upstreams":["secondary"],"match":{"type":"script.inline","value":"query.type === 'AAAA'"}}],"fallback":["primary"],"mode":"dns-rules"},"upstreams":[{"name":"primary","type":"udp","server":"127.0.0.1"},{"name":"secondary","type":"udp","server":"127.0.0.2"}]},"routing":{"direct":{"dns":{"routing":{"rules":[{"upstreams":["secondary"],"match":{"type":"query.type","value":["A"]}}],"fallback":["primary"],"mode":"dns-rules"}}}}})).unwrap();
        assert_eq!(
            config
                .detect_dns_query(None, "example.test", "AAAA")
                .unwrap()
                .upstream,
            ["secondary"]
        );
        assert_eq!(
            config.detect_dns(None, "example.test").unwrap().upstream,
            ["primary"]
        );
        assert_eq!(
            config
                .detect_dns_query(Some(RoutingMode::Direct), "example.test", "AAAA")
                .unwrap()
                .upstream,
            ["primary"]
        );
        assert_eq!(
            config
                .detect_dns_query(Some(RoutingMode::Direct), "example.test", "A")
                .unwrap()
                .upstream,
            ["secondary"]
        );
    }

    #[test]
    fn quick_switch_binds_last_match_manual_group_and_normalizes_flags() {
        let config: ProxyConfig = crate::fixtures::parse(json!({
            "proxies": [
                {"name": "🇭🇰 Hong Kong 01", "type": "socks5", "server": "127.0.0.1", "port": 1080},
                {"name": "🇯🇵 Tokyo 01", "type": "socks5", "server": "127.0.0.1", "port": 1081, "country": "jp"}
            ],
            "groups": [
                {"name": "Streaming", "type": "select", "source": {"type": "all"}, "selected": "🇯🇵 Tokyo 01"},
                {"name": "Fallback", "type": "select", "source": {"type": "all"}, "selected": "🇭🇰 Hong Kong 01"}
            ],
            "rules": [
                "DOMAIN-SUFFIX,netflix.com,Streaming",
                "DOMAIN-SUFFIX,disney.com,Streaming",
                "MATCH,Fallback"
            ]
        }))
        .unwrap();
        let summary = config.effective().unwrap().quick_switch(None);
        assert_eq!(summary.mode, RoutingMode::Rule);
        assert_eq!(
            summary.scope,
            QuickSwitchScope::RuleGroup {
                group: "Fallback".into(),
                from_fallback_rule: true,
            }
        );
        assert_eq!(summary.selected.as_deref(), Some("🇭🇰 Hong Kong 01"));
        assert_eq!(summary.selected_country.as_deref(), Some("HK"));
        assert_eq!(summary.options.len(), 2);
        assert_eq!(summary.options[0].title, "Hong Kong 01");
        assert_eq!(summary.options[0].country.as_deref(), Some("HK"));
        assert_eq!(summary.options[1].title, "Tokyo 01");
        assert_eq!(summary.options[1].country.as_deref(), Some("JP"));

        // Explicit user preference overrides fallback binding
        let preferred = config.effective().unwrap().quick_switch(Some("Streaming"));
        assert_eq!(
            preferred.scope,
            QuickSwitchScope::RuleGroup {
                group: "Streaming".into(),
                from_fallback_rule: false,
            }
        );
        assert_eq!(preferred.selected.as_deref(), Some("🇯🇵 Tokyo 01"));
    }

    #[test]
    fn quick_switch_falls_back_when_match_is_direct_or_no_manual_groups_exist() {
        let match_direct: ProxyConfig = crate::fixtures::parse(json!({
            "proxies": [
                {"name": "Hong Kong 01", "type": "socks5", "server": "127.0.0.1", "port": 1080, "country": "HK"}
            ],
            "groups": [
                {"name": "Auto Latency", "type": "latency", "source": {"type": "all"}},
                {"name": "Overseas Proxy", "type": "select", "source": {"type": "all"}, "selected": "Hong Kong 01"}
            ],
            "rules": [
                "DOMAIN-SUFFIX,github.com,Overseas Proxy",
                "MATCH,DIRECT"
            ]
        }))
        .unwrap();
        let summary = match_direct.effective().unwrap().quick_switch(None);
        assert_eq!(
            summary.scope,
            QuickSwitchScope::RuleGroup {
                group: "Overseas Proxy".into(),
                from_fallback_rule: false,
            }
        );

        // Rule mode with ZERO manual groups reports Unavailable(NoManualGroup) safely
        let no_manual: ProxyConfig = crate::fixtures::parse(json!({
            "proxies": [
                {"name": "Hong Kong 01", "type": "socks5", "server": "127.0.0.1", "port": 1080, "country": "HK"}
            ],
            "rules": ["MATCH,Hong Kong 01"]
        }))
        .unwrap();
        let no_manual_summary = no_manual.effective().unwrap().quick_switch(None);
        assert_eq!(
            no_manual_summary.scope,
            QuickSwitchScope::Unavailable {
                reason: QuickSwitchUnavailableReason::NoManualGroup,
            }
        );
        assert!(no_manual_summary.has_global_outbound);
        assert!(no_manual_summary.options.is_empty());

        // Switching to global mode exposes all outbounds cleanly
        let global_cfg: ProxyConfig = crate::fixtures::parse(json!({
            "proxies": [
                {"name": "Hong Kong 01", "type": "socks5", "server": "127.0.0.1", "port": 1080, "country": "HK"},
                {"name": "Singapore 02", "type": "socks5", "server": "127.0.0.1", "port": 1081, "country": "SG"}
            ],
            "routing": {"mode": "global", "global": {"outbound": "Singapore 02"}},
            "rules": ["MATCH,DIRECT"]
        }))
        .unwrap();
        let global_summary = global_cfg.effective().unwrap().quick_switch(None);
        assert_eq!(global_summary.scope, QuickSwitchScope::GlobalOutbound);
        assert_eq!(global_summary.selected.as_deref(), Some("Singapore 02"));
        assert_eq!(global_summary.selected_country.as_deref(), Some("SG"));
        assert_eq!(global_summary.options.len(), 2);
    }
}
