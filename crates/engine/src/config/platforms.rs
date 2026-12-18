use super::ProxyConfig;
use serde_json::Value;
use std::borrow::Cow;

/// Merges internal DNS mode overrides, where Option fields use null or omission to inherit.
/// Public v1 platform merging is handled by `merge_config` and does not use this null semantics.
pub(super) fn merge(base: &mut Value, patch: &Value) {
    match patch {
        Value::Null => {}
        Value::Object(fields) => {
            if !base.is_object() {
                *base = serde_json::json!({});
            }
            for (name, value) in fields {
                if !value.is_null() {
                    merge(&mut base[name], value);
                }
            }
        }
        value => *base = value.clone(),
    }
}

pub(super) fn merge_config(document: &mut Value, value: &Value) {
    config_model::v1::merge_document(document, value);
}

impl ProxyConfig {
    /// Builds the effective config for the current OS; saving and exporting always use the original config.
    pub fn effective(&self) -> Result<Cow<'_, Self>, String> {
        self.effective_for_platform(std::env::consts::OS)
    }

    /// Merges only the current platform's overrides; other platforms' sections are not parsed or validated.
    pub fn effective_for_platform(&self, platform: &str) -> Result<Cow<'_, Self>, String> {
        self.effective_with_missing_provider(platform, |_| {})
    }

    /// Inbound definitions for the current OS. Arrays replace as a whole; omission inherits.
    pub fn inbound_definitions(&self) -> Result<Cow<'_, [super::InboundConfig]>, String> {
        match self.merge_platform(std::env::consts::OS)? {
            Cow::Borrowed(config) => Ok(Cow::Borrowed(&config.inbounds)),
            Cow::Owned(config) => Ok(Cow::Owned(config.inbounds)),
        }
    }

    pub fn provider_definitions(&self) -> Result<Cow<'_, [crate::providers::Provider]>, String> {
        match self.merge_platform(std::env::consts::OS)? {
            Cow::Borrowed(config) => Ok(Cow::Borrowed(&config.providers)),
            Cow::Owned(config) => Ok(Cow::Owned(config.providers)),
        }
    }

    /// Returns the first uncached provider encountered while composing the config.
    pub fn missing_provider(&self) -> Option<String> {
        if self
            .provider_definitions()
            .ok()?
            .iter()
            .all(|p| p.format.geo_file().is_some() || self.provider_resources.contains_key(&p.id))
        {
            return None;
        }
        let missing = std::cell::Cell::new(None);
        let _ = self.effective_with_missing_provider(std::env::consts::OS, |id| {
            missing.set(Some(id.to_owned()));
        });
        missing.into_inner()
    }

    fn effective_with_missing_provider(
        &self,
        platform: &str,
        missing: impl Fn(&str),
    ) -> Result<Cow<'_, Self>, String> {
        let merged = self.merge_platform(platform)?;
        if merged.needs_composition() {
            let mut config = merged.into_owned();
            if self.platforms.contains_key(platform) {
                config
                    .provider_resources
                    .clone_from(&self.provider_resources);
            }
            return crate::providers::compose_with_missing(config, missing).map(Cow::Owned);
        }
        Ok(merged)
    }

    fn needs_composition(&self) -> bool {
        !self.resources_resolved && (!self.providers.is_empty() || self.provider_update.is_some() || !self.scripts.is_empty() || self.rule_sets.iter().any(|s|s.id.is_some()) || self.proxies.iter().any(|p|p.id.is_some()) || self.proxy_groups.iter().any(|g|matches!(&g.source, crate::GroupSource::Filter {filter} if !filter.providers.is_empty() || filter.name.is_some())))
    }

    /// Consume downloaded resources when building a memory-constrained packet tunnel.
    pub fn into_effective(mut self) -> Result<Self, String> {
        let cache = std::mem::take(&mut self.provider_resources);
        let mut config = match self.merge_platform(std::env::consts::OS)? {
            Cow::Owned(merged) => merged,
            Cow::Borrowed(_) => self,
        };
        config.provider_resources = cache;
        if config.needs_composition() {
            crate::providers::compose_with_missing(config, |_| {})
        } else {
            Ok(config)
        }
    }

    pub(crate) fn provider_view(&self, platform: &str) -> Result<Self, String> {
        let mut config = self.merge_platform(platform)?.into_owned();
        // Platform overrides are merged via serialization; cache is restored in memory only.
        if self.platforms.contains_key(platform) {
            config
                .provider_resources
                .clone_from(&self.provider_resources);
        }
        Ok(config)
    }

    fn merge_platform(&self, platform: &str) -> Result<Cow<'_, Self>, String> {
        if self.platforms.contains_key(platform) {
            let document: config_model::v1::Config = serde_json::from_value(
                serde_json::to_value(self).map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
            let effective = document.effective_for_platform(platform)?;
            let mut config = Self::decode_document(effective).map_err(|error| error.to_string())?;
            config.refresh_backend(platform);
            config.normalize_group_selection();
            config.apply_mode_dns()?;
            return Ok(Cow::Owned(config));
        }
        if self
            .routing
            .as_ref()
            .is_some_and(|routing| routing.dns().is_some())
            || platform != std::env::consts::OS
        {
            let mut config = self.clone();
            config.refresh_backend(platform);
            // A materialized platform must not select a different override
            // if a caller subsequently validates it on the host OS.
            config.platforms.clear();
            config.normalize_group_selection();
            config.apply_mode_dns()?;
            return Ok(Cow::Owned(config));
        }
        Ok(Cow::Borrowed(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bypass_ports_support_platform_inheritance_replacement_and_restart_checks() {
        let config: ProxyConfig = crate::fixtures::parse(json!({"capture":{"bypass":{"ports":[22,443]}},"platforms":{"linux":{},"windows":{"capture":{"bypass":{"ports":[]}}},"macos":{"capture":{"bypass":{"ports":[53]}}}}}))
        .unwrap();
        assert_eq!(
            config.effective_for_platform("linux").unwrap().bypass_ports,
            [22, 443]
        );
        assert!(
            config
                .effective_for_platform("windows")
                .unwrap()
                .bypass_ports
                .is_empty()
        );
        assert_eq!(
            config.effective_for_platform("macos").unwrap().bypass_ports,
            [53]
        );
        let mut next = config.clone();
        next.platforms.get_mut(std::env::consts::OS).unwrap()["capture"]["bypass"]["ports"] =
            json!([1234]);
        let effective = next.effective().unwrap();
        assert_eq!(
            crate::Engine::new(&effective).unwrap().bypass_ports(),
            [1234]
        );
        assert_eq!(
            serde_json::to_value(&config).unwrap()["platforms"]["windows"]["capture"]["bypass"]["ports"],
            json!([])
        );
    }

    #[test]
    fn nested_settings_inherit_and_explicit_values_replace() {
        let document = json!({"dns":{"listen":"127.0.0.1:5353","timeoutMs":1000,"hijack":["udp:53"],"upstreams":[{"name":"common","type":"system"}]},"tweak":{"quic":{"appleBatch":true,"maxConnections":4}},"rules":["MATCH,DIRECT"],"capture":{"apps":{"mode":"include","include":["common"]},"bypass":{"cidrs":["10.0.0.0/8"]},"ebpf":{"local":true,"inbound":"common","destinations":[]}},"egress":{"dscp":12},"platforms":{"linux":{"dns":{"listen":[],"upstreams":[{"name":"linux","type":"udp","server":"1.1.1.1"}]},"tweak":{"quic":{"appleBatch":false}},"rules":["MATCH,REJECT"],"capture":{"apps":{"include":[]},"bypass":{"cidrs":[]},"ebpf":{"local":false}},"egress":{"dscp":0}}}});
        let config: ProxyConfig = crate::fixtures::parse(document.clone()).unwrap();
        let effective = config.effective_for_platform("linux").unwrap();
        let dns = effective.dns.as_ref().unwrap();
        assert_eq!(dns.upstream.len(), 1);
        assert_eq!(dns.upstream[0].name, "linux");
        assert_eq!(dns.timeout_ms, 1000);
        assert_eq!(dns.hijack, [dns::Hijack::Udp53]);
        assert!(dns.listen.is_empty());
        assert_eq!(effective.bypass_dscp, 0);
        assert!(effective.bypass_cidr.is_empty());
        assert!(effective.application_filter.include.is_empty());
        assert_eq!(
            effective.application_filter.mode,
            super::super::ApplicationFilterMode::Include
        );
        assert_eq!(
            effective.capture,
            Some(json!({"local":false,"inbound":"common","destinations":[]}))
        );
        assert_eq!(effective.tweak.quic.apple_batch, Some(false));
        assert_eq!(effective.tweak.quic.max_connections, Some(4));
        assert_eq!(effective.rules, ["MATCH,REJECT"]);
        assert!(effective.controller.is_none());
        assert!(effective.platforms.is_empty());
        effective.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&config).unwrap()["platforms"],
            document["platforms"]
        );
    }

    #[test]
    fn platform_can_supply_dns_and_validation_uses_the_merged_config() {
        let config: ProxyConfig = crate::fixtures::parse(json!({"rules":["invalid common rule"],"platforms":{"linux":{"rules":["MATCH,DIRECT"],"dns":{"upstreams":[{"name":"local","type":"system"}]}}}}))
        .unwrap();
        let effective = config.effective_for_platform("linux").unwrap();
        effective.validate().unwrap();
        assert_eq!(effective.dns.as_ref().unwrap().timeout_ms, 5000);
        assert_eq!(
            config.effective_for_platform("macos").unwrap().rules,
            ["invalid common rule"]
        );
        let mut invalid = config.clone();
        invalid.platforms.get_mut("linux").unwrap()["dns"]["timeoutMs"] = json!(0);
        assert!(
            !invalid
                .effective_for_platform("linux")
                .is_ok_and(|c| c.validate().is_ok())
        );
        invalid.platforms.get_mut("linux").unwrap()["dns"]["upstreams"] = json!(false);
        assert!(invalid.effective_for_platform("linux").is_err());
    }

    #[test]
    fn selected_platform_rejects_unknown_fields_and_nested_platforms() {
        for settings in [
            json!({"platforms":{}}),
            json!({"dnss":null}),
            json!([]),
            json!(null),
        ] {
            assert!(
                serde_json::from_value::<ProxyConfig>(json!({"platforms":{"linux":settings}}))
                    .is_err()
            );
        }
    }

    #[test]
    fn one_document_selects_platform_resources_without_changing_saved_data() {
        let document = json!({"rules":["MATCH,DIRECT"],"platforms":{"linux":{"capture":{"ebpf":{"inbound":"linux","destinations":[]}},"inbounds":[{"name":"linux","type":"transparent","listen":"0.0.0.0:12345","bypassMark":255}]},"windows":{"capture":{"netfilter":{}},"inbounds":[]},"macos":{"inbounds":[]}}});
        let config: ProxyConfig = crate::fixtures::parse(document.clone()).unwrap();
        for (platform, backend, inbounds) in [
            ("linux", Some("linux"), 1),
            ("windows", Some("netfilter"), 0),
            ("macos", None, 0),
        ] {
            let effective = config.effective_for_platform(platform).unwrap();
            assert_eq!(effective.backend.as_deref(), backend);
            assert_eq!(effective.inbounds.len(), inbounds);
            assert_eq!(effective.capture.is_some(), platform == "linux");
            assert!(effective.platforms.is_empty());
            effective.validate().unwrap();
        }
        assert_eq!(
            serde_json::to_value(&config).unwrap()["platforms"],
            document["platforms"]
        );
        assert!(config.backend.is_none());
        assert!(config.inbounds.is_empty());
    }

    #[test]
    fn mobile_platforms_select_providers_and_connection_history() {
        let mut config: ProxyConfig = crate::fixtures::parse(json!({"rules":["MATCH,DIRECT"],"provider":{"sources":[{"id":"common","name":"Common","url":"https://example.com/common"}],"update":{"mode":"direct-first","outbound":"common"}},"observability":{"connectionRateHistory":true},"platforms":{"ios":{"provider":{"sources":[],"update":{"mode":"direct"}},"observability":{"connectionRateHistory":false}},"android":{"provider":{"update":{"mode":"direct"}}}}})).unwrap();
        config
            .platforms
            .insert(std::env::consts::OS.into(), config.platforms["ios"].clone());
        assert!(config.provider_definitions().unwrap().is_empty());
        let ios = config.provider_view("ios").unwrap();
        assert!(!ios.connection_rate_history);
        assert!(ios.providers.is_empty());
        assert!(matches!(
            ios.provider_update,
            Some(crate::providers::ProviderUpdate::Direct {})
        ));
        let android = config.provider_view("android").unwrap();
        assert!(android.connection_rate_history);
        assert_eq!(android.providers[0].id, "common");
        assert_eq!(config.providers[0].id, "common");
    }

    #[test]
    fn only_selected_platform_is_decoded_and_arrays_replace_common_settings() {
        let mut config: ProxyConfig = crate::fixtures::parse(json!({"inbounds":[{"name":"common","type":"mixed","listen":"127.0.0.1:1080"}],"platforms":{"linux":{"inbounds":[]},"windows":{"inbounds":[{"name":"unreachable","type":"mixed","listen":[] }]}}}))
        .unwrap();
        assert!(
            config
                .effective_for_platform("linux")
                .unwrap()
                .inbounds
                .is_empty()
        );
        assert!(
            config
                .effective_for_platform("windows")
                .unwrap()
                .validate()
                .is_err()
        );
        assert_eq!(
            config
                .effective_for_platform("macos")
                .unwrap()
                .inbounds
                .len(),
            1
        );
        config
            .platforms
            .insert("linux".into(), json!({"inbound":[]}));
        assert!(config.effective_for_platform("linux").is_err());
    }
}
