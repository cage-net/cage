use std::collections::HashSet;
use std::net::IpAddr;

use flow::{
    AppProtocol, ApplicationIdentity, Endpoint, FlowDescriptor, InboundContext, NetworkContext,
    Transport,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectionInput {
    host: String,
    destination_ip: Option<String>,
    port: u16,
    transport: Transport,
    protocol: Option<AppProtocol>,
    source: Option<Endpoint>,
    source_mac: Option<flow::MacAddress>,
    application: Option<ApplicationIdentity>,
    network: NetworkContext,
    inbound: Option<InboundContext>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectionResult {
    decision: policy::Decision,
    mode: engine::RoutingMode,
    matched_index: Option<usize>,
    matches: Vec<bool>,
    tags: flow::Tags,
}

fn detect(config: &engine::ProxyConfig, input: DetectionInput) -> Result<DetectionResult, String> {
    let effective = config.effective()?;
    let config = effective.as_ref();
    let host = input.host.trim();
    let host_ip = host.parse::<IpAddr>().ok();
    if host.is_empty()
        || (host_ip.is_none()
            && (host.contains(['/', ':', '?', '#']) || host.chars().any(char::is_whitespace)))
    {
        return Err(crate::l10n::text("ruleDetector.invalidTarget"));
    }
    if input.port == 0 {
        return Err(crate::l10n::text("ruleDetector.invalidTargetPort"));
    }
    if input
        .protocol
        .is_some_and(|protocol| protocol.transport() != input.transport)
    {
        return Err(crate::l10n::text("ruleDetector.protocolMismatch"));
    }
    let destination_ip = input
        .destination_ip
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            value
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| crate::l10n::text("ruleDetector.invalidTargetIp"))
        })
        .transpose()?;
    if host_ip.is_some() && destination_ip.is_some_and(|ip| Some(ip) != host_ip) {
        return Err(crate::l10n::text("ruleDetector.targetIpMismatch"));
    }
    if let Some(source) = &input.source {
        if source.host.parse::<IpAddr>().is_err() {
            return Err(crate::l10n::text("ruleDetector.invalidSourceIp"));
        }
        if source.port == 0 {
            return Err(crate::l10n::text("ruleDetector.invalidSourcePort"));
        }
    }
    let flow = FlowDescriptor {
        source_mac: input.source_mac,
        route_trace: None,
        id: 0,
        transport: input.transport,
        source: input.source,
        destination: Endpoint {
            host: destination_ip
                .or(host_ip)
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| host.into()),
            port: input.port,
        },
        domain: host_ip
            .is_none()
            .then(|| host.trim_end_matches('.').to_ascii_lowercase()),
        domain_source: None,
        query_domain: None,
        tags: Default::default(),
        protocol: input.protocol,
        application: input.application,
        network: input.network,
        inbound: input.inbound,
    };
    let policy = config.policy()?;
    let mut countries = HashSet::new();
    let mut sites = HashSet::new();
    for condition in policy.conditions() {
        condition.geo_codes(&mut countries, &mut sites);
    }
    let geo = if countries.is_empty() && sites.is_empty() {
        None
    } else {
        let files = engine::providers::geo_data_files(&config)?;
        Some(geo::GeoData::from_files(&files, &countries, &sites).map_err(|error| error.to_string())?)
    };
    let evaluation = policy.inspect(&flow, geo.as_ref());
    let decision = evaluation
        .matched
        .map(|index| &policy.rules[index].action)
        .unwrap_or(&policy.default);
    Ok(DetectionResult {
        mode: config
            .routing
            .as_ref()
            .map(|routing| routing.mode)
            .unwrap_or_default(),
        decision: decision.clone(),
        matched_index: evaluation.matched,
        matches: evaluation.matches,
        tags: evaluation.tags,
    })
}

#[tauri::command]
pub async fn detect_rules(
    state: crate::BackendState<'_>,
    mut config: engine::ProxyConfig,
    input: DetectionInput,
) -> Result<DetectionResult, String> {
    crate::blocking(state, move |backend| {
        crate::hydrate_providers(backend, &mut config)?;
        detect(&config, input)
    })
    .await
}

#[tauri::command]
pub async fn validate_dns_rule(rule: engine::DnsRoutingRule) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || engine::validate_dns_rule(rule))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn detect_dns(
    config: engine::ProxyConfig,
    mode: Option<engine::RoutingMode>,
    domain: String,
    record_type: Option<String>,
) -> Result<engine::DnsDetection, String> {
    tauri::async_runtime::spawn_blocking(move || {
        config.detect_dns_query(mode, &domain, record_type.as_deref().unwrap_or("A"))
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(rules: &[&str]) -> engine::ProxyConfig {
        serde_json::from_value(serde_json::json!({"rules": rules})).unwrap()
    }

    fn input(host: &str) -> DetectionInput {
        serde_json::from_value(serde_json::json!({
            "host": host, "port": 443, "transport": "tcp", "network": {
                "interface": null, "is_bound": null
            }
        }))
        .unwrap()
    }
    #[test]
    fn detector_runs_classifier_before_routing() {
        let config = serde_json::from_value(serde_json::json!({"rules":["TAG,browser,REJECT","MATCH,DIRECT"],"classifiers":[{"when":"DOMAIN,github.com","set":{"browser":true}},{"when":"TAG,browser","set":{"service":"github"}}]})).unwrap();
        let result = detect(&config, input("github.com")).unwrap();
        assert_eq!(result.matched_index, Some(0));
        assert_eq!(
            result.tags.get("browser"),
            Some(&flow::TagValue::Bool(true))
        );
        assert_eq!(
            result.tags.get("service"),
            Some(&flow::TagValue::String("github".into()))
        );
    }
    #[test]
    fn reports_first_match_and_shadowed_matches() {
        let result = detect(
            &config(&["DOMAIN-SUFFIX,example.com,REJECT", "MATCH,PASS"]),
            input("API.Example.com."),
        )
        .unwrap();
        assert_eq!(result.matched_index, Some(0));
        assert_eq!(result.matches, [true, true]);
        assert_eq!(result.decision, policy::Decision::Block);
        let result = detect(&config(&["DST-PORT,22,REJECT"]), input("example.com")).unwrap();
        assert_eq!(result.matched_index, None);
        assert_eq!(result.decision, policy::Decision::Direct);
    }

    #[test]
    fn resolves_nested_sets_and_combines_domain_with_ip() {
        let mut config = config(&["AND,((RULE-SET,sites),(IP-CIDR,10.0.0.0/8)),REJECT"]);
        config.rule_sets = serde_json::from_value(serde_json::json!([
            {"name": "sites", "rules": ["RULE-SET,nested"]},
            {"name": "nested", "rules": ["DOMAIN,example.com"]}
        ]))
        .unwrap();
        let mut flow = input("example.com");
        flow.destination_ip = Some("10.1.2.3".into());
        assert_eq!(detect(&config, flow).unwrap().matched_index, Some(0));
        assert_eq!(
            detect(&config, input("example.com")).unwrap().matched_index,
            None
        );
    }

    #[test]
    fn validates_input_and_configuration() {
        for host in ["", "https://example.com", "example.com:443", "bad host"] {
            assert!(detect(&config(&[]), input(host)).is_err());
        }
        let mut flow = input("::1");
        flow.destination_ip = Some("127.0.0.1".into());
        assert!(detect(&config(&[]), flow).is_err());
        let mut flow = input("example.com");
        flow.protocol = Some(AppProtocol::Quic);
        assert!(detect(&config(&[]), flow).is_err());
        assert!(detect(&config(&["MATCH,missing"]), input("example.com")).is_err());
        assert!(detect(&config(&["RULE-SET,missing,PASS"]), input("example.com")).is_err());
    }

    #[test]
    fn matches_application_network_and_inbound_conditions() {
        let config = config(&[
            "AND,((PROCESS-NAME,curl),(INTERFACE-TYPE,WIFI),(INBOUND-PROTO,HTTP),(SRC-IP-CIDR,192.168.0.0/16)),PASS",
        ]);
        let mut flow = input("example.com");
        flow.application = Some(ApplicationIdentity {
            executable: Some("/usr/bin/curl".into()),
            bundle_id: None,
            signing_id: None,
            pid: None,
            uid: None,
            ancestors: Vec::new(),
            owner_bundle_id: None,
        });
        flow.network.interface_type = Some(flow::InterfaceType::Wifi);
        flow.inbound = Some(InboundContext {
            user_id: None,
            name: "main".into(),
            proto: flow::InboundProtocol::Http,
            port: 1080,
        });
        flow.source = Some(Endpoint {
            host: "192.168.1.1".into(),
            port: 50000,
        });
        assert_eq!(
            detect(&config, flow).unwrap().decision,
            policy::Decision::Pass
        );
        assert_eq!(
            detect(&config, input("example.com")).unwrap().matched_index,
            None
        );
    }

    #[test]
    fn loads_geo_data_and_matches_ipv6() {
        let lan = config(&["GEOIP,LAN,PASS"]);
        assert_eq!(detect(&lan, input("::1")).unwrap().matched_index, Some(0));
        assert_eq!(
            detect(&lan, input("example.com")).unwrap().matched_index,
            None
        );
        let config = config(&["GEOSITE,MICROSOFT,REJECT"]);
        if geo::site_categories().is_ok() {
            assert_eq!(
                detect(&config, input("microsoft.com"))
                    .unwrap()
                    .matched_index,
                Some(0)
            );
        } else {
            assert!(detect(&config, input("microsoft.com")).is_err());
        }
    }
}
