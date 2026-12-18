use engine::{
    RuleSet,
    providers::{Provider, ProviderFormat, Resources},
};
use subscription::SubscriptionMeta;

pub(super) fn parse_with_meta(
    body: &[u8],
    headers: &[(String, String)],
) -> Result<(Resources, SubscriptionMeta), String> {
    let input = subscription::Input::new(body).with_headers(subscription::Headers::from_pairs(
        headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    ));
    let bundle = subscription::parse(&input, &subscription::ParseOptions::profile(""))
        .map_err(|_| "Failed to parse subscription: invalid or unsupported format".to_owned())?;
    let invalid: Vec<_> = bundle
        .skipped
        .iter()
        .filter(|s| {
            matches!(
                s.section,
                subscription::SectionKind::Proxy
                    | subscription::SectionKind::RuleSet
                    | subscription::SectionKind::Script
            )
        })
        .collect();
    if !invalid.is_empty() {
        return Err(format!(
            "Failed to parse subscription: {} invalid proxy, rule set, or script entries; keeping previous content",
            invalid.len()
        ));
    }
    Ok((
        Resources {
            proxies: bundle.proxies,
            rule_sets: bundle.rule_sets,
            scripts: bundle.scripts,
        },
        bundle.meta,
    ))
}

#[cfg(test)]
pub(super) fn parse(body: &[u8], headers: &[(String, String)]) -> Result<Resources, String> {
    parse_with_meta(body, headers).map(|(resources, _)| resources)
}

pub(super) fn parse_provider_with_meta(
    body: &[u8],
    headers: &[(String, String)],
    provider: &Provider,
) -> Result<(Resources, SubscriptionMeta), String> {
    use subscription::ClashRuleBehavior;
    let rules = match provider.format {
        ProviderFormat::Auto => return parse_with_meta(body, headers),
        ProviderFormat::ClashDomain => {
            subscription::parse_clash_rules(body, ClashRuleBehavior::Domain)
        }
        ProviderFormat::ClashIpcidr => {
            subscription::parse_clash_rules(body, ClashRuleBehavior::Ipcidr)
        }
        ProviderFormat::ClashClassical => {
            subscription::parse_clash_rules(body, ClashRuleBehavior::Classical)
        }
        ProviderFormat::SingBoxJson => subscription::parse_singbox_rules(body),
        ProviderFormat::SingBoxSrs => subscription::parse_srs_rules(body),
        ProviderFormat::GeoipMmdb | ProviderFormat::GeositeDat | ProviderFormat::AsnMmdb => {
            return Err("Geodata providers must be saved as data files".into());
        }
    }
    .map_err(|e| e.to_string())?;
    let meta = subscription::parse_headers(&subscription::Headers::from_pairs(
        headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    ));
    Ok((
        Resources {
            proxies: Vec::new(),
            scripts: Vec::new(),
            rule_sets: vec![RuleSet {
                id: Some("default".into()),
                name: provider.name.clone(),
                icon: None,
                kind: Default::default(),
                rules,
            }],
        },
        meta,
    ))
}

pub(super) fn parse_provider(
    body: &[u8],
    headers: &[(String, String)],
    provider: &Provider,
) -> Result<Resources, String> {
    parse_provider_with_meta(body, headers, provider).map(|(resources, _)| resources)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn uri_provider_preserves_the_imported_node_fields() {
        let links = [
            "hy2://secret@[2001:db8::1]:443?mport=20000-20010&hopInterval=15&obfs=salamander&obfsPassword=secret&quic_version=v2#Hysteria",
            "tuic://11111111-1111-1111-1111-111111111111:pass@example.com:443?congestion_control=bbr_quiche&udp_relay_mode=quic&zero_rtt=1&quic_version=v2#TUIC",
            "trojan://p%40ss@example.com:443?type=ws&path=%2Fproxy%2Bws#Trojan",
        ];
        let mut resources = parse(links.join("\n").as_bytes(), &[]).unwrap();
        assert_eq!(resources.proxies.len(), links.len());
        for (node, link) in resources.proxies.iter_mut().zip(links) {
            assert!(node.id.take().is_some());
            assert_eq!(*node, engine::parse_proxy_uri(link).unwrap());
        }
    }
}
