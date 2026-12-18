//! Cage native JSON subscription parser (e.g., control-plane `/api/v1/sub/:token` output).
use crate::common::{
    UniqueNames, build_valid_targets, empty_rule_set_names, finalize_proxy, label_error,
    node_name_error, normalize_rule_line, prune_dangling_dialers, skipped,
};
use crate::discovery::{normalize_sha256, sanitize_provider_urls};
use crate::headers::{extract_text_directives, merge_meta, parse_headers};
use crate::model::{
    AccountMeta, EndpointKind, EndpointNode, FormatKind, GroupSource, ParseOptions, ParseScope,
    ParsedBundle, ProviderMeta, ProxyGroup, ProxyNode, RuleSet, RuleSetMeta, ScriptDefinition,
    SectionKind, SubscriptionMeta, UserInfo,
};
use crate::{Format, Input, ParseError};
use serde::Deserialize;
use std::collections::HashSet;

/// Cage native JSON subscription format parser.
pub struct Cage;

const HOST_ONLY_KEYS: &[&str] = &[
    "version",
    "privacy",
    "inbounds",
    "dns",
    "controller",
    "platforms",
    "capture",
    "tweak",
    "egress",
    "observability",
    "certs",
    "ingress",
    "routing",
    "classifiers",
    "acme",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCageDoc {
    #[serde(default)]
    account: Option<AccountMeta>,
    #[serde(default)]
    rule_set: Option<RuleSetMeta>,
    #[serde(default)]
    proxies: Vec<serde_json::Value>,
    #[serde(default)]
    endpoints: Vec<serde_json::Value>,
    #[serde(default)]
    groups: Vec<serde_json::Value>,
    #[serde(default)]
    rule_sets: Vec<serde_json::Value>,
    #[serde(default)]
    scripts: Vec<serde_json::Value>,
    #[serde(default)]
    rules: Vec<serde_json::Value>,
}

impl Format for Cage {
    fn kind(&self) -> FormatKind {
        FormatKind::Cage
    }

    fn name(&self) -> &'static str {
        "Cage JSON"
    }

    fn matches(&self, input: &Input<'_>) -> bool {
        let Ok(text) = std::str::from_utf8(input.body) else {
            return false;
        };
        let (_, body) = extract_text_directives(text);
        let trimmed = body.trim_start();
        if !trimmed.starts_with('{') {
            return false;
        }
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            return false;
        };
        (map.get("proxies").is_some_and(serde_json::Value::is_array)
            || map.get("ruleSets").is_some_and(serde_json::Value::is_array)
            || map.get("scripts").is_some_and(serde_json::Value::is_array)
            || map.get("groups").is_some_and(serde_json::Value::is_array)
            || map
                .get("endpoints")
                .is_some_and(serde_json::Value::is_array)
            || map.get("rules").is_some_and(serde_json::Value::is_array))
            && !map.contains_key("outbounds")
    }

    fn parse(&self, input: &Input<'_>, options: &ParseOptions) -> Result<ParsedBundle, ParseError> {
        let text = std::str::from_utf8(input.body)
            .map_err(|_| ParseError::new("Subscription content is not valid UTF-8"))?;
        let (text_meta, body) = extract_text_directives(text);
        let mut meta = merge_meta(parse_headers(&input.headers), text_meta);

        let mut raw_obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(body.trim())
                .map_err(|err| ParseError::new(format!("Failed to parse Cage JSON: {err}")))?;

        if let Some(version) = raw_obj.get("schemaVersion")
            && version.as_u64() != Some(1)
        {
            return Err(ParseError::new(format!(
                "Unsupported Cage subscription schemaVersion: {version} (only schemaVersion 1 is supported)"
            )));
        }

        let mut skipped_items = Vec::new();
        for &key in HOST_ONLY_KEYS {
            if raw_obj.contains_key(key) {
                skipped_items.push(skipped(
                    SectionKind::Config,
                    Some(key),
                    "Host capture, DNS, and controller settings are not imported from subscriptions",
                ));
            }
        }

        // `provider` defines sources (including sources/update) in local config, whereas in native subscription v1 it carries structured brand metadata.
        let mut parsed_provider: Option<ProviderMeta> = None;
        if let Some(raw_provider) = raw_obj.remove("provider")
            && let serde_json::Value::Object(mut map) = raw_provider
        {
            let has_host_provider_keys =
                map.remove("sources").is_some() || map.remove("update").is_some();
            if has_host_provider_keys {
                skipped_items.push(skipped(
                    SectionKind::Config,
                    Some("provider"),
                    "Host capture, DNS, and controller settings are not imported from subscriptions",
                ));
            }
            if !map.is_empty()
                && let Ok(mut provider) =
                    serde_json::from_value::<ProviderMeta>(serde_json::Value::Object(map))
            {
                sanitize_provider_urls(&mut provider);
                if provider
                    .update_interval_hours
                    .is_some_and(|h| h == 0 || h > 8760)
                {
                    provider.update_interval_hours = None;
                }
                if provider
                    .id
                    .as_deref()
                    .is_some_and(|id| crate::common::validate_namespace(id).is_err())
                {
                    provider.id = None;
                }
                if provider != ProviderMeta::default() {
                    parsed_provider = Some(provider);
                }
            }
        }

        let mut doc: RawCageDoc = serde_json::from_value(serde_json::Value::Object(raw_obj))
            .map_err(|err| ParseError::new(format!("Invalid Cage JSON structure: {err}")))?;
        if let Some(rule_set) = &mut doc.rule_set {
            normalize_sha256(&mut rule_set.sha256);
        }

        meta = apply_structured_meta(meta, parsed_provider, doc.account, doc.rule_set);

        let mut names = UniqueNames::default();
        let mut proxies = Vec::with_capacity(doc.proxies.len());
        for item in doc.proxies {
            let hint_name = item.get("name").and_then(|v| v.as_str()).map(str::to_owned);
            match serde_json::from_value::<ProxyNode>(item) {
                Ok(node) => {
                    let remote_id = node.id.clone();
                    match finalize_proxy(&options.namespace, node, remote_id.as_deref(), &mut names)
                    {
                        Ok(finalized) => proxies.push(finalized),
                        Err(reason) => skipped_items.push(skipped(
                            SectionKind::Proxy,
                            hint_name.as_deref(),
                            reason,
                        )),
                    }
                }
                Err(err) => skipped_items.push(skipped(
                    SectionKind::Proxy,
                    hint_name.as_deref(),
                    format!("Failed to parse proxy parameters: {err}"),
                )),
            }
        }

        let mut endpoints = Vec::new();
        for item in doc.endpoints {
            let hint_name = item.get("name").and_then(|v| v.as_str()).map(str::to_owned);
            match serde_json::from_value::<EndpointNode>(item) {
                Ok(mut ep) => {
                    if matches!(ep.kind, EndpointKind::Interface { .. }) {
                        skipped_items.push(skipped(
                            SectionKind::Endpoint,
                            Some(&ep.name),
                            "Subscriptions cannot import local interface endpoints",
                        ));
                        continue;
                    }
                    ep.name = names.claim(&ep.name, "Endpoint");
                    endpoints.push(ep);
                }
                Err(err) => skipped_items.push(skipped(
                    SectionKind::Endpoint,
                    hint_name.as_deref(),
                    format!("Failed to parse endpoint parameters: {err}"),
                )),
            }
        }

        prune_dangling_dialers(&mut proxies, &mut endpoints, &mut skipped_items);

        let mut groups = Vec::new();
        let mut rule_sets = Vec::new();
        let mut scripts = Vec::new();
        let mut rules = Vec::new();

        if options.scope == ParseScope::Profile {
            for item in doc.groups {
                let hint_name = item.get("name").and_then(|v| v.as_str()).map(str::to_owned);
                match serde_json::from_value::<ProxyGroup>(item) {
                    Ok(mut group) => {
                        group.name = names.claim(&group.name, "Group");
                        groups.push(group);
                    }
                    Err(err) => skipped_items.push(skipped(
                        SectionKind::Group,
                        hint_name.as_deref(),
                        format!("Invalid proxy group structure: {err}"),
                    )),
                }
            }

            let valid_targets = build_valid_targets(&proxies, &endpoints, &groups);
            for group in &mut groups {
                if let GroupSource::Manual { members } = &mut group.source {
                    members.retain(|member| {
                        let keep = valid_targets.contains(&member.to_ascii_lowercase());
                        if !keep {
                            skipped_items.push(skipped(
                                SectionKind::Group,
                                Some(&group.name),
                                format!("Member '{member}' is not among imported outbounds or groups; ignored"),
                            ));
                        }
                        keep
                    });
                }
            }

            let mut rule_set_names = HashSet::new();
            for item in doc.rule_sets {
                let hint_name = item.get("name").and_then(|v| v.as_str()).map(str::to_owned);
                match serde_json::from_value::<RuleSet>(item) {
                    Ok(set) => {
                        if let Some(err) = label_error(&set.name, "rule set name") {
                            skipped_items.push(skipped(SectionKind::RuleSet, Some(&set.name), err));
                            continue;
                        }
                        if !rule_set_names.insert(set.name.to_ascii_lowercase()) {
                            skipped_items.push(skipped(
                                SectionKind::RuleSet,
                                Some(&set.name),
                                "Duplicate rule set name; skipped",
                            ));
                            continue;
                        }
                        rule_sets.push(set);
                    }
                    Err(err) => skipped_items.push(skipped(
                        SectionKind::RuleSet,
                        hint_name.as_deref(),
                        format!("Invalid rule set structure: {err}"),
                    )),
                }
            }

            let mut valid_scripts = HashSet::new();
            for item in doc.scripts {
                let script = match serde_json::from_value::<ScriptDefinition>(item) {
                    Ok(script) => script,
                    Err(error) => {
                        skipped_items.push(skipped(
                            SectionKind::Script,
                            None,
                            format!("Invalid script structure: {error}"),
                        ));
                        continue;
                    }
                };
                if let Some(error) = label_error(&script.name, "script name") {
                    skipped_items.push(skipped(SectionKind::Script, Some(&script.name), error));
                    continue;
                }
                let name = script.name.to_lowercase();
                let id = script.id.as_deref().map(str::to_lowercase);
                if valid_scripts.contains(&name)
                    || id.as_ref().is_some_and(|key| valid_scripts.contains(key))
                {
                    skipped_items.push(skipped(
                        SectionKind::Script,
                        Some(&script.name),
                        "Duplicate script name or ID",
                    ));
                    continue;
                }
                valid_scripts.insert(name);
                valid_scripts.extend(id);
                scripts.push(script);
            }

            let valid_rule_sets = empty_rule_set_names(&rule_sets);
            for raw_rule in doc.rules {
                use config_model::v1::{RuleAction, RuleEntry};
                match serde_json::from_value::<RuleEntry>(raw_rule) {
                    Ok(RuleEntry::Text(line)) => {
                        if line.trim().is_empty() || line.trim_start().starts_with('#') {
                            continue;
                        }
                        match normalize_rule_line(
                            &line,
                            &options.namespace,
                            &valid_targets,
                            &valid_rule_sets,
                            Some(&valid_scripts),
                        ) {
                            Ok(normalized) => rules.push(RuleEntry::Text(normalized)),
                            Err(reason) => skipped_items.push(skipped(
                                SectionKind::Rule,
                                Some(line.trim()),
                                reason,
                            )),
                        }
                    }
                    Ok(RuleEntry::Object(mut rule)) => {
                        let RuleAction::Route { target } = &mut rule.action;
                        let normalized = crate::common::resolve_rule_target(target, &valid_targets)
                            .and_then(|name| {
                                *target = name;
                                scope_condition(
                                    &mut rule.when,
                                    &options.namespace,
                                    &valid_targets,
                                    &valid_rule_sets,
                                    &valid_scripts,
                                )
                            });
                        match normalized {
                            Ok(()) => rules.push(RuleEntry::Object(rule)),
                            Err(reason) => skipped_items.push(skipped(
                                SectionKind::Rule,
                                rule.name.as_deref(),
                                reason,
                            )),
                        }
                    }
                    Err(err) => skipped_items.push(skipped(
                        SectionKind::Rule,
                        None,
                        format!("Invalid rule structure: {err}"),
                    )),
                }
            }
        } else if !doc.groups.is_empty() || !doc.rules.is_empty() || !doc.rule_sets.is_empty() {
            // Silently ignore proxy groups and rules in NodesOnly mode to keep lightweight node-subscription semantics; upper layers can switch to Profile if needed.
        }

        // Ensure the validation helper reference is not left unused.
        let _ = node_name_error;

        Ok(ParsedBundle {
            format: FormatKind::Cage,
            namespace: options.namespace.clone(),
            meta,
            proxies,
            endpoints,
            groups,
            rule_sets,
            scripts,
            rules,
            external_providers: Vec::new(),
            skipped: skipped_items,
        })
    }
}

#[cfg(test)]
mod balance_tests {
    use crate::{BalanceStrategy, Cage, Format, GroupType, Input, ParseOptions, ParseScope};

    #[test]
    fn native_profile_imports_named_scripts_and_their_references() {
        let input = Input::new(
            br#"{
            "scripts": [{"id":"check","name":"Check","code":"function match() { return true; }"}],
            "rules": ["script.ref,check,DIRECT"]
        }"#,
        );
        assert!(Cage.matches(&input));
        let bundle = Cage.parse(&input, &ParseOptions::profile("")).unwrap();
        assert_eq!(bundle.scripts[0].name, "Check");
        assert_eq!(bundle.rules, ["script.ref,check,DIRECT"]);
        let nodes_only = Cage.parse(&input, &ParseOptions::new("")).unwrap();
        assert!(nodes_only.scripts.is_empty());
    }

    #[test]
    fn native_profile_retains_load_balance_strategy() {
        let input = Input::new(br#"{"rules":["MATCH,balance"],"proxies":[{"name":"a","type":"socks5","server":"localhost","port":1080}],"groups":[{"name":"balance","type":"load-balance","source":{"type":"all"},"strategy":"round-robin"}]}"#);
        let bundle = Cage
            .parse(
                &input,
                &ParseOptions {
                    scope: ParseScope::Profile,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(bundle.groups.len(), 1);
        assert_eq!(bundle.groups[0].kind, GroupType::LoadBalance);
        assert_eq!(bundle.groups[0].strategy, Some(BalanceStrategy::RoundRobin));
    }
}

fn scope_condition(
    condition: &mut config_model::v1::RuleCondition,
    namespace: &str,
    targets: &HashSet<String>,
    sets: &HashSet<String>,
    scripts: &HashSet<String>,
) -> Result<(), String> {
    use config_model::v1::{RuleCondition, RuleConditionObject as C};
    match condition {
        RuleCondition::Text(text) => {
            let normalized = normalize_rule_line(
                &format!("{text},DIRECT"),
                namespace,
                targets,
                sets,
                Some(scripts),
            )?;
            *text = normalized
                .strip_suffix(",DIRECT")
                .unwrap_or(&normalized)
                .to_owned();
        }
        RuleCondition::Object(C::And { conditions } | C::Or { conditions }) => {
            for item in conditions {
                scope_condition(item, namespace, targets, sets, scripts)?;
            }
        }
        RuleCondition::Object(C::Not { condition }) => {
            scope_condition(condition, namespace, targets, sets, scripts)?
        }
        RuleCondition::Object(C::Tag { key, .. }) => {
            *key = crate::common::scope_tag(key, namespace)
        }
        RuleCondition::Object(C::RuleSet { value }) => {
            for name in value.as_slice() {
                if !sets.contains(&name.to_ascii_lowercase()) {
                    return Err(format!("Rule set '{name}' does not exist"));
                }
            }
        }
        RuleCondition::Object(C::ScriptRef { value }) => {
            for name in value.as_slice() {
                if !scripts.contains(&name.to_lowercase()) {
                    return Err(format!("Script '{name}' does not exist"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_structured_meta(
    header_meta: SubscriptionMeta,
    provider: Option<ProviderMeta>,
    account: Option<AccountMeta>,
    rule_set: Option<RuleSetMeta>,
) -> SubscriptionMeta {
    let mut merged = header_meta;
    if let Some(p) = &provider {
        if let Some(name) = p.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            merged.title = Some(name.to_owned());
        }
        if let Some(hours) = p.update_interval_hours {
            merged.update_interval_hours = Some(hours);
        }
        if let Some(home) = &p.homepage_url {
            merged.web_page_url = Some(home.clone());
        }
        if let Some(support) = &p.support_url {
            merged.support_url = Some(support.clone());
        }
    }
    let merged_account = match (account, merged.userinfo) {
        (Some(mut acc), Some(ui)) => {
            acc.upload_bytes = acc.upload_bytes.or(ui.upload);
            acc.download_bytes = acc.download_bytes.or(ui.download);
            acc.quota_bytes = acc.quota_bytes.or(ui.total.filter(|&v| v > 0));
            acc.expires_at = acc.expires_at.or(ui.expire.filter(|&v| v > 0));
            if acc.used_bytes.is_none()
                && (acc.upload_bytes.is_some() || acc.download_bytes.is_some())
            {
                acc.used_bytes = Some(
                    acc.upload_bytes
                        .unwrap_or(0)
                        .saturating_add(acc.download_bytes.unwrap_or(0)),
                );
            }
            Some(acc)
        }
        (Some(acc), None) => Some(acc),
        (None, _) => None,
    };
    if let Some(acc) = &merged_account {
        let existing = merged.userinfo.unwrap_or_default();
        merged.userinfo = Some(UserInfo {
            upload: acc.upload_bytes.or(existing.upload),
            download: acc.download_bytes.or(existing.download),
            total: acc.quota_bytes.or(existing.total),
            expire: acc.expires_at.or(existing.expire),
        });
    }
    merged.provider = provider;
    merged.account = merged_account;
    merged.rule_set = rule_set;
    merged
}

#[cfg(test)]
#[test]
fn structured_rule_import_preserves_metadata_and_scopes_tags() {
    let input=Input::new(br#"{"proxies":[{"name":"p","type":"socks5","server":"localhost","port":1080}],"rules":[{"id":"r","name":"structured","enabled":false,"when":{"type":"and","conditions":[{"type":"tag","key":"class","value":true},{"type":"dst.port","value":443}]},"action":{"type":"route","target":"p"}}]}"#);
    let parsed=Cage.parse(&input,&ParseOptions::profile("remote")).unwrap();
    assert!(parsed.skipped.is_empty(),"{:?}",parsed.skipped);
    let saved=serde_json::to_value(&parsed.rules).unwrap();
    assert_eq!(saved[0]["id"],"r");
    assert_eq!(saved[0]["enabled"],false);
    assert_eq!(saved[0]["when"]["conditions"][0]["key"],"remote:class");
}
