use crate::{GroupSource, ProxyConfig};
use policy::rule;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

fn key(value: &str) -> String {
    value.to_lowercase()
}

pub fn node_identity(reference: &str) -> String {
    format!("provider_{:x}", Sha256::digest(reference.as_bytes()))
}
fn insert(map: &mut BTreeMap<String, String>, reference: &str, name: &str) -> Result<(), String> {
    if let Some(old) = map.insert(key(reference), name.into())
        && old != name
    {
        return Err(format!("Ambiguous resource reference: {reference}"));
    }
    Ok(())
}
fn id<'a>(id: Option<&'a str>, name: &'a str) -> Result<&'a str, String> {
    let id = id.unwrap_or(name);
    if id.is_empty()
        || id.trim() != id
        || id.contains(['/', ',', '(', ')'])
        || id.chars().any(char::is_control)
    {
        return Err(format!("Invalid resource ID: {id}"));
    }
    Ok(id)
}

pub fn compose(input: &ProxyConfig) -> Result<ProxyConfig, String> {
    compose_with_missing(input.clone(), |_| {})
}

pub(crate) fn compose_with_missing(
    mut config: ProxyConfig,
    missing: impl Fn(&str),
) -> Result<ProxyConfig, String> {
    config.resources_resolved = true;
    let providers = std::mem::take(&mut config.providers);
    let mut cache = std::mem::take(&mut config.provider_resources);
    let cached_sources: HashSet<_> = cache.keys().cloned().collect();
    let mut nodes = BTreeMap::new();
    let mut sets = BTreeMap::new();
    let mut scripts = BTreeMap::new();
    for node in &config.proxies {
        insert(&mut nodes, &node.name, &node.name)?;
        if let Some(identity) = &node.id {
            insert(&mut nodes, identity, &node.name)?;
        }
        insert(
            &mut nodes,
            &format!("local/{}", node.id.as_deref().unwrap_or(&node.name)),
            &node.name,
        )?;
    }
    for endpoint in &config.endpoints {
        insert(&mut nodes, &endpoint.name, &endpoint.name)?;
    }
    for group in &config.proxy_groups {
        insert(&mut nodes, &group.name, &group.name)?;
    }
    for set in &config.rule_sets {
        insert(&mut sets, &set.name, &set.name)?;
        if let Some(identity) = &set.id {
            insert(&mut sets, identity, &set.name)?;
        }
        insert(
            &mut sets,
            &format!("local/{}", set.id.as_deref().unwrap_or(&set.name)),
            &set.name,
        )?;
    }
    for script in &config.scripts {
        insert(&mut scripts, &script.name, &script.name)?;
        if let Some(identity) = &script.id {
            insert(
                &mut scripts,
                id(Some(identity), &script.name)?,
                &script.name,
            )?;
        }
        let reference = format!("local/{}", script.id.as_deref().unwrap_or(&script.name));
        insert(&mut scripts, &reference, &script.name)?;
    }
    let mut sources = HashSet::new();
    let mut remote_sets = Vec::new();
    let mut display_names = BTreeMap::new();
    let mut geo_files = HashSet::new();
    for provider in &providers {
        provider.validate()?;
        if !sources.insert(&provider.id) {
            return Err(format!("Duplicate provider ID: {}", provider.id));
        }
        if let Some(file) = provider.format.geo_file() {
            if !geo_files.insert(file) {
                return Err(format!(
                    "Multiple providers configured for geo data '{}'",
                    file.name()
                ));
            }
            config.providers.push(provider.clone());
            continue;
        }
        let Some(resources) = cache.remove(&provider.id) else {
            continue;
        };
        let mut remote_names = BTreeMap::new();
        for node in &resources.proxies {
            let reference = format!("{}/{}", provider.id, id(node.id.as_deref(), &node.name)?);
            insert(&mut nodes, &reference, &reference)?;
            insert(&mut remote_names, &node.name, &reference)?;
            if let Some(identity) = &node.id {
                insert(&mut remote_names, identity, &reference)?;
            }
            let mut node = node.clone();
            display_names.insert(reference.clone(), node.name.clone());
            node.name = reference.clone();
            node.id = Some(node_identity(&reference));
            config.proxies.push(node);
        }
        for node in config
            .proxies
            .iter_mut()
            .filter(|n| n.name.starts_with(&format!("{}/", provider.id)))
        {
            if let Some(dialer) = &mut node.dialer {
                if !dialer.eq_ignore_ascii_case("DIRECT") {
                    *dialer = remote_names.get(&key(dialer)).cloned().ok_or_else(|| {
                        format!("Unknown dialer '{dialer}' in provider '{}'", provider.name)
                    })?;
                }
            }
        }
        let mut remote_refs = BTreeMap::new();
        let mut remote_scripts = BTreeMap::new();
        for script in &resources.scripts {
            let reference = format!(
                "{}/{}",
                provider.id,
                id(script.id.as_deref(), &script.name)?
            );
            insert(&mut scripts, &reference, &reference)?;
            insert(&mut remote_scripts, &script.name, &reference)?;
            if let Some(identity) = &script.id {
                insert(&mut remote_scripts, identity, &reference)?;
            }
            config.scripts.push(crate::ScriptDefinition {
                name: reference,
                ..script.clone()
            });
        }
        for set in &resources.rule_sets {
            let reference = format!("{}/{}", provider.id, id(set.id.as_deref(), &set.name)?);
            insert(&mut sets, &reference, &reference)?;
            insert(&mut remote_refs, &set.name, &reference)?;
            if let Some(identity) = &set.id {
                insert(&mut remote_refs, identity, &reference)?;
            }
        }
        for mut set in resources.rule_sets {
            set.name = format!("{}/{}", provider.id, id(set.id.as_deref(), &set.name)?);
            for line in &mut set.rules {
                *line = rule::rewrite_references(
                    line,
                    true,
                    |r| {
                        remote_refs
                            .get(&key(r))
                            .cloned()
                            .ok_or_else(|| format!("Rule set reference does not exist: {r}"))
                    },
                    |r| {
                        remote_scripts
                            .get(&key(r))
                            .cloned()
                            .ok_or_else(|| format!("Script reference does not exist: {r}"))
                    },
                    |r| Ok(r.into()),
                )?;
            }
            remote_sets.push(set);
        }
    }
    let report_missing = |reference: &str| {
        if let Some((source, _)) = reference.split_once('/')
            && let Some(provider) = providers.iter().find(|p| {
                p.format.geo_file().is_none() && p.id.eq_ignore_ascii_case(source)
            })
            && !cached_sources.contains(&provider.id)
        {
            missing(&provider.id);
        }
    };
    let resolve_node = |r: &str| -> Result<String, String> {
        if ["DIRECT", "REJECT", "PASS"]
            .iter()
            .any(|x| r.eq_ignore_ascii_case(x))
        {
            return Ok(r.into());
        }
        nodes.get(&key(r)).cloned().ok_or_else(|| {
            report_missing(r);
            format!("Unknown outbound: {r}")
        })
    };
    let resolve_set = |r: &str| {
        sets.get(&key(r)).cloned().ok_or_else(|| {
            report_missing(r);
            format!("Rule set reference does not exist: {r}")
        })
    };
    let resolve_script = |r: &str| {
        scripts.get(&key(r)).cloned().ok_or_else(|| {
            report_missing(r);
            format!("Script reference does not exist: {r}")
        })
    };
    if let Some(update) = &mut config.provider_update {
        update.resolve(&resolve_node)?;
    }
    for provider in &providers {
        if let Some(mut update) = provider.provider_update.clone() {
            update.resolve(&resolve_node)?;
        }
    }
    for group in &mut config.proxy_groups {
        if let GroupSource::Filter { filter } = &group.source {
            if !filter.providers.is_empty() || filter.name.is_some() {
                for source in &filter.providers {
                    if source != "local" && !providers.iter().any(|p| p.id == *source) {
                        return Err(format!("Filter provider does not exist: {source}"));
                    }
                }
                let pattern = filter
                    .name
                    .as_ref()
                    .filter(|s| !s.is_empty())
                    .map(|s| regex::Regex::new(s).map_err(|_| "Invalid node name regex".to_owned()))
                    .transpose()?;
                let mut members = Vec::new();
                for node in &config.proxies {
                    let source = if display_names.contains_key(&node.name) {
                        node.name.split('/').next().unwrap()
                    } else {
                        "local"
                    };
                    let name = display_names.get(&node.name).unwrap_or(&node.name);
                    if (filter.providers.is_empty() || filter.providers.iter().any(|p| p == source))
                        && pattern.as_ref().is_none_or(|p| p.is_match(name))
                        && (filter.countries.is_empty()
                            || node.country.as_ref().is_some_and(|c| {
                                filter.countries.iter().any(|f| f.eq_ignore_ascii_case(c))
                            }))
                        && (filter.tags.is_empty()
                            || filter
                                .tags
                                .iter()
                                .any(|tag| node.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))))
                    {
                        members.push(node.name.clone());
                    }
                }
                group.source = GroupSource::Manual { members };
            }
        }
        if let GroupSource::Manual { members } = &mut group.source {
            *members = members
                .iter()
                .map(|r| resolve_node(r))
                .collect::<Result<_, _>>()?;
        }
        if let Some(selected) = &mut group.selected {
            *selected = resolve_node(selected)?;
        }
    }
    for node in &mut config.proxies {
        if let Some(dialer) = &mut node.dialer {
            *dialer = resolve_node(dialer)?;
        }
    }
    for endpoint in &mut config.endpoints {
        if let Some(dialer) = &mut endpoint.dialer {
            *dialer = resolve_node(dialer)?;
        }
    }
    for set in &mut config.rule_sets {
        set.rules = set
            .rules
            .iter()
            .map(|l| {
                rule::rewrite_references(l, true, &resolve_set, &resolve_script, &resolve_node)
            })
            .collect::<Result<_, _>>()?;
    }
    config.rule_sets.extend(remote_sets);
    for (index, classifier) in config.classifier.iter_mut().enumerate() {
        classifier
            .rewrite_sets(&resolve_set)
            .map_err(|error| format!("Classifier '{}': {error}", classifier.label(index)))?;
    }
    for entry in &mut config.rules {
        rule::v1::rewrite_rule(entry, &resolve_set, &resolve_script, &resolve_node)?;
    }
    if let Some(routing) = &mut config.routing {
        for mode in [&mut routing.global, &mut routing.direct] {
            if let Some(outbound) = &mut mode.outbound {
                *outbound = resolve_node(outbound)?;
            }
        }
    }
    // DNS outbound references follow the same resolution rules.
    if let Some(dns) = &mut config.dns {
        let mut value = serde_json::to_value(&*dns).map_err(|e| e.to_string())?;
        fn walk(
            value: &mut serde_json::Value,
            map: &impl Fn(&str) -> Result<String, String>,
        ) -> Result<(), String> {
            match value {
                serde_json::Value::Object(fields) => {
                    for (key, value) in fields {
                        if key == "outbound" {
                            if let Some(name) = value.as_str() {
                                *value = serde_json::Value::String(map(name)?);
                            }
                        } else {
                            walk(value, map)?;
                        }
                    }
                }
                serde_json::Value::Array(values) => {
                    for value in values {
                        walk(value, map)?;
                    }
                }
                _ => {}
            }
            Ok(())
        }
        walk(&mut value, &resolve_node)?;
        *dns = serde_json::from_value(value).map_err(|e| e.to_string())?;
    }
    Ok(config)
}
