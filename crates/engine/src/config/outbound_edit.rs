//! Edits local outbound references in raw config documents. Subscription caches and runtime-expanded resources are not written back.
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Resource {
    Proxy,
    Endpoint,
    Group,
}

impl Resource {
    fn field(self) -> &'static str {
        match self {
            Self::Proxy => "proxies",
            Self::Endpoint => "endpoints",
            Self::Group => "groups",
        }
    }
}

#[derive(Deserialize)]
pub struct Edit {
    pub config: Value,
    pub resource: Resource,
    pub original: String,
    pub replacement: Option<Value>,
}

#[derive(Default, Serialize)]
pub struct References {
    pub rules: usize,
    pub dialers: usize,
    pub groups: Vec<String>,
    pub routing: usize,
    pub providers: usize,
}

impl References {
    pub fn is_used(&self) -> bool {
        !self.groups.is_empty() || self.rules + self.dialers + self.routing + self.providers != 0
    }
}

#[derive(Serialize)]
pub struct ResultDocument {
    pub references: References,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<Value>,
}

// None means the reference remains valid but should keep its original text on rename (e.g., a stable ID).
struct Names(std::collections::BTreeMap<String, Option<String>>);

impl Names {
    fn new(resource: Resource, original: &str, id: Option<&str>, renamed: Option<&str>) -> Self {
        let mut names = std::collections::BTreeMap::new();
        if matches!(resource, Resource::Proxy) {
            let qualified = format!("local/{}", id.unwrap_or(original)).to_lowercase();
            let next = renamed
                .filter(|_| id.is_none())
                .map(|name| format!("local/{name}"));
            names.insert(qualified, next);
            if let Some(id) = id {
                names.insert(id.to_lowercase(), None);
            }
        }
        names.insert(original.to_lowercase(), renamed.map(str::to_owned));
        Self(names)
    }

    fn update_text(&self, text: &mut String, range: std::ops::Range<usize>) -> bool {
        let Some(replacement) = self.0.get(&text[range.clone()].to_lowercase()) else {
            return false;
        };
        if let Some(name) = replacement {
            text.replace_range(range, name);
        }
        true
    }

    fn update(&self, slot: Option<&mut Value>) -> bool {
        let Some(Value::String(name)) = slot else {
            return false;
        };
        self.update_text(name, 0..name.len())
    }

    fn visit(&self, doc: &mut Value, refs: &mut References) {
        for rule in array(doc, "rules") {
            if let Value::String(line) = rule
                && let Some(range) = policy::rule::stored_target(line)
                && self.update_text(line, range)
            {
                refs.rules += 1;
            } else if self.update(rule.pointer_mut("/action/target")) {
                refs.rules += 1;
            }
        }
        for field in ["proxies", "endpoints"] {
            for item in array(doc, field) {
                refs.dialers += usize::from(self.update(item.get_mut("dialer")));
            }
        }
        for group in array(doc, "groups") {
            self.update(group.get_mut("selected"));
            // All-member and filter groups re-select automatically when a node is removed; only explicit members block deletion.
            let mut used = false;
            for member in array(&mut group["source"], "members") {
                used |= self.update(Some(member));
            }
            if used && let Some(name) = group["name"].as_str() {
                refs.groups.push(name.to_owned());
            }
        }
        let dns = |field: Option<&mut Value>| -> usize {
            let Some(dns) = field else { return 0 };
            array(dns, "upstreams")
                .iter_mut()
                .map(|upstream| usize::from(self.update(upstream.get_mut("outbound"))))
                .sum()
        };
        refs.routing += dns(doc.get_mut("dns"));
        for mode in ["global", "rule", "direct"] {
            if let Some(settings) = doc.get_mut("routing").and_then(|r| r.get_mut(mode)) {
                refs.routing += usize::from(self.update(settings.get_mut("outbound")));
                refs.routing += dns(settings.get_mut("dns"));
            }
        }
        refs.providers += usize::from(self.update(doc.pointer_mut("/provider/update/outbound")));
        if let Some(provider) = doc.get_mut("provider") {
            for source in array(provider, "sources") {
                refs.providers += usize::from(self.update(source.pointer_mut("/update/outbound")));
            }
        }
    }
}

fn array<'a>(doc: &'a mut Value, field: &str) -> &'a mut [Value] {
    doc.get_mut(field)
        .and_then(Value::as_array_mut)
        .map(Vec::as_mut_slice)
        .unwrap_or_default()
}

// Objects inherit field-by-field; arrays override wholesale. Only write overrides for fields that actually differ from the base config.
fn set_differences(layer: &mut Value, inherited: &Value, desired: &Value) {
    if inherited == desired {
        return;
    }
    if let (Some(before), Some(after)) = (inherited.as_object(), desired.as_object()) {
        for (key, value) in after {
            if before.get(key) != Some(value) {
                set_differences(&mut layer[key], &inherited[key], value);
            }
        }
    } else {
        *layer = desired.clone();
    }
}

// Arrays override wholesale; non-overridden outbound lists are read from the base config.
fn check_name(
    base: &Value,
    layer: &Value,
    resource: Resource,
    index: usize,
    name: &str,
) -> Result<(), String> {
    let key = name.to_lowercase();
    for field in ["proxies", "endpoints", "groups"] {
        let items = layer[field].as_array().or_else(|| base[field].as_array());
        for (i, item) in items.into_iter().flatten().enumerate() {
            if field == resource.field() && i == index {
                continue;
            }
            if item["name"]
                .as_str()
                .is_some_and(|n| n.to_lowercase() == key)
                || field == "proxies"
                    && item["id"]
                        .as_str()
                        .is_some_and(|id| id.to_lowercase() == key)
            {
                return Err(format!("Duplicate outbound name: {name}"));
            }
        }
    }
    Ok(())
}

pub fn edit(request: Edit, platform: Option<&str>) -> Result<ResultDocument, String> {
    let Edit {
        mut config,
        resource,
        original,
        mut replacement,
    } = request;
    let field = resource.field();
    let platform = platform.filter(|p| config["platforms"][p][field].is_array());
    let owner = platform.map_or(&config, |p| &config["platforms"][p]);
    let items = owner[field].as_array().ok_or("Configuration item not found")?;
    let index = items
        .iter()
        .position(|item| item["name"].as_str() == Some(&original))
        .ok_or("Configuration item not found")?;
    let id = matches!(resource, Resource::Proxy)
        .then(|| items[index]["id"].as_str())
        .flatten()
        .map(str::to_owned);
    if let (Some(value), Some(id)) = (&mut replacement, &id) {
        value
            .as_object_mut()
            .ok_or("Invalid proxy configuration")?
            .insert("id".into(), Value::String(id.clone()));
    }
    let new_name = match &replacement {
        Some(value) => value["name"].as_str().ok_or("Name is required")?,
        None => &original,
    }
    .to_owned();
    if let Some(message) = super::node_name_error(&new_name, "Outbound") {
        return Err(message);
    }
    if replacement.is_some() {
        check_name(&config, owner, resource, index, &new_name)?;
        if platform.is_none()
            && let Some(layers) = config["platforms"].as_object()
        {
            for layer in layers.values().filter(|v| !v[field].is_array()) {
                check_name(&config, layer, resource, index, &new_name)?;
            }
        }
    }
    let names = Names::new(
        resource,
        &original,
        id.as_deref(),
        replacement.as_ref().map(|_| new_name.as_str()),
    );
    let mut refs = References::default();
    let writing = replacement.is_some();
    let mut platforms = config.as_object_mut().and_then(|o| o.remove("platforms"));
    if let Some(p) = platform {
        let layer = &mut platforms.as_mut().unwrap()[p];
        let mut effective = config.clone();
        super::platforms::merge_config(&mut effective, layer);
        let mut updated = effective.clone();
        if let Some(item) = replacement {
            updated[field][index] = item;
        }
        names.visit(&mut updated, &mut refs);
        if writing {
            set_differences(layer, &effective, &updated);
        }
    } else {
        let base = platforms
            .as_ref()
            .and_then(Value::as_object)
            .filter(|layers| writing && layers.values().any(|layer| layer[field].is_array()))
            .map(|_| config.clone());
        if let Some(item) = replacement {
            config[field][index] = item;
        }
        names.visit(&mut config, &mut refs);
        if let Some(layers) = platforms.as_mut().and_then(Value::as_object_mut) {
            for layer in layers.values_mut().filter(|v| v.is_object()) {
                if !layer[field].is_array() {
                    names.visit(layer, &mut refs);
                } else if let Some(base) = &base {
                    // This platform defines its own outbound list; preserve its previously inherited references.
                    let mut before = base.clone();
                    let mut after = config.clone();
                    super::platforms::merge_config(&mut before, layer);
                    super::platforms::merge_config(&mut after, layer);
                    set_differences(layer, &after, &before);
                }
            }
        }
    }
    if let Some(platforms) = platforms {
        config["platforms"] = platforms;
    }
    Ok(ResultDocument {
        references: refs,
        config: writing.then_some(config),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(config: &Value, replacement: Option<Value>) -> Edit {
        Edit {
            config: config.clone(),
            resource: Resource::Proxy,
            original: "old-node".into(),
            replacement,
        }
    }

    #[test]
    fn count_and_rename_the_same_outbound_references() {
        let config = json!({"rules":[" IP-CIDR,10.0.0.0/8,  old-node  ,no-resolve ","  # disabled: AND,((DOMAIN,old-node),(DOMAIN-KEYWORD,local/old-node)),  local/old-node  ","# old-node","MATCH,source/old-node","MATCH,DIRECT","# disabled: script.inline,\"let s = \"\"old-node\"\";\ns\",old-node"],"routing":{"mode":"direct","global":{"outbound":"old-node","dns":{"upstreams":[{"outbound":"old-node"}]}}},"dns":{"upstreams":[{"outbound":"old-node","name":"old-node"}]},"provider":{"sources":[{"update":{"mode":"outbound","outbound":"old-node"}}],"update":{"mode":"direct-first","outbound":"old-node"}},"proxies":[{"name":"old-node"},{"name":"downstream","dialer":"old-node"}],"endpoints":[{"name":"endpoint","dialer":"old-node"}],"groups":[{"name":"manual","source":{"type":"manual","members":["old-node","source/old-node"]},"selected":"old-node"}]});
        let count = edit(request(&config, None), None).unwrap();
        assert!(count.config.is_none());
        let refs = count.references;
        assert_eq!(
            (
                refs.rules,
                refs.groups.len(),
                refs.dialers,
                refs.routing,
                refs.providers
            ),
            (3, 1, 2, 3, 2)
        );
        let result = edit(request(&config, Some(json!({"name":"new-node"}))), None).unwrap();
        assert_eq!(result.references.rules, refs.rules);
        let next = result.config.unwrap();
        assert_eq!(
            next["rules"],
            json!([
                " IP-CIDR,10.0.0.0/8,  new-node  ,no-resolve ",
                "  # disabled: AND,((DOMAIN,old-node),(DOMAIN-KEYWORD,local/old-node)),  local/new-node  ",
                "# old-node",
                "MATCH,source/old-node",
                "MATCH,DIRECT",
                "# disabled: script.inline,\"let s = \"\"old-node\"\";\ns\",new-node"
            ])
        );
        assert_eq!(next["dns"]["upstreams"][0]["name"], "old-node");
        assert_eq!(
            next["groups"][0]["source"]["members"],
            json!(["new-node", "source/old-node"])
        );
        for path in [
            "/proxies/1/dialer",
            "/endpoints/0/dialer",
            "/groups/0/selected",
            "/routing/global/outbound",
            "/routing/global/dns/upstreams/0/outbound",
            "/dns/upstreams/0/outbound",
            "/provider/update/outbound",
            "/provider/sources/0/update/outbound",
        ] {
            assert_eq!(next.pointer(path), Some(&json!("new-node")), "{path}");
        }
    }

    #[test]
    fn platform_rename_only_overrides_affected_inherited_fields() {
        let config = json!({"rules":["MATCH,old-node"],"dns":{"timeoutMs":1234,"upstreams":[{"outbound":"old-node"}]},"proxies":[{"name":"old-node","id":"stable"}],"platforms":{"ios":{"proxies":[{"name":"old-node","id":"mobile"}]},"android":{"rules":["MATCH,local/stable","MATCH,old-node"]}}});
        let replacement = Some(json!({"name":"new-node"}));
        let ios = edit(request(&config, replacement.clone()), Some("ios"))
            .unwrap()
            .config
            .unwrap();
        assert_eq!(ios["rules"], config["rules"]);
        assert_eq!(ios["platforms"]["android"], config["platforms"]["android"]);
        assert_eq!(
            ios["platforms"]["ios"],
            json!({"rules":["MATCH,new-node"],"dns":{"upstreams":[{"outbound":"new-node"}]},"proxies":[{"name":"new-node","id":"mobile"}]})
        );
        let base = edit(request(&config, replacement), Some("android"))
            .unwrap()
            .config
            .unwrap();
        assert_eq!(base["proxies"][0]["id"], "stable");
        assert_eq!(base["rules"], json!(["MATCH,new-node"]));
        assert_eq!(
            base["platforms"]["android"]["rules"],
            json!(["MATCH,local/stable", "MATCH,new-node"])
        );
        assert_eq!(base["platforms"]["ios"]["rules"], config["rules"]);
        assert_eq!(
            base["platforms"]["ios"]["dns"],
            json!({"upstreams":[{"outbound":"old-node"}]})
        );
        assert_eq!(
            base["platforms"]["ios"]["proxies"],
            config["platforms"]["ios"]["proxies"]
        );
    }

    #[test]
    fn saved_config_resolves_stable_ids_after_a_rename() {
        let config = json!({
            "proxies":[
                {"name":"first","type":"socks5","server":"localhost","port":1080},
                {"name":"old-node","id":"stable","type":"socks5","server":"localhost","port":1081}
            ],
            "groups":[{"name":"manual","source":{"type":"manual","members":["first","stable"]},"selected":"stable"}],
            "rules":["MATCH,local/stable", "# disabled: MATCH,old-node"]
        });
        let mut replacement = config["proxies"][1].clone();
        replacement["name"] = json!("new-node");
        let next = edit(request(&config, Some(replacement)), None).unwrap();
        assert_eq!(next.references.rules, 2);
        let saved: crate::ProxyConfig = crate::fixtures::parse(next.config.unwrap()).unwrap();
        assert_eq!(saved.proxy_groups[0].selected.as_deref(), Some("stable"));
        let effective = saved.effective().unwrap();
        assert_eq!(
            effective.proxy_groups[0].selected.as_deref(),
            Some("new-node")
        );
        assert_eq!(effective.rules[0], "MATCH,new-node");
        effective.validate().unwrap();
    }

    #[test]
    fn rename_rejects_a_collision_in_an_inheriting_platform() {
        let config = json!({"proxies":[{"name":"old-node"}],"platforms":{"android":{"endpoints":[{"name":"new-node"}]}}});
        assert!(edit(request(&config, Some(json!({"name":"new-node"}))), None).is_err());
    }
}
