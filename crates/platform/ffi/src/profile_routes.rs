use engine::ProxyConfig;
use flow::{
    AppProtocol, ApplicationIdentity, Endpoint, FlowDescriptor, InboundContext, NetworkContext,
    Transport,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::ffi::c_char;
use std::net::IpAddr;

#[derive(Deserialize)]
struct Request {
    prepared: Value,
    #[serde(default)]
    action: Action,
    #[serde(default, rename = "preferredGroup")]
    preferred_group: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DetectionInput {
    host: String,
    #[serde(default)]
    destination_ip: Option<String>,
    port: u16,
    transport: Transport,
    #[serde(default)]
    protocol: Option<AppProtocol>,
    #[serde(default)]
    source: Option<Endpoint>,
    #[serde(default)]
    source_mac: Option<flow::MacAddress>,
    #[serde(default)]
    application: Option<ApplicationIdentity>,
    #[serde(default = "default_network_context")]
    network: NetworkContext,
    #[serde(default)]
    inbound: Option<InboundContext>,
}

fn default_network_context() -> NetworkContext {
    NetworkContext {
        interface: None,
        interface_type: None,
        service: None,
        is_bound: None,
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DetectionResult {
    decision: policy::Decision,
    mode: engine::RoutingMode,
    matched_index: Option<usize>,
    matches: Vec<bool>,
    tags: flow::Tags,
}

#[derive(Default, Deserialize)]
#[serde(tag = "operation", rename_all = "camelCase")]
enum Action {
    #[default]
    List,
    Select {
        group: String,
        node: String,
    },
    QuickSwitch {
        #[serde(default)]
        mode: Option<engine::RoutingMode>,
        #[serde(default)]
        target: Option<String>,
        #[serde(default)]
        step: Option<i32>,
        #[serde(default)]
        group: Option<String>,
    },
    Save {
        resource: Resource,
        original: Option<String>,
        value: Value,
    },
    Delete {
        resource: Resource,
        name: String,
    },
    Move {
        resource: Resource,
        name: String,
        earlier: bool,
    },
    Inspect {
        resource: Resource,
        name: String,
    },
    Clone {
        name: String,
        copy: String,
    },
    Import {
        text: String,
    },
    Share {
        name: String,
    },
    Refresh {
        name: String,
    },
    SaveRules {
        rules: Vec<String>,
    },
    InspectClassifier,
    SaveClassifier {
        classifier: Value,
    },
    InspectDns,
    SaveDns {
        document: crate::profile_dns::DnsEditorDocument,
    },
    ValidateDnsRule {
        rule: crate::profile_dns::DnsEditorRule,
    },
    DetectDns {
        #[serde(default)]
        document: Option<crate::profile_dns::DnsEditorDocument>,
        #[serde(default)]
        mode: Option<engine::RoutingMode>,
        domain: String,
        #[serde(default, rename = "recordType")]
        record_type: Option<String>,
    },
    SiteCategories,
    DetectRules {
        input: DetectionInput,
    },
    Latency,
    Speed {
        name: String,
    },
    SpeedStatus {
        id: String,
    },
    StopSpeed {
        id: String,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Resource {
    Proxy,
    Group,
    Endpoint,
    Provider,
    RuleSet,
}

impl Resource {
    fn field(self) -> &'static str {
        match self {
            Self::Proxy => "proxies",
            Self::Group => "groups",
            Self::Endpoint => "endpoints",
            Self::Provider => "provider/sources",
            Self::RuleSet => "ruleSets",
        }
    }

    fn outbound(self) -> Option<engine::outbound_edit::Resource> {
        use engine::outbound_edit::Resource as Outbound;
        match self {
            Self::Proxy => Some(Outbound::Proxy),
            Self::Endpoint => Some(Outbound::Endpoint),
            Self::Group => Some(Outbound::Group),
            _ => None,
        }
    }

    fn editor_kind(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Group => "group",
            Self::Endpoint => "endpoint",
            Self::Provider => "provider",
            Self::RuleSet => "rule-set",
        }
    }
    fn identity(self) -> &'static str {
        match self {
            Self::Provider => "id",
            _ => "name",
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mobile_profile_routes(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut c_char {
    unsafe {
        super::profiles::exchange(input, length, error, capacity, |bytes| {
            let request: Request = serde_json::from_slice(bytes).map_err(|_| "Unable to read proxy configuration")?;
            routes(request)
        })
    }
}

fn decode(prepared: &Value) -> Result<ProxyConfig, String> {
    let mut config: ProxyConfig = serde_json::from_value(document(prepared).clone())
        .map_err(|error| format!("Invalid proxy configuration: {error}"))?;
    if let Some(resources) = prepared
        .get("providerResources")
        .filter(|value| !value.is_null())
    {
        config.provider_resources =
            serde_json::from_value(resources.clone()).map_err(|_| "Unable to read provider resource cache")?;
    }
    Ok(config)
}

fn document(prepared: &Value) -> &Value {
    prepared.get("config").unwrap_or(prepared)
}

fn document_mut(prepared: &mut Value) -> &mut Value {
    if prepared.get("config").is_some() {
        &mut prepared["config"]
    } else {
        prepared
    }
}

fn field<'a>(document: &'a Value, path: &str) -> &'a Value {
    if path == "provider/sources" {
        &document["provider"]["sources"]
    } else {
        &document[path]
    }
}
fn field_mut<'a>(document: &'a mut Value, path: &str) -> &'a mut Value {
    if path == "provider/sources" {
        &mut document["provider"]["sources"]
    } else {
        &mut document[path]
    }
}
fn field_array<'a>(document: &'a Value, path: &str) -> &'a [Value] {
    field(&document["platforms"][std::env::consts::OS], path)
        .as_array()
        .or_else(|| field(document, path).as_array())
        .map_or(&[], Vec::as_slice)
}

fn field_slot_mut<'a>(prepared: &'a mut Value, path: &str) -> &'a mut Value {
    let document = document_mut(prepared);
    let platform = std::env::consts::OS;
    if field(&document["platforms"][platform], path).is_array() {
        field_mut(&mut document["platforms"][platform], path)
    } else {
        field_mut(document, path)
    }
}

fn resources(document: &Value, resource: Resource) -> &[Value] {
    field_array(document, resource.field())
}

fn resources_mut(prepared: &mut Value, resource: Resource) -> Result<&mut Vec<Value>, String> {
    let values = field_slot_mut(prepared, resource.field());
    if values.is_null() {
        *values = json!([]);
    }
    values.as_array_mut().ok_or_else(|| "Invalid resource list".into())
}

fn count_active_rules(rules: &[String]) -> usize {
    rules
        .iter()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .count()
}

fn index(values: &[Value], resource: Resource, name: &str) -> Result<usize, String> {
    values
        .iter()
        .position(|value| value[resource.identity()].as_str() == Some(name))
        .ok_or_else(|| "Configuration item not found".into())
}

fn node<'a>(config: &'a ProxyConfig, name: &str) -> Result<&'a engine::ProxyNode, String> {
    config
        .proxies
        .iter()
        .find(|node| node.name == name)
        .ok_or_else(|| "Proxy not found".into())
}

fn save_resource(
    prepared: &mut Value,
    resource: Resource,
    original: Option<&str>,
    value: Value,
) -> Result<(), String> {
    let identity = value[resource.identity()]
        .as_str()
        .filter(|name| !name.trim().is_empty())
        .ok_or("Please enter a name or identifier")?;
    let values = resources_mut(prepared, resource)?;
    if values.iter().any(|item| {
        item[resource.identity()].as_str().is_some_and(|name| {
            Some(name) != original && name.to_lowercase() == identity.to_lowercase()
        })
    }) {
        return Err("Name or identifier already exists".into());
    }
    if let Some(original) = original {
        let position = index(values, resource, original)?;
        values[position] = value;
    } else {
        values.push(value);
    }
    Ok(())
}

fn routes(request: Request) -> Result<Value, String> {
    let mut prepared = request.prepared;
    let preferred_group = request.preferred_group;
    let mut config = decode(&prepared)?;
    let effective = config.effective()?;
    let mut new_provider = None;
    match request.action {
        Action::List => {
            return list(
                document(&prepared),
                &config,
                &effective,
                preferred_group.as_deref(),
            );
        }
        Action::Inspect { resource, name } => {
            let values = resources(document(&prepared), resource);
            return match index(values, resource, &name) {
                Ok(position) => engine::editor_resource_from_document(
                    resource.editor_kind(),
                    values[position].clone(),
                ),
                Err(error) => match resource {
                    Resource::Proxy => engine::editor_resource_from_document(
                        "proxy",
                        encode(node(&effective, &name)?)?,
                    ),
                    Resource::RuleSet => {
                        let set = effective
                            .rule_sets
                            .iter()
                            .find(|item| item.name == name)
                            .ok_or(error)?;
                        encode(set)
                    }
                    _ => Err(error),
                },
            };
        }
        Action::InspectClassifier => {
            return Ok(Value::Array(
                field_array(document(&prepared), "classifiers").to_vec(),
            ));
        }
        Action::InspectDns => {
            return encode(&crate::profile_dns::inspect(
                document(&prepared),
                std::env::consts::OS,
            ));
        }
        Action::ValidateDnsRule { rule } => {
            crate::profile_dns::validate_rule(&rule)?;
            return Ok(Value::Null);
        }
        Action::DetectDns {
            document: draft,
            mode,
            domain,
            record_type,
        } => {
            return encode(&crate::profile_dns::detect(
                &prepared,
                draft.as_ref(),
                mode,
                &domain,
                record_type.as_deref().unwrap_or("A"),
                std::env::consts::OS,
            )?);
        }
        Action::SiteCategories => {
            let files = engine::providers::geo_data_files(&effective)?;
            return encode(&geo::site_categories_with(&files).unwrap_or_default());
        }
        Action::DetectRules { input } => {
            return encode(&detect_rules(&effective, input)?);
        }
        Action::Share { name } => {
            return encode(&engine::share_proxy_uri(node(&effective, &name)?));
        }
        Action::Latency => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Unable to start latency test")?;
            return encode(&runtime.block_on(engine::latency::detect(config))?);
        }
        Action::Speed { name } => {
            static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> =
                std::sync::OnceLock::new();
            let runtime = if let Some(runtime) = RUNTIME.get() {
                runtime
            } else {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(|_| "Unable to start speed test")?;
                RUNTIME.get_or_init(|| runtime)
            };
            let _guard = runtime.enter();
            return encode(&engine::speedtest::start(config, name)?);
        }
        Action::SpeedStatus { id } => return encode(&engine::speedtest::get(&id)?),
        Action::StopSpeed { id } => {
            engine::speedtest::cancel(&id)?;
            return Ok(Value::Null);
        }
        Action::Select { group, node } => {
            let selected = effective
                .proxy_groups
                .iter()
                .find(|item| item.name == group && !item.kind.is_auto())
                .ok_or("No manually selectable proxy group found")?;
            if !selected
                .members(&effective.proxies)
                .iter()
                .any(|item| item.name == node)
            {
                return Err("Proxy node is not a member of this group".into());
            }
            let values = resources_mut(&mut prepared, Resource::Group)?;
            let position = index(values, Resource::Group, &group)?;
            values[position]["selected"] = Value::String(node);
        }
        Action::QuickSwitch {
            mode,
            target,
            step,
            group,
        } => {
            apply_quick_switch(
                &mut prepared,
                &effective,
                mode,
                target.as_deref(),
                step,
                group.as_deref().or(preferred_group.as_deref()),
            )?;
        }
        Action::Save {
            resource,
            original,
            mut value,
        } => {
            value = engine::editor_resource_to_document(resource.editor_kind(), value)?;
            if matches!(resource, Resource::Provider) {
                let values = resources(document(&prepared), resource);
                let previous = original
                    .as_deref()
                    .map(|name| index(values, resource, name))
                    .transpose()?
                    .map(|i| &values[i]);
                if previous.is_none_or(|item| item != &value) {
                    new_provider = value["id"].as_str().map(str::to_owned);
                }
                if let Some(original) = original.as_deref() {
                    if value["id"].as_str() != Some(original) {
                        return Err("Provider ID cannot be modified".into());
                    }
                }
            } else if matches!(resource, Resource::RuleSet) {
                let rules: Vec<String> = value["rules"]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                if count_active_rules(&rules) == 0 {
                    return Err("Please add at least one match rule".into());
                }
                if let Some(original) = original.as_deref() {
                    let values = resources(document(&prepared), resource);
                    if let Ok(position) = index(values, resource, original) {
                        if value.get("id").is_none_or(Value::is_null) {
                            if let Some(existing_id) =
                                values[position].get("id").filter(|id| !id.is_null())
                            {
                                if let Some(object) = value.as_object_mut() {
                                    object.insert("id".into(), existing_id.clone());
                                }
                            }
                        }
                    }
                }
            }
            if let (Some(kind), Some(original)) = (resource.outbound(), original.as_ref())
                && value["name"].as_str() != Some(original)
            {
                let doc = document_mut(&mut prepared);
                let request = engine::outbound_edit::Edit {
                    config: doc.take(),
                    resource: kind,
                    original: original.clone(),
                    replacement: Some(value),
                };
                *doc = engine::outbound_edit::edit(request, Some(std::env::consts::OS))?
                    .config
                    .ok_or("Unable to save configuration")?;
            } else {
                save_resource(&mut prepared, resource, original.as_deref(), value)?;
            }
        }
        Action::SaveRules { rules } => {
            *field_slot_mut(&mut prepared, "rules") = Value::Array(
                rules
                    .into_iter()
                    .map(|line| {
                        let text = line.trim_start();
                        let disabled = text.strip_prefix("# disabled:").map(str::trim_start);
                        let content = disabled.unwrap_or(text);
                        if content.starts_with('{') {
                            let mut object: Value =
                                serde_json::from_str(content).map_err(|error| error.to_string())?;
                            if disabled.is_some() {
                                object["enabled"] = Value::Bool(false);
                            } else if object.get("enabled") == Some(&Value::Bool(false)) {
                                object.as_object_mut().unwrap().remove("enabled");
                            }
                            Ok(object)
                        } else {
                            Ok(Value::String(line))
                        }
                    })
                    .collect::<Result<Vec<_>, String>>()?,
            );
        }
        Action::SaveClassifier { classifier } => {
            if !classifier.is_array() {
                return Err("Classifier rules must be an array".into());
            }
            *field_slot_mut(&mut prepared, "classifiers") = classifier;
        }
        Action::SaveDns { document: editor } => {
            crate::profile_dns::apply(&mut prepared, &editor, std::env::consts::OS)?;
            crate::profile_dns::validate_all_scopes(&prepared, &editor, std::env::consts::OS)?;
        }
        Action::Delete { resource, name } => {
            if let Some(kind) = resource.outbound() {
                let request = engine::outbound_edit::Edit {
                    config: document(&prepared).clone(),
                    resource: kind,
                    original: name.clone(),
                    replacement: None,
                };
                let result = engine::outbound_edit::edit(request, Some(std::env::consts::OS))?;
                if result.references.is_used() {
                    return Err(format!("\"{name}\" is still referenced; update dependent settings first"));
                }
            }
            let values = resources_mut(&mut prepared, resource)?;
            let position = index(values, resource, &name)?;
            values.remove(position);
            if matches!(resource, Resource::Provider) {
                if let Some(cache) = prepared["providerResources"].as_object_mut() {
                    cache.remove(&name);
                }
            }
        }
        Action::Move {
            resource,
            name,
            earlier,
        } => {
            let values = resources_mut(&mut prepared, resource)?;
            let position = index(values, resource, &name)?;
            let next = if earlier {
                position.checked_sub(1)
            } else {
                position
                    .checked_add(1)
                    .filter(|index| *index < values.len())
            };
            if let Some(next) = next {
                values.swap(position, next);
            }
        }
        Action::Clone { name, copy } => {
            let mut proxy = node(&effective, &name)?.clone();
            proxy.name = copy;
            proxy.id = None;
            save_resource(&mut prepared, Resource::Proxy, None, encode(&proxy)?)?;
        }
        Action::Import { text } => {
            let items = engine::parse_proxy_uris(&text);
            if items.is_empty() {
                return Err("Please enter a proxy URI".into());
            }
            for item in items {
                let proxy = item.proxy.ok_or_else(|| {
                    format!("Line {}: {}", item.line, item.error.unwrap_or_default())
                })?;
                save_resource(&mut prepared, Resource::Proxy, None, encode(&proxy)?)?;
            }
        }
        Action::Refresh { name } => {
            runtime::providers::refresh_mobile(&mut config, &name, false)?;
            save_cache(&mut prepared, &config)?;
        }
    }
    let mut config = decode(&prepared)?;
    if let Some(name) = new_provider {
        runtime::providers::refresh_mobile(&mut config, &name, true)?;
        save_cache(&mut prepared, &config)?;
    }
    engine::Engine::new_mobile_packet(&config, cfg!(target_os = "android"))?;
    Ok(prepared)
}

fn save_cache(prepared: &mut Value, config: &ProxyConfig) -> Result<(), String> {
    let cache = encode(&config.provider_resources)?;
    if prepared.get("config").is_some() {
        prepared["providerResources"] = cache;
    } else {
        *prepared = json!({ "config": prepared.take(), "providerResources": cache });
    }
    Ok(())
}

fn encode(value: &impl serde::Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|_| "Unable to read proxy configuration".into())
}

fn detect_rules(config: &ProxyConfig, input: DetectionInput) -> Result<DetectionResult, String> {
    let host = input.host.trim();
    let host_ip = host.parse::<IpAddr>().ok();
    if host.is_empty()
        || (host_ip.is_none()
            && (host.contains(['/', ':', '?', '#']) || host.chars().any(char::is_whitespace)))
    {
        return Err("Please enter a valid target domain or IP address".into());
    }
    if input.port == 0 {
        return Err("Target port must be between 1 and 65535".into());
    }
    if input
        .protocol
        .is_some_and(|protocol| protocol.transport() != input.transport)
    {
        return Err("Application protocol does not match transport protocol".into());
    }
    let destination_ip = input
        .destination_ip
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            value
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| "Invalid target IP address".to_owned())
        })
        .transpose()?;
    if host_ip.is_some() && destination_ip.is_some_and(|ip| Some(ip) != host_ip) {
        return Err("Target host does not match target IP".into());
    }
    if let Some(source) = &input.source {
        if source.host.parse::<IpAddr>().is_err() {
            return Err("Invalid source IP address".into());
        }
        if source.port == 0 {
            return Err("Source port must be between 1 and 65535".into());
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
        let files = engine::providers::geo_data_files(config)?;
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

fn list(
    document: &Value,
    config: &ProxyConfig,
    effective: &ProxyConfig,
    preferred_group: Option<&str>,
) -> Result<Value, String> {
    let providers = config.provider_definitions()?;
    let mut remote = std::collections::HashMap::new();
    let mut remote_sets = std::collections::HashMap::new();
    let mut remote_scripts = std::collections::HashMap::new();
    let sources: Vec<_> = providers
        .iter()
        .map(|provider| {
            let cached = config.provider_resources.get(&provider.id);
            for node in cached.into_iter().flat_map(|resources| &resources.proxies) {
                let reference = format!(
                    "{}/{}",
                    provider.id,
                    node.id.as_deref().unwrap_or(&node.name)
                );
                remote.insert(reference, (&provider.id, &node.name));
            }
            for set in cached
                .into_iter()
                .flat_map(|resources| &resources.rule_sets)
            {
                let reference =
                    format!("{}/{}", provider.id, set.id.as_deref().unwrap_or(&set.name));
                remote_sets.insert(reference, (&provider.id, &set.name));
            }
            for script in cached.into_iter().flat_map(|resources| &resources.scripts) {
                let reference = format!(
                    "{}/{}",
                    provider.id,
                    script.id.as_deref().unwrap_or(&script.name)
                );
                remote_scripts.insert(reference, (&provider.id, &script.name));
            }
            json!({
                "id": provider.id, "name": provider.name,
                "count": cached.map_or(0, |resources| resources.proxies.len()),
                "ruleSetCount": cached.map_or(0, |resources| resources.rule_sets.len()),
            })
        })
        .collect();
    let nodes = effective.proxies.iter().map(|node| {
        let details = encode(&node.kind)?;
        let source = remote.get(&node.name);
        Ok(json!({
            "name": node.name,
            "title": source.map_or(&node.name, |(_, name)| name),
            "source": source.map(|(id, _)| id),
            "protocol": details["type"],
            "server": details["server"],
            "port": details["port"].as_str().map(str::to_owned).or_else(|| details["port"].as_u64().map(|port| port.to_string())),
            "country": node.country,
            "tags": node.tags,
            "dialer": node.dialer,
        }))
    }).collect::<Result<Vec<_>, String>>()?;
    let groups: Vec<_> = effective.proxy_groups.iter().map(|group| {
        let manual = !group.kind.is_auto();
        let selected = manual.then(|| group.selected_proxy(&effective.proxies)).flatten();
        json!({
            "name": group.name,
            "icon": group.icon,
            "type": group.kind,
            "manual": manual,
            "selected": selected.map(|node| &node.name),
            "members": group.members(&effective.proxies).iter().map(|node| &node.name).collect::<Vec<_>>(),
        })
    }).collect();
    let endpoints = effective
        .endpoints
        .iter()
        .map(|endpoint| {
            let value = engine::editor_resource_from_document("endpoint", encode(endpoint)?)?;
            Ok(json!({
                "name": endpoint.name, "protocol": value["type"], "dialer": endpoint.dialer,
                "server": value.get("server").or_else(|| value.get("interface")),
            }))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let rules: Vec<String> = field_array(document, "rules")
        .iter()
        .map(|item| {
            if let Some(line) = item.as_str() {
                line.to_owned()
            } else {
                let mut item = item.clone();
                if item.get("enabled") == Some(&Value::Bool(false)) {
                    item.as_object_mut().unwrap().remove("enabled");
                    format!("# disabled: {item}")
                } else {
                    item.to_string()
                }
            }
        })
        .collect();
    let rule_sets: Vec<_> = effective
        .rule_sets
        .iter()
        .map(|set| {
            let source = remote_sets.get(&set.name);
            json!({
                "id": set.id,
                "name": set.name,
                "title": source.map_or(&set.name, |(_, name)| name),
                "icon": set.icon,
                "source": source.map(|(id, _)| id),
                "count": count_active_rules(&set.rules),
            })
        })
        .collect();
    let scripts: Vec<_> = effective
        .scripts
        .iter()
        .map(|script| {
            let source = remote_scripts.get(&script.name);
            json!({
                "id": script.id,
                "name": script.name,
                "title": source.map_or(&script.name, |(_, name)| name),
                "source": source.map(|(id, _)| id),
            })
        })
        .collect();
    let inbounds: Vec<&str> = effective
        .inbounds
        .iter()
        .map(|inbound| inbound.name.as_str())
        .collect();
    let classifier_count = field_array(document, "classifiers").len();
    let dns = crate::profile_dns::summarize(document, std::env::consts::OS);
    let quick_switch = effective.quick_switch(preferred_group);
    Ok(json!({
        "groups": groups, "nodes": nodes, "sources": sources, "endpoints": endpoints,
        "tlsFingerprintProfiles": engine::tls_fingerprint_profiles(),
        "features": crate::build_features(),
        "allocator": allocator::ALLOCATOR,
        "rules": rules, "ruleSets": rule_sets, "scripts": scripts,
        "inbounds": inbounds, "classifierCount": classifier_count,
        "dns": dns, "quickSwitch": quick_switch,
    }))
}

fn routing_slot_mut(prepared: &mut Value) -> &mut Value {
    let document = document_mut(prepared);
    let platform = std::env::consts::OS;
    let has_platform_routing = document
        .get("platforms")
        .and_then(|platforms| platforms.get(platform))
        .and_then(|entry| entry.get("routing"))
        .is_some_and(Value::is_object);
    if has_platform_routing {
        &mut document["platforms"][platform]["routing"]
    } else {
        if !document["routing"].is_object() {
            document["routing"] = json!({});
        }
        &mut document["routing"]
    }
}

fn routing_mode_wire(mode: engine::RoutingMode) -> &'static str {
    match mode {
        engine::RoutingMode::Global => "global",
        engine::RoutingMode::Rule => "rule",
        engine::RoutingMode::Direct => "direct",
    }
}

fn apply_quick_switch(
    prepared: &mut Value,
    effective: &ProxyConfig,
    mode: Option<engine::RoutingMode>,
    target: Option<&str>,
    step: Option<i32>,
    preferred_group: Option<&str>,
) -> Result<(), String> {
    if let Some(next_mode) = mode {
        let slot = routing_slot_mut(prepared);
        slot["mode"] = Value::String(routing_mode_wire(next_mode).to_owned());
        if next_mode == engine::RoutingMode::Global {
            let current_outbound = slot
                .get("global")
                .and_then(|entry| entry.get("outbound"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty());
            if current_outbound.is_none() && target.is_none() {
                let mut probe = effective.clone();
                probe.routing.get_or_insert_with(Default::default).mode =
                    engine::RoutingMode::Global;
                let global_summary = probe.quick_switch(preferred_group);
                let fallback = global_summary
                    .options
                    .first()
                    .map(|item| item.name.clone())
                    .ok_or("No global outbound available")?;
                if !slot["global"].is_object() {
                    slot["global"] = json!({});
                }
                slot["global"]["outbound"] = Value::String(fallback);
            }
        }
    }

    let trimmed_target = target.map(str::trim).filter(|name| !name.is_empty());
    let delta = step.unwrap_or(0);
    if trimmed_target.is_none() && delta == 0 {
        return Ok(());
    }

    let current_effective = if mode.is_some() {
        decode(prepared)?.effective()?.into_owned()
    } else {
        effective.clone()
    };
    let summary = current_effective.quick_switch(preferred_group);

    match &summary.scope {
        engine::QuickSwitchScope::Direct => {
            return Err("Direct mode does not support switching proxy nodes".into());
        }
        engine::QuickSwitchScope::Unavailable { reason } => {
            return Err(match reason {
                engine::QuickSwitchUnavailableReason::NoManualGroup => {
                    "Current rules do not configure a manual policy group".into()
                }
                engine::QuickSwitchUnavailableReason::NoGlobalOutbound => {
                    "No global outbound available".into()
                }
            });
        }
        engine::QuickSwitchScope::RuleGroup { .. } | engine::QuickSwitchScope::GlobalOutbound => {}
    }

    if summary.options.is_empty() {
        return Err("No switchable nodes available in the current mode".into());
    }

    let chosen = if let Some(wanted) = trimmed_target {
        summary
            .options
            .iter()
            .find(|item| item.name.eq_ignore_ascii_case(wanted))
            .map(|item| item.name.clone())
            .ok_or("Target node or outbound not found")?
    } else {
        let current_index = summary
            .selected
            .as_deref()
            .and_then(|selected| {
                summary
                    .options
                    .iter()
                    .position(|item| item.name.eq_ignore_ascii_case(selected))
            })
            .unwrap_or(0);
        let len = summary.options.len() as isize;
        let next_index = (current_index as isize + delta as isize).rem_euclid(len) as usize;
        summary.options[next_index].name.clone()
    };

    match summary.scope {
        engine::QuickSwitchScope::RuleGroup { group, .. } => {
            let values = resources_mut(prepared, Resource::Group)?;
            let position = index(values, Resource::Group, &group)?;
            values[position]["selected"] = Value::String(chosen);
        }
        engine::QuickSwitchScope::GlobalOutbound => {
            let slot = routing_slot_mut(prepared);
            if !slot["global"].is_object() {
                slot["global"] = json!({});
            }
            slot["global"]["outbound"] = Value::String(chosen);
        }
        engine::QuickSwitchScope::Direct | engine::QuickSwitchScope::Unavailable { .. } => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_prepared() -> Value {
        json!({
            "proxies": [
                {"name": "🇭🇰 Hong Kong 01", "type": "socks5", "server": "127.0.0.1", "port": 1080},
                {"name": "🇯🇵 Tokyo 01", "type": "socks5", "server": "127.0.0.1", "port": 1081, "country": "JP"},
                {"name": "🇸🇬 Singapore 02", "type": "socks5", "server": "127.0.0.1", "port": 1082}
            ],
            "groups": [
                {"name": "Proxy Select", "type": "select", "source": {"type": "all"}, "selected": "🇭🇰 Hong Kong 01"}
            ],
            "rules": ["MATCH,Proxy Select"]
        })
    }

    #[test]
    fn list_includes_quick_switch_and_step_cycles_rule_group_members() {
        let listed = routes(Request {
            prepared: sample_prepared(),
            action: Action::List,
            preferred_group: None,
        })
        .unwrap();
        assert_eq!(listed["quickSwitch"]["scope"]["kind"], "ruleGroup");
        assert_eq!(listed["quickSwitch"]["scope"]["group"], "Proxy Select");
        assert_eq!(listed["quickSwitch"]["selected"], "🇭🇰 Hong Kong 01");
        assert_eq!(listed["quickSwitch"]["selectedCountry"], "HK");

        let stepped = routes(Request {
            prepared: sample_prepared(),
            action: Action::QuickSwitch {
                mode: None,
                target: None,
                step: Some(1),
                group: None,
            },
            preferred_group: None,
        })
        .unwrap();
        assert_eq!(stepped["groups"][0]["selected"], "🇯🇵 Tokyo 01");

        // Switch mode to global and pick a specific outbound in one atomic call
        let switched_global = routes(Request {
            prepared: stepped,
            action: Action::QuickSwitch {
                mode: Some(engine::RoutingMode::Global),
                target: Some("🇸🇬 Singapore 02".into()),
                step: None,
                group: None,
            },
            preferred_group: None,
        })
        .unwrap();
        assert_eq!(switched_global["routing"]["mode"], "global");
        assert_eq!(switched_global["routing"]["global"]["outbound"], "🇸🇬 Singapore 02");
    }
}
