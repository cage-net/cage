use super::{pack, unpack};
use crate::share::{SHARED_FIELDS, contains_device_identity,validate_document};
use crate::sync::{self, SyncRequest, SyncResult};
use serde_json::{Map, Value};

pub async fn synchronize(
    token: String,
    password: String,
    timestamp: String,
    mut request: SyncRequest,
) -> Result<SyncResult, String> {
    let current = std::mem::replace(&mut request.local, Value::Null);
    request.local = shared(&current)?;
    let mut result = sync::synchronize(
        token,
        request,
        |config| pack(&config.to_string(), &password, &timestamp),
        |source| {
            shared(&serde_json::from_str(&unpack(source, &password)?).map_err(|_| "Invalid remote configuration")?)
        },
    )
    .await?;
    match &mut result {
        SyncResult::Downloaded { config, .. } | SyncResult::Conflict { config, .. } => {
            *config = merge(current, config);
            validate_document(config)?;
        }
        _ => {}
    }
    Ok(result)
}

fn shared(config: &Value) -> Result<Value, String> {
    validate_document(config)?;
    let source = config.as_object().ok_or("Invalid configuration")?;
    let mut result = project(source);
    if let Some(platforms) = source.get("platforms").and_then(Value::as_object) {
        let overrides: Map<String, Value> = platforms
            .iter()
            .filter_map(|(name, config)| {
                let config = project(config.as_object()?);
                (!config.is_empty()).then(|| (name.clone(), Value::Object(config)))
            })
            .collect();
        if !overrides.is_empty() {
            result.insert("platforms".into(), Value::Object(overrides));
        }
    }
    let result = Value::Object(result);
    if contains_device_identity(&result) {
        return Err("Configuration contains device-specific keys and cannot be synced".into());
    }
    Ok(result)
}

fn project(source: &Map<String, Value>) -> Map<String, Value> {
    let mut result: Map<_, _> = source
        .iter()
        .filter(|(key, _)| SHARED_FIELDS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if let Some(groups) = result.get_mut("groups").and_then(Value::as_array_mut) {
        for group in groups.iter_mut().filter_map(Value::as_object_mut) {
            group.remove("selected");
        }
    }
    result
}

fn merge(mut current: Value, shared: &Value) -> Value {
    let local = current
        .as_object_mut()
        .expect("validated local configuration");
    let shared = shared.as_object().expect("normalized shared configuration");
    merge_fields(local, shared);
    let mut platforms = local
        .remove("platforms")
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    let empty = Map::new();
    let overrides = shared
        .get("platforms")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    for (name, local) in &mut platforms {
        if let Some(local) = local.as_object_mut() {
            merge_fields(
                local,
                overrides
                    .get(name)
                    .and_then(Value::as_object)
                    .unwrap_or(&empty),
            );
        }
    }
    platforms.retain(|_, value| value.as_object().is_none_or(|value| !value.is_empty()));
    for (name, value) in overrides {
        platforms
            .entry(name.clone())
            .or_insert_with(|| value.clone());
    }
    if !platforms.is_empty() {
        local.insert("platforms".into(), Value::Object(platforms));
    }
    current
}

fn merge_fields(local: &mut Map<String, Value>, shared: &Map<String, Value>) {
    let selections: std::collections::HashMap<String, String> = local
        .get("groups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|group| {
            Some((
                group["name"].as_str()?.into(),
                group["selected"].as_str()?.into(),
            ))
        })
        .collect();
    for key in SHARED_FIELDS {
        if let Some(value) = shared.get(*key) {
            local.insert((*key).into(), value.clone());
        } else {
            local.remove(*key);
        }
    }
    if let Some(groups) = local.get_mut("groups").and_then(Value::as_array_mut) {
        for group in groups.iter_mut().filter_map(Value::as_object_mut) {
            if group.get("type").and_then(Value::as_str)==Some("select") && let Some(selection) = group
                .get("name")
                .and_then(Value::as_str)
                .and_then(|name| selections.get(name))
            {
                group.insert("selected".into(), Value::String(selection.clone()));
            }
        }
    }
}
