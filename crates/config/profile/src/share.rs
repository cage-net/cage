//! Portable Cage configuration files.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const EXTENSION: &str = "cageprofile";
pub const MAX_CONFIG_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_FILE_SIZE: usize = MAX_CONFIG_SIZE + 1024;
const FORMAT: &str = "cage-profile";
const INVALID: &str = "Failed to read Cage profile bundle";
pub(crate) const SHARED_FIELDS: &[&str] = &[
    "provider",
    "routing",
    "privacy",
    "dns",
    "proxies",
    "groups",
    "endpoints",
    "rules",
    "classifiers",
    "ruleSets",
    "scripts",
];

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u32,
    config: Value,
}

pub(crate) fn contains_device_identity(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().any(|(key, value)| {
            (matches!(key.as_str(), "privateKey" | "preSharedKey") && !value.is_null())
                || contains_device_identity(value)
        }),
        Value::Array(values) => values.iter().any(contains_device_identity),
        _ => false,
    }
}

fn check_size(config: &Value) -> Result<(), String> {
    if serde_json::to_vec(config).map_err(|_| INVALID)?.len() > MAX_CONFIG_SIZE {
        return Err("Configuration cannot exceed 2 MB".into());
    }
    Ok(())
}

pub(crate) fn validate_document(config:&Value)->Result<(),String>{
    serde_json::from_value::<config_model::v1::Config>(config.clone()).map(|_|()).map_err(|e|format!("Configuration does not conform to v1: {e}"))
}

pub fn encode(config: &Value) -> Result<String, String> {
    validate_document(config)?;
    let config = config.as_object().ok_or(INVALID)?;
    let mut shared: Map<String, Value> = SHARED_FIELDS
        .iter()
        .filter_map(|field| {
            config
                .get(*field)
                .map(|value| (field.to_string(), value.clone()))
        })
        .collect();
    if let Some(groups) = shared.get_mut("groups").and_then(Value::as_array_mut) {
        for group in groups.iter_mut().filter_map(Value::as_object_mut) {
            group.remove("selected");
        }
    }
    let shared = Value::Object(shared);
    if contains_device_identity(&shared) {
        return Err("Configuration contains device-specific private keys; remove those nodes or endpoints before sharing".into());
    }
    check_size(&shared)?;
    serde_json::to_string(&Envelope {
        format: FORMAT.into(),
        version: 1,
        config: shared,
    })
    .map_err(|_| INVALID.into())
}

pub fn decode(file: &str, current: &Value) -> Result<Value, String> {
    if file.len() > MAX_FILE_SIZE {
        return Err("Profile bundle is too large".into());
    }
    let envelope: Envelope = serde_json::from_str(file).map_err(|_| INVALID)?;
    if envelope.format != FORMAT {
        return Err(INVALID.into());
    }
    if envelope.version != 1 {
        return Err("This version cannot open this profile bundle; update Cage".into());
    }
    let fields = envelope.config.as_object().ok_or(INVALID)?;
    if fields
        .keys()
        .any(|key| !SHARED_FIELDS.contains(&key.as_str()))
        || contains_device_identity(&envelope.config)
    {
        return Err(INVALID.into());
    }
    validate_document(current)?;
    validate_document(&envelope.config)?;
    check_size(&envelope.config)?;
    let mut merged = current.as_object().ok_or(INVALID)?.clone();
    for field in SHARED_FIELDS {
        if let Some(value) = fields.get(*field) {
            merged.insert(field.to_string(), value.clone());
        } else {
            merged.remove(*field);
        }
    }
    let selections: std::collections::HashMap<_, _> = current["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|group| Some((group["name"].as_str()?, group["selected"].as_str()?)))
        .collect();
    if let Some(groups) = merged.get_mut("groups").and_then(Value::as_array_mut) {
        for group in groups.iter_mut().filter_map(Value::as_object_mut) {
            group.remove("selected");
            if group.get("type").and_then(Value::as_str)==Some("select") && let Some(selection) = group
                .get("name")
                .and_then(Value::as_str)
                .and_then(|name| selections.get(name))
            {
                group.insert("selected".into(), Value::from(*selection));
            }
        }
    }
    let config = Value::Object(merged);
    validate_document(&config)?;
    check_size(&config)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trip_replaces_shared_fields_and_keeps_destination_settings() {
        let source = json!({
            "rules": ["MATCH,DIRECT"],
            "proxies": [{"name":"Proxy","type":"socks5","server":"localhost","port":1080,"password":"source-secret"}],
            "groups": [{"name":"Group","type":"select","source":{"type":"all"},"selected":"Proxy"}],
            "controller": {"listen":"127.0.0.1:7777"},
            "platforms": {"macos":{"endpoints":[{"name":"private","type":"wireguard","privateKey":"not-exported","ipv4":"10.0.0.1","peers":[{"server":"localhost","publicKey":"key"}]}]}}
        });
        let current = json!({
            "rules": ["MATCH,REJECT"],
            "dns":{"upstreams":[]},
            "groups": [{"name":"Group","type":"select","source":{"type":"all"},"selected":"Destination"}],
            "controller": {"listen":"127.0.0.1:8888"},
            "platforms": {"ios":{"capture":{"bypass":{"ports":[123]}}}}
        });
        let file = encode(&source).unwrap();
        assert!(!file.contains("not-exported"));
        assert_eq!(
            decode(&file, &current).unwrap(),
            json!({
                "rules": ["MATCH,DIRECT"],
                "proxies": [{"name":"Proxy","type":"socks5","server":"localhost","port":1080,"password":"source-secret"}],
                "groups": [{"name":"Group","type":"select","source":{"type":"all"},"selected":"Destination"}],
                "controller": {"listen":"127.0.0.1:8888"},
                "platforms": {"ios":{"capture":{"bypass":{"ports":[123]}}}}
            })
        );
        let mut newer: Envelope = serde_json::from_str(&file).unwrap();
        newer.version = 2;
        assert!(
            decode(&serde_json::to_string(&newer).unwrap(), &current)
                .unwrap_err()
                .contains("update Cage")
        );
    }

    #[test]
    fn refuses_to_export_device_identity() {
        let source = json!({"endpoints":[{"name":"private","type":"wireguard","privateKey":"local-only","ipv4":"10.0.0.1","peers":[{"server":"localhost","publicKey":"key"}]}]});
        assert!(encode(&source).unwrap_err().contains("device-specific private keys"));
    }
}

#[cfg(test)]
#[test]
fn old_documents_are_rejected_and_auto_groups_do_not_receive_manual_selections() {
    use serde_json::json;
    assert!(encode(&json!({"proxyGroups":[]})).is_err());
    let current=json!({"groups":[{"type":"select","name":"g","source":{"type":"all"},"selected":"p"}]});
    let remote=json!({"groups":[{"type":"latency","name":"g","source":{"type":"all"}}]});
    let merged=decode(&encode(&remote).unwrap(),&current).unwrap();
    assert!(merged["groups"][0].get("selected").is_none());
}
