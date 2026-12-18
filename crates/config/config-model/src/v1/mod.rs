//! The v1 JSON document contract, independent of protocol/runtime implementation types.
//!
//! Optional fields retain explicit values so that an override can distinguish omission
//! (inherit) from false, zero, an empty array, or a value equal to a built-in default.
//! Runtime defaults and cross-resource validation belong to the engine, not to JSON
//! shape validation.

macro_rules! json_object {
    ($ty:ident) => {
        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                $ty::serialize(self, serializer)
            }
        }
        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct ObjectVisitor;
                impl<'de> serde::de::Visitor<'de> for ObjectVisitor {
                    type Value = $ty;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a JSON object")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        map: A,
                    ) -> Result<Self::Value, A::Error> {
                        $ty::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    }
                }
                d.deserialize_map(ObjectVisitor)
            }
        }
    };
}
pub(crate) use json_object;

mod common;
pub mod convert;
mod dns;
mod host;
mod outbound;
mod routing;
mod server;

pub use common::*;
pub use dns::*;
pub use host::*;
pub use outbound::*;
pub use routing::*;
pub use server::*;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Optional means absent, not null. Explicit nullable values model null separately.
pub(crate) fn optional<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Generate the public JSON Schema from the same types used to decode v1 documents.
/// Draft 7 is supported by the desktop editor.
pub fn schema() -> schemars::schema::RootSchema {
    let settings = schemars::r#gen::SchemaSettings::draft07()
        .with(|settings| {
            settings.option_add_null_type = false;
            settings.option_nullable = false;
        })
        .with_visitor(UnsignedBounds);
    settings.into_generator().into_root_schema_for::<Config>()
}

// Schemars 0.8 supplies unsigned formats and a lower bound, but does not
// constrain the upper bound of fixed-width Rust integers in Draft 7.
#[derive(Debug, Clone)]
struct UnsignedBounds;

impl schemars::visit::Visitor for UnsignedBounds {
    fn visit_schema_object(&mut self, schema: &mut schemars::schema::SchemaObject) {
        let maximum = match schema.format.as_deref() {
            Some("uint8") => Some(f64::from(u8::MAX)),
            Some("uint16") => Some(f64::from(u16::MAX)),
            Some("uint32") => Some(f64::from(u32::MAX)),
            _ => None,
        };
        if let Some(maximum) = maximum {
            let number = schema.number();
            number.maximum = Some(number.maximum.map_or(maximum, |bound| bound.min(maximum)));
        }
        schemars::visit::visit_schema_object(self, schema);
    }
}

/// The canonical, deterministic representation used by the schema exporter.
pub fn schema_json() -> String {
    serde_json::to_string_pretty(&schema()).expect("a JSON Schema is serializable") + "\n"
}

impl Config {
    /// Materialize a platform's document before handing it to semantic validation.
    /// The source document and other platforms are not changed.
    pub fn effective_for_platform(&self, platform: &str) -> Result<Self, String> {
        let patch = match platform {
            "linux" => self.platforms.as_ref().and_then(|p| p.linux.as_ref()),
            "macos" => self.platforms.as_ref().and_then(|p| p.macos.as_ref()),
            "windows" => self.platforms.as_ref().and_then(|p| p.windows.as_ref()),
            "ios" => self.platforms.as_ref().and_then(|p| p.ios.as_ref()),
            "android" => self.platforms.as_ref().and_then(|p| p.android.as_ref()),
            _ => return Err(format!("unsupported configuration platform: {platform}")),
        };
        let mut base = self.clone();
        base.platforms = None;
        let Some(patch) = patch else {
            return Ok(base);
        };
        let mut document = serde_json::to_value(base).map_err(|error| error.to_string())?;
        let patch = serde_json::to_value(patch).map_err(|error| error.to_string())?;
        merge_document(&mut document, &patch);
        serde_json::from_value(document).map_err(|error| format!("platform {platform}: {error}"))
    }
}

/// Deep merge sections; replace arrays, scalars and changed enum variants.
/// The enum paths are restricted so map entries and ordinary mode fields
/// (capture.apps.mode, routing.mode, fakeIp.mode) are not accidentally discarded.
pub fn merge_document(base: &mut Value, patch: &Value) {
    merge(base, patch, &mut Vec::new());
}

fn merge(base: &mut Value, patch: &Value, path: &mut Vec<String>) {
    let tag = match path
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["dns", "routing"]
        | ["routing", "global" | "rule" | "direct", "dns", "routing"]
        | ["provider", "update"] => Some("mode"),
        ["acme", "challenge"]
        | ["acme", "challenge", "mode"]
        | ["certs", _]
        | ["certs", _, "challenge"]
        | ["certs", _, "challenge", "mode"] => Some("type"),
        _ => None,
    };
    if let Some(tag) = tag
        && patch.get(tag).is_some()
        && patch.get(tag) != base.get(tag)
    {
        *base = patch.clone();
        return;
    }
    match (base, patch) {
        (Value::Object(base), Value::Object(patch)) => {
            for (key, value) in patch {
                path.push(key.clone());
                merge(base.entry(key).or_insert(Value::Null), value, path);
                path.pop();
            }
        }
        (base, patch) => *base = patch.clone(),
    }
}

/// Root of the v1 configuration document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(rename = "$schema")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub schema: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub version: Option<ConfigVersion>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub capture: Option<CaptureConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub egress: Option<EgressConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub privacy: Option<PrivacyConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub observability: Option<ObservabilityConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub routing: Option<RoutingConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub dns: Option<DnsConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub proxies: Option<Vec<ProxyNode>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub endpoints: Option<Vec<EndpointNode>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub groups: Option<Vec<Group>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub classifiers: Option<Vec<ClassifierRule>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub rule_sets: Option<Vec<RuleSet>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub scripts: Option<Vec<ScriptDefinition>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub rules: Option<Vec<RuleEntry>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub provider: Option<ProviderConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub certs: Option<BTreeMap<String, CertificateSource>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub acme: Option<AcmeConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub ingress: Option<Vec<IngressConfig>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub inbounds: Option<Vec<InboundConfig>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub controller: Option<ControllerConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub tweak: Option<Tweak>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub platforms: Option<Platforms>,
}

/// Partial configuration for one operating system. Required inherited fields are checked after merging.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct PlatformOverride {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub capture: Option<CaptureOverride>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub egress: Option<EgressConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub privacy: Option<PrivacyConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub observability: Option<ObservabilityConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub routing: Option<RoutingConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub dns: Option<DnsPlatformOverride>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub proxies: Option<Vec<ProxyNode>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub endpoints: Option<Vec<EndpointNode>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub groups: Option<Vec<Group>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub classifiers: Option<Vec<ClassifierRule>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub rule_sets: Option<Vec<RuleSet>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub scripts: Option<Vec<ScriptDefinition>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub rules: Option<Vec<RuleEntry>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub provider: Option<ProviderConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub certs: Option<BTreeMap<String, CertificateSource>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub acme: Option<AcmeOverride>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub ingress: Option<Vec<IngressConfig>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub inbounds: Option<Vec<InboundConfig>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub controller: Option<ControllerOverride>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub tweak: Option<Tweak>,
}

/// Only the five supported operating systems can have overrides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct Platforms {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub linux: Option<PlatformOverride>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub macos: Option<PlatformOverride>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub windows: Option<PlatformOverride>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub ios: Option<PlatformOverride>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub android: Option<PlatformOverride>,
}

json_object!(Config);
json_object!(PlatformOverride);
json_object!(Platforms);
