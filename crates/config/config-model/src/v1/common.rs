use super::optional;
use schemars::{
    JsonSchema,
    schema::{Schema, SchemaObject},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::net::SocketAddr;

/// A reference to a named resource, or its inline definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RefOr<T> {
    Ref(String),
    Inline(T),
}

/// An item or an array of items, preserving the original representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    pub fn as_slice(&self) -> &[T] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }

    pub fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

pub type Listen = OneOrMany<SocketAddr>;

/// Typed CIDR strings use the same parser as the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct Cidr(#[schemars(with = "String")] pub ipnet::IpNet);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct Ipv4Cidr(#[schemars(with = "String")] pub ipnet::Ipv4Net);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct Ipv6Cidr(#[schemars(with = "String")] pub ipnet::Ipv6Net);

/// JSON booleans with exactly one accepted value (rather than any boolean).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiteralBool<const VALUE: bool>;

impl<const VALUE: bool> Serialize for LiteralBool<VALUE> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(VALUE)
    }
}

impl<'de, const VALUE: bool> Deserialize<'de> for LiteralBool<VALUE> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if bool::deserialize(d)? == VALUE {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(format!("expected {VALUE}")))
        }
    }
}

impl<const VALUE: bool> JsonSchema for LiteralBool<VALUE> {
    fn schema_name() -> String {
        VALUE.to_string()
    }

    fn is_referenceable() -> bool {
        false
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> Schema {
        let mut schema: SchemaObject = bool::json_schema(generator).into_object();
        schema.const_value = Some(serde_json::Value::Bool(VALUE));
        schema.into()
    }
}

/// Configuration document major version marker fixed to v1 (`1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConfigVersion;

impl ConfigVersion {
    pub const CURRENT: u32 = 1;
}

impl Serialize for ConfigVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(Self::CURRENT)
    }
}

impl<'de> Deserialize<'de> for ConfigVersion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = u64::deserialize(d).map_err(|_| {
            serde::de::Error::custom(format!(
                "Config version must be integer {}",
                Self::CURRENT
            ))
        })?;
        if value == u64::from(Self::CURRENT) {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(format!(
                "Unsupported config version {value}; only v1 (version: {}) is supported",
                Self::CURRENT
            )))
        }
    }
}

impl JsonSchema for ConfigVersion {
    fn schema_name() -> String {
        "ConfigVersion".into()
    }

    fn is_referenceable() -> bool {
        false
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> Schema {
        let mut schema: SchemaObject = u32::json_schema(generator).into_object();
        schema.format = None;
        schema.const_value = Some(serde_json::json!(Self::CURRENT));
        schema.metadata().description =
            Some("Configuration document major version (fixed to 1 for v1; omitted implies 1).".into());
        schema.into()
    }
}

/// Rate units share the existing runtime parser and exact numeric bounds.
pub type Rate = crate::Rate;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimit {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub upload: Option<Rate>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub download: Option<Rate>,
}

impl RateLimit {
    pub fn upload_bytes(&self) -> u64 {
        self.upload
            .as_ref()
            .and_then(|rate| rate.bytes().ok())
            .unwrap_or(0)
    }

    pub fn download_bytes(&self) -> u64 {
        self.download
            .as_ref()
            .and_then(|rate| rate.bytes().ok())
            .unwrap_or(0)
    }

    /// Resolve the configured units to the numeric limits used by the runtime.
    pub fn resolve(&self) -> Result<crate::RateLimit, String> {
        let resolve = |rate: &Option<Rate>, label: &str| {
            rate.as_ref()
                .map_or(Ok(0), Rate::bytes)
                .map_err(|error| format!("{label}: {error}"))
        };
        Ok(crate::RateLimit {
            upload: resolve(&self.upload, "Upload rate limit")?,
            download: resolve(&self.download, "Download rate limit")?,
        })
    }
}

pub use crate::Bandwidth;

/// Explicit null disables the automatic upgrade; omission retains the runtime default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RawEscalationBytes {
    Bytes(u64),
    Disabled(()),
}

/// A value whose inclusive bounds are enforced by both the Rust decoder and schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Bounded<const MIN: u64, const MAX: u64>(u64);

impl<const MIN: u64, const MAX: u64> Bounded<MIN, MAX> {
    pub fn get(self) -> u64 {
        self.0
    }

    pub fn new(value: u64) -> Option<Self> {
        (MIN..=MAX).contains(&value).then_some(Self(value))
    }
}

impl<'de, const MIN: u64, const MAX: u64> Deserialize<'de> for Bounded<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = u64::deserialize(d)?;
        Self::new(value).ok_or_else(|| {
            serde::de::Error::custom(format!("expected an integer in {MIN}..={MAX}"))
        })
    }
}

impl<const MIN: u64, const MAX: u64> JsonSchema for Bounded<MIN, MAX> {
    fn schema_name() -> String {
        format!("Bounded{MIN}To{MAX}")
    }

    fn is_referenceable() -> bool {
        false
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> Schema {
        let mut schema = u64::json_schema(generator).into_object();
        let number = schema.number();
        number.minimum = Some(MIN as f64);
        number.maximum = Some(MAX as f64);
        schema.into()
    }
}

pub type Port = Bounded<1, 65535>;

/// The traffic multiplier can be zero, but never negative.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Multiplier(f64);

impl Multiplier {
    pub fn get(self) -> f64 {
        self.0
    }
}

impl<'de> Deserialize<'de> for Multiplier {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = f64::deserialize(d)?;
        if value.is_finite() && value >= 0.0 {
            Ok(Self(value))
        } else {
            Err(serde::de::Error::custom(
                "expected a finite nonnegative multiplier",
            ))
        }
    }
}

impl JsonSchema for Multiplier {
    fn schema_name() -> String {
        "Multiplier".into()
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> Schema {
        let mut schema = f64::json_schema(generator).into_object();
        schema.number().minimum = Some(0.0);
        schema.into()
    }
}

super::json_object!(RateLimit);
