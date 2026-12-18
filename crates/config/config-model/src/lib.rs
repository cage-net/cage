//! Native configuration types shared between subscription parsers and the engine.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    /// Icon identifier for display in management UIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip)]
    pub kind: RuleSetKind,
    #[serde(default)]
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetKind {
    #[default]
    Rules,
}

/// Configuration for a named script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptDefinition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub geoip: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geosite: Vec<String>,
}

mod application_filter;
mod backend;
mod bandwidth;
mod dns_provider;
mod numeric_unit;
mod proxy;

pub use application_filter::{ApplicationFilter, ApplicationFilterMode};
pub use backend::BackendKind;
pub use bandwidth::{Bandwidth, Rate};
pub use dns_provider::{DnsProviderConfig, DnsProviderKind};
pub use numeric_unit::NumericUnit;
pub use proxy::*;

pub mod names;

/// Strict document model for the frozen v1 configuration contract.
pub mod v1;
