//! Groups, sources, routing modes and rules.
use super::{Bounded, DnsOverride, OneOrMany, optional};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum GroupSource {
    All {},
    Manual {
        members: Vec<String>,
    },
    Filter {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        providers: Option<Vec<String>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        name: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        countries: Option<Vec<String>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tags: Option<Vec<String>>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupCheck {
    /// Defaults to https://www.gstatic.com/generate_204.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub url: Option<String>,
    /// Defaults to 204.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub expected_status: Option<Bounded<200, 299>>,
    /// Defaults to 300.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub interval_secs: Option<Bounded<30, 3600>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BalanceStrategy {
    ConsistentHash,
    RoundRobin,
    LeastLoad,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Group {
    Select {
        name: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        icon: Option<String>,
        source: GroupSource,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        selected: Option<String>,
    },
    Fallback {
        name: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        icon: Option<String>,
        source: GroupSource,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        check: Option<GroupCheck>,
    },
    Latency {
        name: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        icon: Option<String>,
        source: GroupSource,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        check: Option<GroupCheck>,
    },
    LoadBalance {
        name: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        icon: Option<String>,
        source: GroupSource,
        /// Defaults to consistent-hash.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        strategy: Option<BalanceStrategy>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        check: Option<GroupCheck>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingMode {
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct OutboundMode {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub outbound: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub dns: Option<DnsOverride>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleMode {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub dns: Option<DnsOverride>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutingConfig {
    /// Defaults to rule.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub mode: Option<RoutingMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub global: Option<OutboundMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub rule: Option<RuleMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub direct: Option<OutboundMode>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum TagValue {
    String(String),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ClassifierCondition {
    Text(String),
    Object(ClassifierConditionObject),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ClassifierConditionObject {
    Match {},
    And {
        conditions: Vec<ClassifierCondition>,
    },
    Or {
        conditions: Vec<ClassifierCondition>,
    },
    Not {
        condition: Box<ClassifierCondition>,
    },
    Tag {
        key: String,
        value: OneOrMany<TagValue>,
    },
    #[serde(rename = "dst.port")]
    DstPort {
        value: OneOrMany<u16>,
    },
    #[serde(rename = "src.port")]
    SrcPort {
        value: OneOrMany<u16>,
    },
    #[serde(rename = "inbound.port")]
    InboundPort {
        value: OneOrMany<u16>,
    },
    #[serde(rename = "domain.name")]
    DomainName {
        value: OneOrMany<String>,
    },
    #[serde(rename = "domain.suffix")]
    DomainSuffix {
        value: OneOrMany<String>,
    },
    #[serde(rename = "domain.keyword")]
    DomainKeyword {
        value: OneOrMany<String>,
    },
    #[serde(rename = "domain.geo")]
    DomainGeo {
        value: OneOrMany<String>,
    },
    #[serde(rename = "dst.ip")]
    DstIp {
        value: OneOrMany<String>,
    },
    #[serde(rename = "src.ip")]
    SrcIp {
        value: OneOrMany<String>,
    },
    #[serde(rename = "src.mac")]
    SrcMac {
        value: OneOrMany<String>,
    },
    #[serde(rename = "dst.ip.geo")]
    DstIpGeo {
        value: OneOrMany<String>,
    },
    Network {
        value: OneOrMany<String>,
    },
    Protocol {
        value: OneOrMany<String>,
    },
    #[serde(rename = "network.interface")]
    NetworkInterface {
        value: OneOrMany<String>,
    },
    #[serde(rename = "network.interface-type")]
    NetworkInterfaceType {
        value: OneOrMany<String>,
    },
    #[serde(rename = "inbound.name")]
    InboundName {
        value: OneOrMany<String>,
    },
    #[serde(rename = "inbound.proto")]
    InboundProto {
        value: OneOrMany<String>,
    },
    #[serde(rename = "rule.set")]
    RuleSet {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.name")]
    AppName {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.path-regex")]
    AppPathRegex {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.ancestor-name")]
    AppAncestorName {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.ancestor-path-regex")]
    AppAncestorPathRegex {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.bundle-id")]
    AppBundleId {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.signing-id")]
    AppSigningId {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.owner-bundle-id")]
    AppOwnerBundleId {
        value: OneOrMany<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RuleCondition {
    Text(String),
    Object(RuleConditionObject),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum RuleConditionObject {
    Match {},
    And {
        conditions: Vec<RuleCondition>,
    },
    Or {
        conditions: Vec<RuleCondition>,
    },
    Not {
        condition: Box<RuleCondition>,
    },
    Tag {
        key: String,
        value: OneOrMany<TagValue>,
    },
    #[serde(rename = "dst.port")]
    DstPort {
        value: OneOrMany<u16>,
    },
    #[serde(rename = "src.port")]
    SrcPort {
        value: OneOrMany<u16>,
    },
    #[serde(rename = "inbound.port")]
    InboundPort {
        value: OneOrMany<u16>,
    },
    #[serde(rename = "domain.name")]
    DomainName {
        value: OneOrMany<String>,
    },
    #[serde(rename = "domain.suffix")]
    DomainSuffix {
        value: OneOrMany<String>,
    },
    #[serde(rename = "domain.keyword")]
    DomainKeyword {
        value: OneOrMany<String>,
    },
    #[serde(rename = "domain.geo")]
    DomainGeo {
        value: OneOrMany<String>,
    },
    #[serde(rename = "dst.ip")]
    DstIp {
        value: OneOrMany<String>,
    },
    #[serde(rename = "src.ip")]
    SrcIp {
        value: OneOrMany<String>,
    },
    #[serde(rename = "src.mac")]
    SrcMac {
        value: OneOrMany<String>,
    },
    #[serde(rename = "dst.ip.geo")]
    DstIpGeo {
        value: OneOrMany<String>,
    },
    Network {
        value: OneOrMany<String>,
    },
    Protocol {
        value: OneOrMany<String>,
    },
    #[serde(rename = "network.interface")]
    NetworkInterface {
        value: OneOrMany<String>,
    },
    #[serde(rename = "network.interface-type")]
    NetworkInterfaceType {
        value: OneOrMany<String>,
    },
    #[serde(rename = "inbound.name")]
    InboundName {
        value: OneOrMany<String>,
    },
    #[serde(rename = "inbound.proto")]
    InboundProto {
        value: OneOrMany<String>,
    },
    #[serde(rename = "rule.set")]
    RuleSet {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.name")]
    AppName {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.path-regex")]
    AppPathRegex {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.ancestor-name")]
    AppAncestorName {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.ancestor-path-regex")]
    AppAncestorPathRegex {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.bundle-id")]
    AppBundleId {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.signing-id")]
    AppSigningId {
        value: OneOrMany<String>,
    },
    #[serde(rename = "app.owner-bundle-id")]
    AppOwnerBundleId {
        value: OneOrMany<String>,
    },
    #[serde(rename = "script.ref")]
    ScriptRef {
        value: OneOrMany<String>,
    },
    #[serde(rename = "script.inline")]
    ScriptInline {
        value: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ClassifierRule {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub name: Option<String>,
    /// Defaults to true.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub enabled: Option<bool>,
    pub when: ClassifierCondition,
    pub set: BTreeMap<String, TagValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleSet {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub id: Option<String>,
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub icon: Option<String>,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptDefinition {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub id: Option<String>,
    pub name: String,
    pub code: String,
    /// Defaults to false.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub geoip: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub geosite: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum RuleAction {
    Route { target: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct StructuredRule {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub name: Option<String>,
    /// Defaults to true.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub enabled: Option<bool>,
    pub when: RuleCondition,
    pub action: RuleAction,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RuleEntry {
    Text(String),
    Object(StructuredRule),
}

impl RuleEntry {
    pub fn enabled(&self) -> bool {
        match self {
            Self::Text(text) => !text.trim().is_empty() && !text.trim_start().starts_with('#'),
            Self::Object(rule) => rule.enabled.unwrap_or(true),
        }
    }
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Object(_) => None,
        }
    }
    pub fn display(&self) -> String {
        match self {
            Self::Text(text) => text.trim().to_owned(),
            Self::Object(rule) => serde_json::to_string(rule).expect("rule is serializable"),
        }
    }
}

impl From<String> for RuleEntry {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for RuleEntry {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl PartialEq<&str> for RuleEntry {
    fn eq(&self, other: &&str) -> bool {
        self.text() == Some(*other)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ProviderUpdate {
    Direct {},
    Outbound { outbound: String },
    DirectFirst { outbound: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderFormat {
    Auto,
    ClashDomain,
    ClashIpcidr,
    ClashClassical,
    SingBoxJson,
    SingBoxSrs,
    GeoipMmdb,
    GeositeDat,
    AsnMmdb,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderSource {
    pub id: String,
    pub name: String,
    pub url: String,
    /// Defaults to auto.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub format: Option<ProviderFormat>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub update: Option<ProviderUpdate>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub user_agent: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub authorization: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub oauth_credential_id: Option<String>,
    /// Defaults to 24; zero means manual updates only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub update_interval_hours: Option<Bounded<0, 8760>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderConfig {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub update: Option<ProviderUpdate>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub sources: Option<Vec<ProviderSource>>,
}

impl PartialEq<str> for RuleEntry {
    fn eq(&self, other: &str) -> bool {
        self.text() == Some(other)
    }
}

super::json_object!(GroupCheck);
super::json_object!(OutboundMode);
super::json_object!(RuleMode);
super::json_object!(RoutingConfig);
super::json_object!(ClassifierRule);
super::json_object!(RuleSet);
super::json_object!(ScriptDefinition);
super::json_object!(StructuredRule);
super::json_object!(ProviderSource);
super::json_object!(ProviderConfig);
