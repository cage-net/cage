//! Subscription domain model and format-agnostic intermediate representation ([`ParsedBundle`]).
pub(crate) use config_model::default_ws_path;
pub use config_model::{
    Bandwidth, CongestionController, Hysteria2Port, Network, Prewarm, ProxyKind, ProxyNode, Rate,
    RateLimit, TargetFamily, UdpRelayMode, WarpL4Proxy, WarpStorage,
};
pub use config_model::{RuleSet, RuleSetKind, ScriptDefinition};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Supported subscription format kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FormatKind {
    /// Cage native JSON subscription.
    Cage,
    /// Mihomo (Clash.Meta) YAML configuration or Proxy-Provider.
    Mihomo,
    /// sing-box JSON configuration fragment.
    SingBox,
    /// Plaintext or Base64-encoded list of proxy share URIs.
    UriList,
}

impl FormatKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cage => "cage",
            Self::Mihomo => "mihomo",
            Self::SingBox => "sing-box",
            Self::UriList => "uri",
        }
    }
}

/// Subscription import scope: nodes/endpoints only, or also proxy groups, rule sets, and rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ParseScope {
    /// Parse only proxy nodes and endpoints, ignoring remote proxy groups and routing rules.
    #[default]
    NodesOnly,
    /// Also parse proxy groups, rule sets, and rules, while still disallowing overrides to local network and control settings.
    Profile,
}

/// Parse options; `namespace` provides strict isolation across multiple subscriptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseOptions {
    /// Owning namespace identifier; empty string means the root namespace, and non-empty values must match `[a-z][a-z0-9_-]{0,31}`.
    pub namespace: String,
    pub scope: ParseScope,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            namespace: String::new(),
            scope: ParseScope::NodesOnly,
        }
    }
}

impl ParseOptions {
    /// Constructs node-only parse options for the given namespace.
    pub fn new(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            scope: ParseScope::NodesOnly,
        }
    }

    /// Constructs full profile parse options including proxy groups, rule sets, and rules.
    pub fn profile(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            scope: ParseScope::Profile,
        }
    }
}

/// Egress policy for fetching subscriptions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FetchPolicy {
    /// Automatically choose based on runtime state (fall back through proxy if direct fails while proxy is active, and vice versa).
    #[default]
    Auto,
    /// Force direct connection (bypass transparent proxy capture).
    Direct,
    /// Fetch through the active proxy or a specified proxy group.
    Proxy,
}

/// Stateful subscription source entity, distinct from stateless [`crate::Format`] parsers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    pub id: String,
    /// Stable namespace key used to isolate rules, proxy groups, and statistics; renaming the display title does not change this field.
    pub namespace: String,
    /// User-facing display name.
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub scope: ParseScope,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u64>,
    #[serde(default)]
    pub fetch_policy: FetchPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<UserInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Plan traffic usage and expiration metadata from trusted headers such as `Subscription-Userinfo` (units: bytes / Unix seconds).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire: Option<u64>,
}

/// Provider contact channels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderContact {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
}

/// Severity level for operational notices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoticeLevel {
    #[default]
    Info,
    Warn,
    Critical,
}

/// Structured operational notice from a provider (replaces fake-node notices).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderNotice {
    pub id: String,
    #[serde(default)]
    pub level: NoticeLevel,
    pub title: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// Top-level structured `provider` branding and refresh metadata in Cage native subscription v1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_dark_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<ProviderContact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refresh_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<ProviderNotice>,
}

/// Provider account status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Suspended,
    Expired,
    QuotaExceeded,
}

/// Top-level structured `account` usage and quota metadata in Cage native subscription v1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AccountStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_reset_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_limit_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_limit_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_devices: Option<u32>,
}

/// Version and digest metadata in a single managed rule set response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetMeta {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<u64>,
}

/// Subscription metadata extracted from native JSON, HTTP response headers, or leading file comment directives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_page_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<UserInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_set: Option<RuleSetMeta>,
}

/// Format-agnostic parsed bundle used by upper runtime layers or composers to assemble runtime config per `namespace`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedBundle {
    pub format: FormatKind,
    pub namespace: String,
    pub meta: SubscriptionMeta,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxies: Vec<ProxyNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<EndpointNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<ProxyGroup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_sets: Vec<RuleSet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<ScriptDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<config_model::v1::RuleEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_providers: Vec<ExternalProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedItem>,
}

/// External asynchronous providers declared in a subscription (such as Mihomo `proxy-providers` or sing-box `remote` rule sets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalProvider {
    pub kind: ProviderKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Proxy,
    Rule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedItem {
    pub section: SectionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SectionKind {
    Proxy,
    Endpoint,
    Group,
    RuleSet,
    Script,
    Rule,
    Provider,
    Config,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct EndpointNode {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer: Option<String>,
    #[serde(flatten)]
    pub kind: EndpointKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum EndpointKind {
    Interface { interface: String },
    Warp(WarpEndpoint),
    WireGuard(WireGuardEndpoint),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardEndpoint {
    pub server: String,
    #[serde(default = "default_wireguard_port")]
    pub port: u16,
    pub private_key: String,
    pub peer_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<std::net::IpAddr>,
    #[serde(default = "default_wireguard_mtu")]
    pub mtu: u16,
    #[serde(default = "default_wireguard_keepalive")]
    pub keepalive: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<WireGuardReserved>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WireGuardReserved {
    Bytes([u8; 3]),
    Base64(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarpEndpoint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_server: Option<String>,
    #[serde(default)]
    pub transport: WarpTransport,
    #[serde(default = "default_warp_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<WarpStorage>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_terms: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WarpTransport {
    #[default]
    Auto,
    H3,
    H2,
    WireGuard,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupType {
    #[default]
    Select,
    Fallback,
    Latency,
    LoadBalance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BalanceStrategy {
    ConsistentHash,
    RoundRobin,
    LeastLoad,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GroupCheck {
    pub url: String,
    pub expected_status: u16,
    pub interval_seconds: u64,
}

impl Default for GroupCheck {
    fn default() -> Self {
        Self {
            url: "https://www.gstatic.com/generate_204".into(),
            expected_status: 204,
            interval_seconds: 300,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupFilter {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(rename = "providers")]
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "camelCase")]
pub enum GroupSource {
    All,
    Manual { members: Vec<String> },
    Filter { filter: GroupFilter },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct ProxyGroup {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(rename = "type", default)]
    pub kind: GroupType,
    #[serde(flatten)]
    pub source: GroupSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<GroupCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<BalanceStrategy>,
}

fn default_true() -> bool {
    true
}
fn default_wireguard_port() -> u16 {
    51820
}
fn default_wireguard_mtu() -> u16 {
    1420
}
fn default_wireguard_keepalive() -> u16 {
    25
}
fn default_warp_mtu() -> u16 {
    1280
}

#[cfg(test)]
mod multiplier_tests {
    use super::ProxyNode;
    use serde_json::json;

    #[test]
    fn preserves_node_multiplier() {
        for value in [None, Some(0.0), Some(0.5), Some(2.0)] {
            let mut raw =
                json!({"name": "Node", "type": "socks5", "server": "localhost", "port": 1080});
            if let Some(value) = value {
                raw["multiplier"] = json!(value);
            }
            let node: ProxyNode = serde_json::from_value(raw).unwrap();
            assert_eq!(node.multiplier, value);
            let encoded = serde_json::to_value(node).unwrap();
            assert_eq!(
                encoded.get("multiplier"),
                value.map(|value| json!(value)).as_ref()
            );
        }
    }
}

impl Serialize for EndpointNode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Normalized<'a>(#[serde(with = "EndpointNode")] &'a EndpointNode);
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(Normalized(self)).map_err(serde::ser::Error::custom)?,
        );
        config_model::v1::convert::endpoint_encode(&mut value);
        let doc: config_model::v1::EndpointNode =
            serde_json::from_value(serde_json::Value::Object(value))
                .map_err(serde::ser::Error::custom)?;
        doc.serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for EndpointNode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let doc = config_model::v1::EndpointNode::deserialize(d)?;
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(doc).map_err(serde::de::Error::custom)?,
        );
        config_model::v1::convert::endpoint_decode(&mut value);
        EndpointNode::deserialize(serde_json::Value::Object(value))
            .map_err(serde::de::Error::custom)
    }
}
impl Serialize for ProxyGroup {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Normalized<'a>(#[serde(with = "ProxyGroup")] &'a ProxyGroup);
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(Normalized(self)).map_err(serde::ser::Error::custom)?,
        );
        config_model::v1::convert::group_encode(&mut value);
        let doc: config_model::v1::Group = serde_json::from_value(serde_json::Value::Object(value))
            .map_err(serde::ser::Error::custom)?;
        doc.serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for ProxyGroup {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let doc = config_model::v1::Group::deserialize(d)?;
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(doc).map_err(serde::de::Error::custom)?,
        );
        config_model::v1::convert::group_decode(&mut value);
        ProxyGroup::deserialize(serde_json::Value::Object(value)).map_err(serde::de::Error::custom)
    }
}
