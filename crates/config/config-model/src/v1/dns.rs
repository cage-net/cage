//! DNS configuration and its protocol-specific fields.
use super::{Bounded, Ipv4Cidr, Ipv6Cidr, OneOrMany, optional};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum DnsUpstream {
    System {
        name: String,
    },
    Udp {
        name: String,
        server: String,
        /// Defaults to 53.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        port: Option<u16>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        bootstrap: Option<Vec<IpAddr>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        outbound: Option<String>,
    },
    Tcp {
        name: String,
        server: String,
        /// Defaults to 53.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        port: Option<u16>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        bootstrap: Option<Vec<IpAddr>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        outbound: Option<String>,
    },
    Dot {
        name: String,
        server: String,
        /// Defaults to 853.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        port: Option<u16>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        sni: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        bootstrap: Option<Vec<IpAddr>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        outbound: Option<String>,
    },
    Doq {
        name: String,
        server: String,
        /// Defaults to 853.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        port: Option<u16>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        sni: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        bootstrap: Option<Vec<IpAddr>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        outbound: Option<String>,
        /// Defaults to true.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "zeroRtt")]
        zero_rtt: Option<bool>,
    },
    Doh {
        name: String,
        url: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        sni: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        bootstrap: Option<Vec<IpAddr>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        outbound: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum EncryptedDnsListener {
    Dot {
        address: SocketAddr,
        cert: String,
        /// Defaults to false.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "allowPublic")]
        allow_public: Option<bool>,
    },
    Doq {
        address: SocketAddr,
        cert: String,
        /// Defaults to false.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "allowPublic")]
        allow_public: Option<bool>,
    },
    Doh {
        address: SocketAddr,
        cert: String,
        /// Defaults to false.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "allowPublic")]
        allow_public: Option<bool>,
        /// Defaults to /dns-query.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        path: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum DnsListener {
    Plain(SocketAddr),
    Encrypted(EncryptedDnsListener),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum DnsMatch {
    #[serde(rename = "domain.name")]
    DomainName { value: OneOrMany<String> },
    #[serde(rename = "domain.suffix")]
    DomainSuffix { value: OneOrMany<String> },
    #[serde(rename = "domain.geo")]
    DomainGeo { value: OneOrMany<String> },
    #[serde(rename = "query.type")]
    QueryType { value: OneOrMany<String> },
    #[serde(rename = "script.inline")]
    ScriptInline {
        value: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        geosite: Option<Vec<String>>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsRule {
    #[serde(rename = "match")]
    pub match_condition: DnsMatch,
    pub upstreams: OneOrMany<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum DnsRouting {
    DnsRules {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        rules: Option<Vec<DnsRule>>,
        fallback: OneOrMany<String>,
    },
    TrafficRules {},
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Hijack {
    #[serde(rename = "udp:53")]
    Udp53,
    #[serde(rename = "tcp:53")]
    Tcp53,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FakeIpMode {
    All,
    Include,
    Exclude,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct FakeIp {
    /// Defaults to true when this block is present.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub enabled: Option<bool>,
    /// Defaults to exclude.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub mode: Option<FakeIpMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub domains: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub domain_suffixes: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub geosite: Option<Vec<String>>,
    /// Defaults to 198.18.0.0/15.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub ipv4_range: Option<Ipv4Cidr>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub ipv6_range: Option<Ipv6Cidr>,
    /// Defaults to 1.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub ttl_secs: Option<Bounded<1, 3600>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsConfig {
    pub upstreams: Vec<DnsUpstream>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub routing: Option<DnsRouting>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub listen: Option<OneOrMany<DnsListener>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub hijack: Option<Vec<Hijack>>,
    /// Defaults to 5000.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub timeout_ms: Option<Bounded<1, 300000>>,
    /// Defaults to 256.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub max_inflight: Option<Bounded<1, 65536>>,
    /// Zero disables caching.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub cache_capacity: Option<Bounded<0, 1000000>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub fake_ip: Option<FakeIp>,
}

/// A platform may inherit the base upstream list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsPlatformOverride {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub upstreams: Option<Vec<DnsUpstream>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub routing: Option<DnsRouting>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub listen: Option<OneOrMany<DnsListener>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub hijack: Option<Vec<Hijack>>,
    /// Defaults to 5000.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub timeout_ms: Option<Bounded<1, 300000>>,
    /// Defaults to 256.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub max_inflight: Option<Bounded<1, 65536>>,
    /// Zero disables caching.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub cache_capacity: Option<Bounded<0, 1000000>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub fake_ip: Option<FakeIp>,
}

/// Per-routing-mode overrides do not change listeners or caches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsOverride {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub upstreams: Option<Vec<DnsUpstream>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub routing: Option<DnsRouting>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub timeout_ms: Option<Bounded<1, 300000>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub max_inflight: Option<Bounded<1, 65536>>,
}

super::json_object!(DnsRule);
super::json_object!(FakeIp);
super::json_object!(DnsConfig);
super::json_object!(DnsPlatformOverride);
super::json_object!(DnsOverride);
