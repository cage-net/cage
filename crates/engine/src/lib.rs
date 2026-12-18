pub use dns::{Detection as DnsDetection, FakeIp, FakeIpLookup, SystemResolvers};
pub use ipnet::IpNet;
pub use config_model::v1::DnsRule as DnsRoutingRule;
pub use config::document::validate_dns_rule;
pub use transport::tls_fingerprint_profiles;

pub mod auto_group;
mod config;
mod controller;
mod dns_group;
mod engine;
mod groups;
mod live;
mod outbounds;
pub mod providers;
mod quality;
mod rate_limit;
mod route_trace;
mod rule_identity;
mod stun_filter;
mod target_family;
#[cfg(test)]
pub use config::document::fixtures;
pub use config::outbound_edit;
pub const CORE_BUILD: &str = env!("CAGE_CORE_BUILD");
pub const BUILD_TARGET: &str = env!("CAGE_BUILD_TARGET");
pub const ECH_SUPPORTED: bool = transport::ECH_SUPPORTED;
pub const TLS_FINGERPRINT_SUPPORTED: bool = transport::TLS_FINGERPRINT_SUPPORTED;
pub const POST_QUANTUM_SUPPORTED: bool = tls::POST_QUANTUM_SUPPORTED;
pub const SCRIPT_SUPPORTED: bool = script::SUPPORTED;
pub const NETWORK_DIAGNOSTICS_SUPPORTED: bool = cfg!(feature = "network-diagnostics");

pub fn feature_disabled(feature: &str) -> String {
    format!("Feature '{feature}' is not enabled in this build")
}

pub fn build_features() -> Vec<&'static str> {
    let mut features = transport::build_features();
    if ACME_SUPPORTED {
        features.push("acme");
    }
    if SCRIPT_SUPPORTED {
        features.push("script");
    }
    if NETWORK_DIAGNOSTICS_SUPPORTED {
        features.push("network-diagnostics");
    }
    features
}

pub use config::{
    ACME_SUPPORTED, AcmeChallenge, AcmeConfig, AcmeEab, AdaptiveProtocol, ApplicationFilter,
    ApplicationFilterMode, BackendKind, Bandwidth, CageCableAccess,
    CageCableServerAccess, CertificateConfig, CertificateFiles, CongestionController, DnsOverride,
    DnsRoutingOverride, EffectiveAcme, EffectiveChallenge, EffectiveHttp01, EndpointKind,
    EndpointNode, Http01Mode, InboundAcme, InboundConfig, InboundKind, InboundTls,
    InboundUser, IngressCapabilities, IngressConfig, IngressRoute, Network, OutboundMode, Privacy,
    ProxyConfig, ProxyKind, ProxyNode, QuickSwitchOption, QuickSwitchScope, QuickSwitchSummary,
    QuickSwitchUnavailableReason, Rate, RateLimit, Routing, RoutingMode, RuleMode, RuleSet,
    ShareUri, TargetFamily, UdpRelayMode, UriImportItem, WarpEndpoint, WarpL4Proxy, WarpStorage,
    WarpTransport, WireGuardEndpoint, WireGuardReserved, default_http01_listen,
    normalize_node_display,
    hostname_patterns_overlap, is_valid_host_port, is_valid_http_origin, matches_hostname,
    matches_http_path, network_transport, normalize_hostname_pattern, normalize_http_host,
    normalize_sni, parse_proxy_uri, parse_proxy_uris, resolve_inbound_acme, share_proxy_uri,
    validate_http_path,
};
pub use config::{editor_resource_from_document, editor_resource_to_document};
/// Deregister in-memory WARP devices; called by the host before exit.
pub use endpoint::warp::release_memory_devices;
/// Set the storage directory for auto-registered credentials; called by the host at startup with the app data directory.
pub use endpoint::warp::set_data_dir;
pub use engine::rule_test;
pub use engine::{DefaultDns, Engine, Route, Selected};
pub use groups::{BalanceStrategy, GroupCheck, GroupFilter, GroupSource, GroupType, ProxyGroup};
pub mod latency;
pub mod speedtest;
pub mod tweak;
pub use controller::ControllerConfig;
pub use live::{CommitInbounds, EngineGeneration, LiveEngine, fake_ip_ranges_changed, requires_restart};
pub use tweak::Tweak;

#[cfg(test)]
mod rule_bench;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trojan_tests;

pub mod link_check;

#[cfg(feature = "network-diagnostics")]
pub mod diagnostics;
#[cfg(feature = "ech")]
pub mod ech_check;

#[cfg(feature = "network-diagnostics")]
pub mod diagnostics_dns;
#[path = "diagnostics_egress.rs"]
pub mod egress;
#[cfg(feature = "network-diagnostics")]
mod diagnostics_stun;
#[cfg(feature = "network-diagnostics")]
mod diagnostics_trace;
pub use policy::rule::ScriptDefinition;
