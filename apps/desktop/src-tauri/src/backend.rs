//! Unified cross-platform proxy control interface; commands, menu bar, and tray access the backend exclusively through this trait.
use runtime::RuntimeStatus;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::ipc::Channel;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyLogEvent {
    pub id: String,
    pub timestamp: u64,
    pub app_name: String,
    pub app_identifier: String,
    #[serde(default)]
    pub app_path: String,
    pub target_host: String,
    pub target_port: u16,
    /// Domain and its source (`system`, `sni`, `http`, or `dns`); both are `None` when unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_source: Option<String>,
    pub route: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_kind: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<String>,
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_code: Option<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub result_params: std::collections::BTreeMap<String, String>,
    /// DNS query record type (e.g., `A`, `AAAA`, `HTTPS`); `None` for non-DNS events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_type: Option<String>,
}

/// Capabilities unsupported on a platform return a consistent default result.
pub trait Backend: Send + Sync {
    fn set_management_password(&self, _password: String) -> Result<(), String> {
        Err(crate::l10n::unsupported_capability("managementPassword"))
    }
    fn providers(&self, _request: runtime::providers::Request) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("providers"))
    }
    fn rule_usage(&self, _request: runtime::rule_usage::Request) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("ruleUsage"))
    }
    fn application_usage(&self, _request: runtime::usage::Request) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("applicationUsage"))
    }
    fn runtime_events(&self, _request: runtime::events::Request) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("runtimeEvents"))
    }
    fn tls_capture(&self, _request: serde_json::Value) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("mitm"))
    }
    fn network_diagnostics(&self, _request: serde_json::Value) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("networkDiagnostics"))
    }
    fn link_check(&self, _request: runtime::link_check::Request) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("linkChecks"))
    }
    fn dns_records(&self, _request: runtime::dns_records::Request) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("dnsRecords"))
    }
    fn dns_quality(&self, _query: runtime::dns_quality::Query) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("dnsQuality"))
    }
    fn dns_query(&self, _name: String, _kind: Option<String>) -> Result<Option<String>, String> {
        Err(crate::l10n::unsupported_capability("dnsQuery"))
    }
    fn reset_dns_quality(&self) -> Result<(), String> {
        Err(crate::l10n::unsupported_capability("resetDnsQuality"))
    }
    fn reset_quality(&self) -> Result<(), String> {
        Err(crate::l10n::unsupported_capability("resetQuality"))
    }
    /// Cleans up any in-process proxy owned by this process on app exit; external services are unaffected.
    fn shutdown(&self) {}
    fn history(&self, _request: runtime::history::Request) -> Result<runtime::history::Page, String> {
        Err(crate::l10n::unsupported_capability("history"))
    }
    fn quality(&self, _query: runtime::quality::Query) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("quality"))
    }
    fn measure(
        &self,
        _request: runtime::measurement::Request,
    ) -> Result<runtime::Response, String> {
        Err(crate::l10n::unsupported_capability("latencyTest"))
    }
    fn log_settings(
        &self,
        _level: Option<runtime::logging::LogLevel>,
    ) -> Result<runtime::logging::Settings, String> {
        Err(crate::l10n::text("capability.platformNoLogs"))
    }
    fn read_runtime_logs(&self) -> Result<String, String> {
        Err(crate::l10n::text("capability.platformNoLogs"))
    }
    fn status(&self) -> Result<RuntimeStatus, String>;
    fn memory_usage(&self) -> Result<runtime::memory::Snapshot, String>;
    fn data_usage(&self) -> Result<runtime::DataUsage, String>;
    fn saved_config(&self) -> Result<Option<engine::ProxyConfig>, String>;
    /// Toggles the proxy; `expected_*` reflects the UI-observed state and rejects the write if the backend has changed.
    fn set_enabled(
        &self,
        enabled: bool,
        config: Option<engine::ProxyConfig>,
        expected_revision: Option<u64>,
        expected_instance: Option<String>,
    ) -> Result<RuntimeStatus, String>;
    fn apply(
        &self,
        config: engine::ProxyConfig,
        expected_revision: Option<u64>,
        expected_instance: Option<String>,
    ) -> Result<RuntimeStatus, String>;
    /// Validates the configuration for the current capture mode without network access.
    fn validate(&self, config: &engine::ProxyConfig) -> Result<(), String> {
        config.validate()
    }
    fn set_capture_mode(&self, _mode: &str) -> Result<RuntimeStatus, String> {
        Err(crate::l10n::text("capability.platformNoModeSwitch"))
    }
    fn dns_status(&self) -> Result<bool, String> {
        Ok(false)
    }
    fn set_dns_enabled(&self, _enabled: bool) -> Result<bool, String> {
        Err(crate::l10n::text("capability.modeNoDnsLogs"))
    }
    fn app_icon(&self, _path: &str) -> Option<String> {
        None
    }
    /// Returns a subscription ID for unsubscribing.
    fn subscribe_logs(&self, channel: Channel<ProxyLogEvent>) -> Result<u64, String>;
    fn unsubscribe_logs(&self, id: u64);
}

pub type Shared = Arc<dyn Backend>;
