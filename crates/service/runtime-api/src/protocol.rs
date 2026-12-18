//! Local control requests, responses, and protocol version checks.
use crate::{
    dns_quality, dns_records, events, group_health, history, link_check, logging, measurement,
    providers, quality, rule_usage, usage,
};
use engine::ProxyConfig;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub protocol_version: u32,
    pub backend_version: String,
    pub backend: String,
    pub instance_id: String,
    pub revision: u64,
    pub phase: String,
    pub enabled: bool,
    pub can_toggle: bool,
    pub message: String,
    /// Optional structured status message code; clients prefer localizing this code and fall back to `message`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_code: Option<String>,
    /// Interpolation parameters accompanying `message_code`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub message_params: std::collections::BTreeMap<String, String>,
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_fingerprint_profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Global memory allocator used by the current process (`system` / `mimalloc` / `jemalloc`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub allocator: String,
    /// Active node and member statuses for auto-select groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<group_health::GroupStatus>,
    /// Digest of the current network context; changes trigger a refresh of cached local egress info.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_identity: Option<String>,
    /// Local direct-egress network info (maintained automatically over the daemon lifecycle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_egress: Option<engine::egress::EgressReport>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "action"
)]
pub enum Action {
    Providers {
        request: providers::Request,
    },
    RuleTest {
        request: engine::rule_test::Request,
    },
    TlsCapture {
        request: serde_json::Value,
    },
    Acme {
        request: serde_json::Value,
    },
    ApplicationUsage {
        request: usage::Request,
    },
    RuleUsage {
        request: rule_usage::Request,
    },
    Events {
        request: events::Request,
    },
    LinkCheck {
        request: link_check::Request,
    },
    NetworkDiagnostics {
        request: serde_json::Value,
    },
    ResetQuality,
    DnsQuality {
        query: dns_quality::Query,
    },
    ResetDnsQuality,
    DnsRecords {
        request: dns_records::Request,
    },
    History {
        request: history::Request,
    },
    Quality {
        query: quality::Query,
    },
    LogSettings {
        level: Option<logging::LogLevel>,
    },
    ReadLogs,
    /// Network measurements run in the background daemon; clients only control and display them.
    Measure {
        request: measurement::Request,
    },
    Status,
    MemoryUsage,
    DataUsage,
    /// Sets or resets the management password via the local control channel only.
    SetManagementPassword {
        password: String,
    },
    NextLocalPairing,
    DecideLocalPairing {
        id: String,
        approve: bool,
    },
    Validate {
        config: ProxyConfig,
    },
    Apply {
        config: ProxyConfig,
        expected_revision: u64,
    },
    Enable {
        config: Option<ProxyConfig>,
        expected_revision: u64,
    },
    Disable {
        expected_revision: u64,
    },
    Snapshot,
    ConnectionRates {
        id: u64,
        instance_id: String,
    },
    /// Reads aggregate statistics without listing individual connections.
    Stats,
    Close {
        id: u64,
    },
    CloseAll,
    Shutdown,
    /// Reads the saved configuration.
    Config,
    /// Queries DNS via the active configuration and returns a formatted text result.
    Lookup {
        name: String,
        kind: Option<String>,
    },
}

impl Action {
    pub fn requires_management_authority(&self) -> bool {
        matches!(
            self,
            Self::SetManagementPassword { .. }
                | Self::NextLocalPairing
                | Self::DecideLocalPairing { .. }
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub protocol_version: u32,
    pub request_id: String,
    pub action: Action,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    pub request_id: String,
    pub status: RuntimeStatus,
    pub snapshot: Option<session::ConnectionSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ProxyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    pub error: Option<String>,
    /// Optional structured error code; clients prefer localizing this code and fall back to `error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Interpolation parameters accompanying `error_code`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub error_params: std::collections::BTreeMap<String, String>,
    /// Error category for programmatic branching; `error` is for display only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<ErrorKind>,
}

/// Protocol error carrying an optional structured error code and interpolation parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodedError {
    pub message: String,
    pub code: Option<String>,
    pub params: std::collections::BTreeMap<String, String>,
}

impl CodedError {
    pub fn plain(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: None,
            params: std::collections::BTreeMap::new(),
        }
    }

    pub fn coded(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: Some(code.into()),
            params: std::collections::BTreeMap::new(),
        }
    }

    pub fn coded_with_params(
        code: impl Into<String>,
        params: std::collections::BTreeMap<String, String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            message: message.into(),
            code: Some(code.into()),
            params,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ErrorKind {
    /// Target resource no longer exists (e.g., a connection to close has already ended).
    NotFound,
}

/// Revision observed by the desktop client; if the daemon instance changed, refresh and retry.
fn observed_revision(
    status: &RuntimeStatus,
    expected_revision: Option<u64>,
    expected_instance: Option<String>,
) -> Result<u64, String> {
    match expected_instance.filter(|id| !id.is_empty()) {
        Some(id) if id != status.instance_id => {
            Err("Background service restarted. Refresh and try again.".into())
        }
        Some(_) => Ok(expected_revision.unwrap_or(status.revision)),
        None => Ok(status.revision),
    }
}

/// Action corresponding to the desktop toggle: if already enabled, supplying a config hot-reloads it and `None` is a no-op.
pub fn toggle_action(
    status: &RuntimeStatus,
    enabled: bool,
    config: Option<ProxyConfig>,
    expected_revision: Option<u64>,
    expected_instance: Option<String>,
) -> Result<Option<Action>, String> {
    let expected_revision = observed_revision(status, expected_revision, expected_instance)?;
    Ok(match (enabled, status.enabled, config) {
        (true, true, Some(config)) => Some(Action::Apply {
            config,
            expected_revision,
        }),
        (true, true, None) => None,
        (true, false, config) => Some(Action::Enable {
            config,
            expected_revision,
        }),
        (false, _, _) => Some(Action::Disable { expected_revision }),
    })
}

pub fn apply_action(
    status: &RuntimeStatus,
    config: ProxyConfig,
    expected_revision: Option<u64>,
    expected_instance: Option<String>,
) -> Result<Action, String> {
    Ok(Action::Apply {
        config,
        expected_revision: observed_revision(status, expected_revision, expected_instance)?,
    })
}

/// Shared response validation across transports, preserving optional structured error codes for client localization.
pub fn check_response_coded(request_id: &str, response: Response) -> Result<Response, CodedError> {
    if response.request_id != request_id {
        return Err(CodedError::coded(
            "runtime.invalidResponse",
            "Invalid response from the background service.",
        ));
    }
    if response.status.protocol_version != PROTOCOL_VERSION {
        return Err(CodedError::coded(
            "service.protocolIncompatible",
            "Incompatible background service protocol version. Update Cage and the background service.",
        ));
    }
    if let Some(error) = response.error {
        return Err(CodedError {
            message: error,
            code: response.error_code,
            params: response.error_params,
        });
    }
    Ok(response)
}

/// Shared response validation across transports, converting daemon-reported errors into call errors.
pub fn check_response(request_id: &str, response: Response) -> Result<Response, String> {
    check_response_coded(request_id, response).map_err(|error| error.message)
}
