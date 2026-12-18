//! `/.well-known/cage-provider.json` service discovery, managed rule set catalog, and standard error response parsing.
use crate::headers::Headers;
use crate::model::ProviderMeta;
use crate::ParseError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthCapability {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodesCapability {
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetsCapability {
    pub endpoint: String,
    #[serde(default)]
    pub public_catalog: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceCapability {
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub realtime: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthCapability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<NodesCapability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_sets: Option<RuleSetsCapability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryDocument {
    pub schema_version: u32,
    pub issuer: String,
    pub provider: ProviderMeta,
    #[serde(default)]
    pub capabilities: DiscoveryCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetCatalogEntry {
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
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetCatalog {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_url: Option<String>,
    #[serde(default)]
    pub rule_sets: Vec<RuleSetCatalogEntry>,
}

fn default_schema_version() -> u32 {
    1
}

/// Structured error extracted from a provider's non-2xx HTTP response (compatible with both `{error:{...}}` and flat `{code,message}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderApiError {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
}

impl ProviderApiError {
    /// Returns whether this is an authentication/account error that should not be retried frequently in the background.
    pub fn should_stop_auto_refresh(&self) -> bool {
        matches!(self.status, 401 | 403 | 404)
            || matches!(
                self.code.as_deref(),
                Some(
                    "token_invalid"
                        | "token_revoked"
                        | "user_inactive"
                        | "user_expired"
                        | "quota_exceeded"
                        | "device_limit_reached"
                        | "not_found"
                )
            )
    }

    pub fn display_message(&self) -> String {
        if let Some(msg) = self.message.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return match self.code.as_deref() {
                Some("quota_exceeded") => format!("Plan traffic quota exhausted: {msg}"),
                Some("user_expired") => format!("Plan expired: {msg}"),
                Some("user_inactive") => format!("Account suspended: {msg}"),
                Some("token_revoked") => format!("Subscription token was revoked or rotated: {msg}"),
                Some("token_invalid") => format!("Invalid subscription token: {msg}"),
                Some("device_limit_reached") => format!("Device limit reached: {msg}"),
                Some("rate_limited") => format!("Rate limited: {msg}"),
                Some("maintenance") => format!("Service under maintenance: {msg}"),
                _ => format!("Source returned HTTP {}: {msg}", self.status),
            };
        }
        match self.code.as_deref() {
            Some("quota_exceeded") => "Plan traffic quota exhausted".into(),
            Some("user_expired") => "Plan expired".into(),
            Some("user_inactive") => "Account suspended".into(),
            Some("token_revoked") => "Subscription token was revoked or rotated".into(),
            Some("token_invalid") => "Invalid subscription token".into(),
            Some("device_limit_reached") => "Device limit reached".into(),
            Some("rate_limited") => "Too many refresh requests; try again later".into(),
            Some("maintenance") => "Server is under maintenance".into(),
            _ => format!("Source returned HTTP {}", self.status),
        }
    }
}

pub fn is_valid_sha256(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn normalize_sha256(field: &mut Option<String>) {
    *field = field
        .take()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| is_valid_sha256(value));
}

pub fn is_same_origin(a: &str, b: &str) -> bool {
    let (Ok(left), Ok(right)) = (url::Url::parse(a.trim()), url::Url::parse(b.trim())) else {
        return false;
    };
    left.origin().is_tuple() && left.origin() == right.origin()
}

pub fn is_safe_endpoint_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('#')
        || trimmed.len() > 2048
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.host().is_none()
    {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        "http" => matches!(
            parsed.host_str().map(str::to_ascii_lowercase).as_deref(),
            Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
        ),
        _ => false,
    }
}

/// Parses and validates a `/.well-known/cage-provider.json` discovery document.
pub fn parse_discovery(body: &[u8]) -> Result<DiscoveryDocument, ParseError> {
    let mut doc: DiscoveryDocument = serde_json::from_slice(body)
        .map_err(|err| ParseError::new(format!("Failed to parse discovery document: {err}")))?;
    if doc.schema_version != 1 {
        return Err(ParseError::new(format!(
            "Unsupported discovery document version: {}",
            doc.schema_version
        )));
    }
    if !is_safe_endpoint_url(&doc.issuer) {
        return Err(ParseError::new("Invalid discovery document issuer URL"));
    }
    if let Some(auth) = &doc.capabilities.auth
        && let Some(server) = auth.authorization_server.as_deref()
        && !is_safe_endpoint_url(server)
    {
        return Err(ParseError::new("Invalid authorization server URL"));
    }
    if let Some(nodes) = &doc.capabilities.nodes
        && !is_safe_endpoint_url(&nodes.endpoint)
    {
        return Err(ParseError::new("Invalid nodes capability endpoint URL"));
    }
    if let Some(rule_sets) = &doc.capabilities.rule_sets
        && !is_safe_endpoint_url(&rule_sets.endpoint)
    {
        return Err(ParseError::new("Invalid managed rule sets endpoint URL"));
    }
    if let Some(workspace) = &doc.capabilities.workspace
        && !is_safe_endpoint_url(&workspace.endpoint)
    {
        return Err(ParseError::new("Invalid workspace endpoint URL"));
    }
    sanitize_provider_urls(&mut doc.provider);
    Ok(doc)
}

/// Parses and validates `/.well-known/cage-provider.json` while requiring `issuer` to be same-origin with the requested origin.
pub fn parse_discovery_for_origin(
    body: &[u8],
    expected_url: &str,
) -> Result<DiscoveryDocument, ParseError> {
    let doc = parse_discovery(body)?;
    if !is_same_origin(&doc.issuer, expected_url) {
        return Err(ParseError::new("Discovery document issuer does not match request origin"));
    }
    Ok(doc)
}

/// Parses a managed rule set catalog response (`GET /api/v1/rule-sets`).
pub fn parse_rule_set_catalog(body: &[u8]) -> Result<RuleSetCatalog, ParseError> {
    let mut catalog: RuleSetCatalog = serde_json::from_slice(body)
        .map_err(|err| ParseError::new(format!("Failed to parse rule set catalog: {err}")))?;
    if catalog.schema_version != 1 {
        return Err(ParseError::new(format!(
            "Unsupported rule set catalog version: {}",
            catalog.schema_version
        )));
    }
    if let Some(provider) = &mut catalog.provider {
        sanitize_provider_urls(provider);
    }
    if catalog
        .bundle_url
        .as_deref()
        .is_some_and(|u| !is_safe_endpoint_url(u))
    {
        catalog.bundle_url = None;
    }
    catalog
        .rule_sets
        .retain(|entry| !entry.id.trim().is_empty() && is_safe_endpoint_url(&entry.url));
    for entry in &mut catalog.rule_sets {
        normalize_sha256(&mut entry.sha256);
    }
    Ok(catalog)
}

/// Parses standard error semantics from a non-2xx HTTP response body and headers (v1 `error.*` and flat compatibility formats).
pub fn parse_provider_error(status: u16, body: &[u8], headers: &Headers) -> ProviderApiError {
    let header_retry = headers
        .get("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok());

    let mut parsed = ProviderApiError {
        status,
        retry_after: header_retry,
        ..ProviderApiError::default()
    };

    if let Ok(serde_json::Value::Object(root)) = serde_json::from_slice::<serde_json::Value>(body) {
        let obj = root
            .get("error")
            .and_then(serde_json::Value::as_object)
            .unwrap_or(&root);
        parsed.code = obj
            .get("code")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        parsed.message = obj
            .get("message")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(240).collect());
        parsed.action_url = obj
            .get("actionUrl")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|u| is_safe_endpoint_url(u))
            .map(str::to_owned);
        if let Some(secs) = obj.get("retryAfter").and_then(serde_json::Value::as_u64) {
            parsed.retry_after = Some(secs);
        }
    }

    parsed
}

pub(crate) fn sanitize_provider_urls(provider: &mut ProviderMeta) {
    for field in [
        &mut provider.logo_url,
        &mut provider.icon_dark_url,
        &mut provider.homepage_url,
        &mut provider.support_url,
    ] {
        if field.as_deref().is_some_and(|u| !is_safe_endpoint_url(u)) {
            *field = None;
        }
    }
    if let Some(contact) = &mut provider.contact {
        if contact
            .website
            .as_deref()
            .is_some_and(|u| !is_safe_endpoint_url(u))
        {
            contact.website = None;
        }
        for handle in [&mut contact.telegram, &mut contact.discord] {
            if let Some(raw) = handle.as_deref() {
                let lower = raw.trim().to_ascii_lowercase();
                let dangerous_scheme = lower.starts_with("javascript:")
                    || lower.starts_with("data:")
                    || lower.starts_with("vbscript:");
                if dangerous_scheme || (raw.contains("://") && !is_safe_endpoint_url(raw)) {
                    *handle = None;
                }
            }
        }
    }
    provider
        .refresh_urls
        .retain(|u| is_safe_endpoint_url(u));
    provider.refresh_urls.truncate(4);
    for notice in &mut provider.notices {
        if notice
            .url
            .as_deref()
            .is_some_and(|u| !is_safe_endpoint_url(u))
        {
            notice.url = None;
        }
    }
    provider.notices.truncate(20);
}
