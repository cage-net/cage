//! Schema v1 signed update protocol, embedded config single-source-of-truth,
//! configurable update sources, per-hop redirect/SSRF validation, and anti-replay state.
//!
//! All updates are authenticated by an embedded Ed25519 publisher key matched strictly
//! by envelope `keyId` (zero fallback scanning), followed by full-byte SHA-256 verification
//! and platform OS signing ratchets.

use crate::{Result, reject};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, ToSocketAddrs},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

include!(concat!(env!("OUT_DIR"), "/embedded_update_config.rs"));

pub const MAX_ENVELOPE_BYTES: usize = 512 * 1024;
pub const MAX_REDIRECTS: usize = 5;
const MAX_PACKAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_NOTES_BYTES: usize = 128 * 1024;

/// Whether online update support was enabled at compile time (`CAGE_ENABLE_UPDATES=1`).
pub fn updates_compiled_in() -> bool {
    UPDATES_COMPILED_IN
}

/// SHA-256 hex digest of the exact embedded `release/update.json` bytes.
pub fn embedded_config_digest() -> &'static str {
    UPDATE_CONFIG_DIGEST
}

/// Parse and validate the compile-time embedded `release/update.json` configuration.
pub fn embedded_config() -> std::result::Result<UpdateConfig, UpdateError> {
    let config: UpdateConfig =
        serde_json::from_str(EMBEDDED_UPDATE_CONFIG_JSON).map_err(|err| {
            UpdateError::InvalidPolicy(format!("invalid embedded update config: {err}"))
        })?;
    config.validate()?;
    Ok(config)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    Network(String),
    SignatureRejected(String),
    ExpiredOrReplay(String),
    ManualUpgradeRequired {
        minimum_version: String,
        release_url: String,
    },
    VerificationFailed(String),
    InvalidPolicy(String),
}

impl UpdateError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Network(_) => "network",
            Self::SignatureRejected(_) => "signature_rejected",
            Self::ExpiredOrReplay(_) => "signature_rejected",
            Self::ManualUpgradeRequired { .. } => "manual_upgrade_required",
            Self::VerificationFailed(_) => "verification_failed",
            Self::InvalidPolicy(_) => "verification_failed",
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(msg)
            | Self::SignatureRejected(msg)
            | Self::ExpiredOrReplay(msg)
            | Self::VerificationFailed(msg)
            | Self::InvalidPolicy(msg) => f.write_str(msg),
            Self::ManualUpgradeRequired {
                minimum_version, ..
            } => write!(
                f,
                "this installation requires a manual upgrade (minimum version {minimum_version})"
            ),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<UpdateError> for crate::Error {
    fn from(value: UpdateError) -> Self {
        crate::Error(value.to_string())
    }
}

/// An installation platform: its key in the manifest, target triple, format, and filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Platform {
    pub key: &'static str,
    pub target: &'static str,
    pub format: &'static str,
    pub file: &'static str,
}

pub const WINDOWS_X64: Platform = Platform {
    key: "windows-x86_64",
    target: "x86_64-pc-windows-msvc",
    format: "windows-setup-exe",
    file: "cage-windows-x86_64-setup.exe",
};

pub const MACOS_ARM64: Platform = Platform {
    key: "macos-aarch64",
    target: "aarch64-apple-darwin",
    format: "macos-app-tar-gz",
    file: "cage-macos-aarch64-app.tar.gz",
};

pub const MACOS_ARM64_NO_EXTENSION: Platform = Platform {
    key: "macos-aarch64-no-extension",
    file: "cage-macos-aarch64-app-no-extension.tar.gz",
    ..MACOS_ARM64
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OsSigningLevel {
    None,
    AdHoc,
    Authenticode,
    DeveloperId,
    DeveloperIdNotarized,
    ApkSigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    GithubReleases,
    Mirror,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatus {
    Active,
    Retiring,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSourceConfig {
    pub id: String,
    pub label: String,
    pub kind: SourceKind,
    #[serde(default)]
    pub feed_url: Option<String>,
    #[serde(default)]
    pub asset_prefix: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub redirect_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePublicKey {
    pub id: String,
    pub algorithm: String,
    pub status: KeyStatus,
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowsPublisherPolicy {
    pub name: String,
    pub spki_sha256: String,
    #[serde(default)]
    pub subject_cn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateConfig {
    pub schema: u32,
    pub default_source: String,
    pub sources: Vec<UpdateSourceConfig>,
    pub public_keys: Vec<UpdatePublicKey>,
    #[serde(default)]
    pub windows_publishers: Vec<WindowsPublisherPolicy>,
}

impl UpdateConfig {
    pub fn has_trusted_keys(&self) -> bool {
        !self.public_keys.is_empty()
    }

    pub fn is_configured(&self) -> bool {
        !self.sources.is_empty() && self.has_trusted_keys()
    }

    pub fn validate(&self) -> std::result::Result<(), UpdateError> {
        if self.schema != 1 {
            return Err(UpdateError::InvalidPolicy(format!(
                "unsupported update config schema: {}",
                self.schema
            )));
        }
        if self.sources.is_empty() {
            if self.public_keys.is_empty() && self.default_source == "auto" {
                for pub_policy in &self.windows_publishers {
                    if pub_policy.name.trim().is_empty()
                        || !is_lower_sha256(&pub_policy.spki_sha256)
                    {
                        return Err(UpdateError::InvalidPolicy(
                            "invalid windowsPublishers policy entry".into(),
                        ));
                    }
                }
                return Ok(());
            }
            return Err(UpdateError::InvalidPolicy(
                "update config must define at least one built-in source".into(),
            ));
        }
        let mut source_ids = BTreeSet::new();
        for source in &self.sources {
            if !valid_source_id(&source.id) || source.id == "auto" || source.id == "custom" {
                return Err(UpdateError::InvalidPolicy(format!(
                    "invalid built-in source id: {}",
                    source.id
                )));
            }
            if !source_ids.insert(source.id.as_str()) {
                return Err(UpdateError::InvalidPolicy(format!(
                    "duplicate built-in source id: {}",
                    source.id
                )));
            }
            if source.label.trim().is_empty() {
                return Err(UpdateError::InvalidPolicy(format!(
                    "source '{}' missing label",
                    source.id
                )));
            }
            match source.kind {
                SourceKind::GithubReleases => {
                    let feed = source.feed_url.as_deref().ok_or_else(|| {
                        UpdateError::InvalidPolicy(format!(
                            "github-releases source '{}' missing feedUrl",
                            source.id
                        ))
                    })?;
                    let prefix = source.asset_prefix.as_deref().ok_or_else(|| {
                        UpdateError::InvalidPolicy(format!(
                            "github-releases source '{}' missing assetPrefix",
                            source.id
                        ))
                    })?;
                    validate_builtin_https_url(feed, "feedUrl")?;
                    validate_builtin_https_url(prefix, "assetPrefix")?;
                    if !prefix.ends_with('/') {
                        return Err(UpdateError::InvalidPolicy(
                            "assetPrefix must end with '/'".into(),
                        ));
                    }
                    for host in &source.redirect_hosts {
                        if host.is_empty()
                            || host.contains('/')
                            || host.contains(':')
                            || host != &host.to_ascii_lowercase()
                        {
                            return Err(UpdateError::InvalidPolicy(format!(
                                "invalid redirectHost: {host}"
                            )));
                        }
                    }
                }
                SourceKind::Mirror => {
                    let base = source.base_url.as_deref().ok_or_else(|| {
                        UpdateError::InvalidPolicy(format!(
                            "mirror source '{}' missing baseUrl",
                            source.id
                        ))
                    })?;
                    validate_builtin_https_url(base, "baseUrl")?;
                }
            }
        }
        if self.default_source != "auto" && !source_ids.contains(self.default_source.as_str()) {
            return Err(UpdateError::InvalidPolicy(format!(
                "defaultSource '{}' does not match any built-in source",
                self.default_source
            )));
        }
        let mut key_ids = BTreeSet::new();
        for key in &self.public_keys {
            if key.id.trim().is_empty() || !key_ids.insert(key.id.as_str()) {
                return Err(UpdateError::InvalidPolicy(format!(
                    "invalid or duplicate public key id: {}",
                    key.id
                )));
            }
            if key.algorithm != "ed25519" {
                return Err(UpdateError::InvalidPolicy(format!(
                    "unsupported public key algorithm: {}",
                    key.algorithm
                )));
            }
            let decoded = STANDARD.decode(&key.public_key).map_err(|_| {
                UpdateError::InvalidPolicy(format!("invalid base64 public key '{}'", key.id))
            })?;
            if decoded.len() != 32 {
                return Err(UpdateError::InvalidPolicy(format!(
                    "Ed25519 public key '{}' must decode to 32 bytes",
                    key.id
                )));
            }
        }
        for pub_policy in &self.windows_publishers {
            if pub_policy.name.trim().is_empty() || !is_lower_sha256(&pub_policy.spki_sha256) {
                return Err(UpdateError::InvalidPolicy(
                    "invalid windowsPublishers policy entry".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn find_key(&self, key_id: &str) -> Option<&UpdatePublicKey> {
        self.public_keys.iter().find(|k| k.id == key_id)
    }
}

fn valid_source_id(id: &str) -> bool {
    let mut chars = id.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_builtin_https_url(
    raw: &str,
    label: &str,
) -> std::result::Result<url::Url, UpdateError> {
    let parsed = url::Url::parse(raw)
        .map_err(|_| UpdateError::InvalidPolicy(format!("invalid {label} URL")))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.port_or_known_default() != Some(443)
    {
        return Err(UpdateError::InvalidPolicy(format!(
            "built-in {label} must use https on port 443 without credentials, query, or fragment"
        )));
    }
    Ok(parsed)
}

/// Normalized HTTPS mirror authorization scope (`scheme + host + effective_port + base_path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedOriginScope {
    pub host: String,
    pub effective_port: u16,
    pub base_path: String,
    pub canonical_base_url: String,
}

impl NormalizedOriginScope {
    pub fn parse(raw: &str, allow_non_443: bool) -> std::result::Result<Self, UpdateError> {
        let trimmed = raw.trim();
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| UpdateError::InvalidPolicy("invalid mirror URL".into()))?;
        if parsed.scheme() != "https" {
            return Err(UpdateError::InvalidPolicy(
                "mirror URL must use https://".into(),
            ));
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(UpdateError::InvalidPolicy(
                "mirror URL must not contain credentials, query, or fragment".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| UpdateError::InvalidPolicy("mirror URL missing host".into()))?
            .to_ascii_lowercase();
        let effective_port = parsed.port_or_known_default().unwrap_or(443);
        if !allow_non_443 && effective_port != 443 {
            return Err(UpdateError::InvalidPolicy(
                "built-in mirror must use port 443".into(),
            ));
        }
        if let Some(segments) = parsed.path_segments() {
            for seg in segments {
                if seg == ".." || seg == "." {
                    return Err(UpdateError::InvalidPolicy(
                        "mirror URL must not contain relative path segments".into(),
                    ));
                }
            }
        }
        let base_path = parsed.path().trim_end_matches('/').to_owned();
        let canonical_base_url = if effective_port == 443 {
            format!("https://{host}{base_path}")
        } else {
            format!("https://{host}:{effective_port}{base_path}")
        };
        Ok(Self {
            host,
            effective_port,
            base_path,
            canonical_base_url,
        })
    }

    pub fn feed_url(&self) -> String {
        format!("{}/release.json", self.canonical_base_url)
    }

    pub fn asset_url(&self, version: &str, file: &str) -> String {
        format!("{}/v{version}/{file}", self.canonical_base_url)
    }

    pub fn matches_url(&self, candidate: &url::Url) -> bool {
        if candidate.scheme() != "https"
            || !candidate.username().is_empty()
            || candidate.password().is_some()
            || candidate.query().is_some()
            || candidate.fragment().is_some()
        {
            return false;
        }
        let Some(host) = candidate.host_str() else {
            return false;
        };
        if !host.eq_ignore_ascii_case(&self.host) {
            return false;
        }
        if candidate.port_or_known_default() != Some(self.effective_port) {
            return false;
        }
        let path = candidate.path();
        if self.base_path.is_empty() {
            path.starts_with('/')
        } else {
            path == self.base_path
                || (path.starts_with(&self.base_path)
                    && path.as_bytes().get(self.base_path.len()) == Some(&b'/'))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceMode {
    Builtin,
    Custom,
}

/// Local updater source preferences saved in `<app_data>/updater-preferences.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePreferences {
    pub schema: u32,
    pub mode: SourceMode,
    pub source_id: String,
    pub custom_mirror_url: Option<String>,
}

impl Default for UpdatePreferences {
    fn default() -> Self {
        Self {
            schema: 1,
            mode: SourceMode::Builtin,
            source_id: "auto".into(),
            custom_mirror_url: None,
        }
    }
}

impl UpdatePreferences {
    pub fn validate(
        &self,
        config: &UpdateConfig,
    ) -> std::result::Result<UpdatePreferences, UpdateError> {
        if self.schema != 1 {
            return Err(UpdateError::InvalidPolicy(
                "unsupported updater preferences schema".into(),
            ));
        }
        let normalized_custom = match &self.custom_mirror_url {
            Some(raw) if !raw.trim().is_empty() => {
                Some(NormalizedOriginScope::parse(raw, true)?.canonical_base_url)
            }
            _ => None,
        };
        match self.mode {
            SourceMode::Builtin => {
                if self.source_id != "auto"
                    && !config.sources.iter().any(|s| s.id == self.source_id)
                {
                    return Err(UpdateError::InvalidPolicy(format!(
                        "unknown built-in update source: {}",
                        self.source_id
                    )));
                }
            }
            SourceMode::Custom => {
                if normalized_custom.is_none() {
                    return Err(UpdateError::InvalidPolicy(
                        "custom mirror mode requires a valid HTTPS mirror URL".into(),
                    ));
                }
            }
        }
        Ok(UpdatePreferences {
            schema: 1,
            mode: self.mode,
            source_id: self.source_id.clone(),
            custom_mirror_url: normalized_custom,
        })
    }
}

pub fn load_preferences(path: &Path, config: &UpdateConfig) -> UpdatePreferences {
    let Ok(bytes) = read_bounded_file(path, 64 * 1024) else {
        return UpdatePreferences {
            source_id: config.default_source.clone(),
            ..UpdatePreferences::default()
        };
    };
    serde_json::from_slice::<UpdatePreferences>(&bytes)
        .ok()
        .and_then(|prefs| prefs.validate(config).ok())
        .unwrap_or_else(|| UpdatePreferences {
            source_id: config.default_source.clone(),
            ..UpdatePreferences::default()
        })
}

pub fn save_preferences(
    path: &Path,
    prefs: &UpdatePreferences,
    config: &UpdateConfig,
) -> std::result::Result<UpdatePreferences, UpdateError> {
    let validated = prefs.validate(config)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    }
    crate::transaction::write_json(path, &validated)
        .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    Ok(validated)
}

/// Persisted anti-rollback high-water mark stored locally in `<app_data>/updater-state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateHighWaterMark {
    pub schema: u32,
    pub highest_release_seq: u64,
    pub highest_version: String,
}

impl UpdateHighWaterMark {
    pub fn load(path: &Path) -> Self {
        read_bounded_file(path, 16 * 1024)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
            .filter(|state| state.schema == 1)
            .unwrap_or(Self {
                schema: 1,
                highest_release_seq: 0,
                highest_version: String::new(),
            })
    }

    pub fn record(&mut self, path: &Path, release_seq: u64, version: &str) -> Result<()> {
        if release_seq <= self.highest_release_seq {
            return Ok(());
        }
        self.schema = 1;
        self.highest_release_seq = release_seq;
        self.highest_version = version.to_owned();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        crate::transaction::write_json(path, self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopKind {
    Feed,
    Asset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestPolicy {
    GithubReleases {
        feed_url: String,
        asset_prefix: String,
        redirect_hosts: Vec<String>,
    },
    BuiltinMirror {
        origin: NormalizedOriginScope,
    },
    CustomMirror {
        origin: NormalizedOriginScope,
    },
}

impl RequestPolicy {
    pub fn is_public_source(&self) -> bool {
        !matches!(self, Self::CustomMirror { .. })
    }

    pub fn validate_initial_url(
        &self,
        raw: &str,
        kind: HopKind,
    ) -> std::result::Result<url::Url, UpdateError> {
        let parsed = url::Url::parse(raw)
            .map_err(|_| UpdateError::InvalidPolicy("invalid HTTPS URL".into()))?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(UpdateError::InvalidPolicy(
                "update URL must use HTTPS without credentials or fragment".into(),
            ));
        }
        match self {
            Self::GithubReleases {
                feed_url,
                asset_prefix,
                ..
            } => {
                if parsed.port_or_known_default() != Some(443) || parsed.query().is_some() {
                    return Err(UpdateError::InvalidPolicy(
                        "initial GitHub update URL must use port 443 without query".into(),
                    ));
                }
                match kind {
                    HopKind::Feed => {
                        if parsed.as_str() != feed_url {
                            return Err(UpdateError::InvalidPolicy(
                                "feed URL does not match configured GitHub feed".into(),
                            ));
                        }
                    }
                    HopKind::Asset => {
                        if !parsed.as_str().starts_with(asset_prefix) {
                            return Err(UpdateError::InvalidPolicy(
                                "asset URL does not match configured GitHub assetPrefix".into(),
                            ));
                        }
                    }
                }
                Ok(parsed)
            }
            Self::BuiltinMirror { origin } | Self::CustomMirror { origin } => {
                if !origin.matches_url(&parsed) {
                    return Err(UpdateError::InvalidPolicy(
                        "URL falls outside authorized mirror origin/path scope".into(),
                    ));
                }
                Ok(parsed)
            }
        }
    }

    pub fn validate_redirect_hop(
        &self,
        current: &url::Url,
        location: &str,
        kind: HopKind,
        hop_index: usize,
    ) -> std::result::Result<url::Url, UpdateError> {
        if hop_index >= MAX_REDIRECTS {
            return Err(UpdateError::Network(
                "update server exceeded maximum redirect hops".into(),
            ));
        }
        let next = current
            .join(location.trim())
            .map_err(|_| UpdateError::InvalidPolicy("invalid redirect Location header".into()))?;
        if next.scheme() != "https"
            || !next.username().is_empty()
            || next.password().is_some()
            || next.fragment().is_some()
        {
            return Err(UpdateError::InvalidPolicy(
                "redirect target must remain HTTPS without credentials or fragment".into(),
            ));
        }
        match self {
            Self::GithubReleases {
                asset_prefix,
                redirect_hosts,
                ..
            } => {
                if next.port_or_known_default() != Some(443) {
                    return Err(UpdateError::InvalidPolicy(
                        "GitHub redirect target must use port 443".into(),
                    ));
                }
                let host = next
                    .host_str()
                    .ok_or_else(|| UpdateError::InvalidPolicy("redirect missing host".into()))?
                    .to_ascii_lowercase();
                if host == "github.com" {
                    if next.query().is_some() {
                        return Err(UpdateError::InvalidPolicy(
                            "unexpected query parameters on github.com redirect".into(),
                        ));
                    }
                    match kind {
                        HopKind::Feed => {
                            if !next.as_str().starts_with(asset_prefix) {
                                return Err(UpdateError::InvalidPolicy(
                                    "GitHub feed redirect escaped configured repository releases"
                                        .into(),
                                ));
                            }
                        }
                        HopKind::Asset => {
                            if !next.as_str().starts_with(asset_prefix) {
                                return Err(UpdateError::InvalidPolicy(
                                    "GitHub asset redirect escaped configured assetPrefix".into(),
                                ));
                            }
                        }
                    }
                    return Ok(next);
                }
                if redirect_hosts.iter().any(|h| h == &host) {
                    // Signed query parameters are permitted on the CDN delivery hop only.
                    return Ok(next);
                }
                Err(UpdateError::InvalidPolicy(format!(
                    "redirect host '{host}' is not in configured redirectHosts"
                )))
            }
            Self::BuiltinMirror { origin } | Self::CustomMirror { origin } => {
                if !origin.matches_url(&next) {
                    return Err(UpdateError::InvalidPolicy(
                        "mirror redirect escaped authorized origin, port, or base path".into(),
                    ));
                }
                Ok(next)
            }
        }
    }

    pub fn validate_resolved_ip(&self, ip: IpAddr) -> std::result::Result<(), UpdateError> {
        let disallowed = if self.is_public_source() {
            is_non_public_ip(ip)
        } else {
            ip.is_unspecified() || ip.is_multicast()
        };
        if disallowed {
            return Err(UpdateError::InvalidPolicy(
                "update connection target resolved to a disallowed IP range".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_host_ip(&self, url: &url::Url) -> std::result::Result<(), UpdateError> {
        match url.host() {
            Some(url::Host::Ipv4(v4)) => self.validate_resolved_ip(IpAddr::V4(v4))?,
            Some(url::Host::Ipv6(v6)) => self.validate_resolved_ip(IpAddr::V6(v6))?,
            Some(url::Host::Domain(domain)) => {
                if self.is_public_source() {
                    let port = url.port_or_known_default().unwrap_or(443);
                    if let Ok(addrs) = (domain, port).to_socket_addrs() {
                        for addr in addrs {
                            self.validate_resolved_ip(addr.ip())?;
                        }
                    }
                }
            }
            None => return Err(UpdateError::InvalidPolicy("URL host is missing".into())),
        }
        Ok(())
    }

    pub fn validate_initial_hop_and_ip(
        &self,
        raw: &str,
        kind: HopKind,
    ) -> std::result::Result<String, UpdateError> {
        let url = self.validate_initial_url(raw, kind)?;
        self.validate_host_ip(&url)?;
        Ok(url.into())
    }

    pub fn validate_redirect_hop_and_ip(
        &self,
        current_str: &str,
        location: &str,
        kind: HopKind,
        hop_index: usize,
    ) -> std::result::Result<String, UpdateError> {
        let current = url::Url::parse(current_str)
            .map_err(|_| UpdateError::InvalidPolicy("invalid current URL".into()))?;
        let next = self.validate_redirect_hop(&current, location, kind, hop_index)?;
        self.validate_host_ip(&next)?;
        Ok(next.into())
    }
}

/// Compare two verified releases by `(semver, release_seq)` for `auto` multi-source selection.
pub fn compare_release_freshness(
    left_version: &str,
    left_seq: u64,
    right_version: &str,
    right_seq: u64,
) -> std::cmp::Ordering {
    let left =
        semver::Version::parse(left_version).unwrap_or_else(|_| semver::Version::new(0, 0, 0));
    let right =
        semver::Version::parse(right_version).unwrap_or_else(|_| semver::Version::new(0, 0, 0));
    (left, left_seq).cmp(&(right, right_seq))
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || o[0] == 0
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
        || o[0] >= 240
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_v4(mapped);
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
        }
    }
}

/// Remove credentials, query strings, and fragments before writing URLs to diagnostics logs.
pub fn sanitize_url_for_log(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "<invalid-url>".into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSource {
    pub id: String,
    pub label: String,
    pub feed_url: String,
    pub policy: RequestPolicy,
    pub custom_mirror_origin: Option<String>,
}

impl ResolvedSource {
    pub fn asset_url(&self, release: &Release) -> std::result::Result<String, UpdateError> {
        match &self.policy {
            RequestPolicy::GithubReleases { .. } => {
                self.policy
                    .validate_initial_url(&release.url, HopKind::Asset)?;
                Ok(release.url.clone())
            }
            RequestPolicy::BuiltinMirror { origin } | RequestPolicy::CustomMirror { origin } => {
                let url = origin.asset_url(&release.version, &release.file);
                self.policy.validate_initial_url(&url, HopKind::Asset)?;
                Ok(url)
            }
        }
    }
}

pub fn resolve_sources(
    config: &UpdateConfig,
    prefs: &UpdatePreferences,
) -> std::result::Result<Vec<ResolvedSource>, UpdateError> {
    let prefs = prefs.validate(config)?;
    if prefs.mode == SourceMode::Custom {
        let raw = prefs
            .custom_mirror_url
            .as_deref()
            .ok_or_else(|| UpdateError::InvalidPolicy("custom mirror URL is required".into()))?;
        let origin = NormalizedOriginScope::parse(raw, true)?;
        return Ok(vec![ResolvedSource {
            id: "custom".into(),
            label: origin.canonical_base_url.clone(),
            feed_url: origin.feed_url(),
            custom_mirror_origin: Some(origin.canonical_base_url.clone()),
            policy: RequestPolicy::CustomMirror { origin },
        }]);
    }

    let selected: Vec<&UpdateSourceConfig> = if prefs.source_id == "auto" {
        config.sources.iter().collect()
    } else {
        config
            .sources
            .iter()
            .filter(|s| s.id == prefs.source_id)
            .collect()
    };
    if selected.is_empty() {
        return Err(UpdateError::InvalidPolicy(
            "no matching built-in update source".into(),
        ));
    }

    let mut out = Vec::with_capacity(selected.len());
    for source in selected {
        match source.kind {
            SourceKind::GithubReleases => {
                let feed_url = source.feed_url.clone().unwrap_or_default();
                let asset_prefix = source.asset_prefix.clone().unwrap_or_default();
                out.push(ResolvedSource {
                    id: source.id.clone(),
                    label: source.label.clone(),
                    feed_url: feed_url.clone(),
                    policy: RequestPolicy::GithubReleases {
                        feed_url,
                        asset_prefix,
                        redirect_hosts: source.redirect_hosts.clone(),
                    },
                    custom_mirror_origin: None,
                });
            }
            SourceKind::Mirror => {
                let base = source.base_url.as_deref().unwrap_or("");
                let origin = NormalizedOriginScope::parse(base, false)?;
                out.push(ResolvedSource {
                    id: source.id.clone(),
                    label: source.label.clone(),
                    feed_url: origin.feed_url(),
                    policy: RequestPolicy::BuiltinMirror { origin },
                    custom_mirror_origin: None,
                });
            }
        }
    }
    Ok(out)
}

/// Authenticated Schema v1 release entry for one platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub channel: String,
    pub release_seq: u64,
    pub version: String,
    pub published_at: String,
    pub expires_at: String,
    pub minimum_version: String,
    pub notes: String,
    pub release_url: String,
    pub target: String,
    pub format: String,
    pub runtime_protocol: u32,
    pub file: String,
    pub url: String,
    pub mirrors: Vec<String>,
    pub size: u64,
    pub sha256: String,
    pub os_signing: OsSigningLevel,
}

#[derive(Debug, Clone)]
pub struct AuthenticateOptions<'a> {
    pub current_version: &'a str,
    pub platform: &'a Platform,
    pub expected_channel: &'a str,
    pub now_unix: u64,
    pub min_release_seq: u64,
    pub custom_mirror_origin: Option<&'a str>,
}

impl<'a> AuthenticateOptions<'a> {
    pub fn stable(current_version: &'a str, platform: &'a Platform) -> Self {
        Self {
            current_version,
            platform,
            expected_channel: "stable",
            now_unix: current_unix_seconds(),
            min_release_seq: 0,
            custom_mirror_origin: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    schema: u32,
    key_id: String,
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManifestPayload {
    schema: u32,
    channel: String,
    release_seq: u64,
    version: String,
    published_at: String,
    expires_at: String,
    minimum_version: String,
    notes: String,
    release_url: String,
    platforms: BTreeMap<String, ArtifactPayload>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ArtifactPayload {
    target: String,
    format: String,
    runtime_protocol: u32,
    file: String,
    url: String,
    #[serde(default)]
    mirrors: Vec<String>,
    size: u64,
    sha256: String,
    os_signing: OsSigningLevel,
}

impl Release {
    /// Authenticate raw Schema v1 `release.json` bytes strictly matching envelope `keyId`
    /// before parsing any inner payload fields.
    pub fn authenticate(
        envelope_bytes: &[u8],
        config: &UpdateConfig,
        options: &AuthenticateOptions<'_>,
    ) -> std::result::Result<Option<Self>, UpdateError> {
        if envelope_bytes.is_empty() || envelope_bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(UpdateError::VerificationFailed(
                "update metadata size is out of bounds".into(),
            ));
        }
        let envelope: Envelope = serde_json::from_slice(envelope_bytes).map_err(|_| {
            UpdateError::SignatureRejected("malformed Schema v1 update envelope".into())
        })?;
        if envelope.schema != 1 {
            return Err(UpdateError::SignatureRejected(format!(
                "unsupported update envelope schema: {}",
                envelope.schema
            )));
        }
        // Strict `keyId` lookup: zero fallback scanning across other keys.
        let key_entry = config.find_key(&envelope.key_id).ok_or_else(|| {
            UpdateError::SignatureRejected(format!(
                "untrusted update signing keyId: {}",
                envelope.key_id
            ))
        })?;
        if !matches!(key_entry.status, KeyStatus::Active | KeyStatus::Retiring) {
            return Err(UpdateError::SignatureRejected(
                "update signing key is not active or retiring".into(),
            ));
        }
        let pub_bytes = STANDARD.decode(&key_entry.public_key).map_err(|_| {
            UpdateError::InvalidPolicy("invalid embedded public key encoding".into())
        })?;
        if pub_bytes.len() != 32 {
            return Err(UpdateError::InvalidPolicy(
                "invalid embedded Ed25519 key length".into(),
            ));
        }
        let payload_bytes = STANDARD.decode(&envelope.payload).map_err(|_| {
            UpdateError::SignatureRejected("invalid signed payload base64 encoding".into())
        })?;
        let signature_bytes = STANDARD.decode(&envelope.signature).map_err(|_| {
            UpdateError::SignatureRejected("invalid signature base64 encoding".into())
        })?;
        if signature_bytes.len() != 64
            || UnparsedPublicKey::new(&ED25519, pub_bytes)
                .verify(&payload_bytes, &signature_bytes)
                .is_err()
        {
            return Err(UpdateError::SignatureRejected(
                "update publisher Ed25519 signature rejected".into(),
            ));
        }

        // Parse inner payload ONLY after signature verification succeeds.
        let mut manifest: ManifestPayload =
            serde_json::from_slice(&payload_bytes).map_err(|_| {
                UpdateError::VerificationFailed(
                    "malformed Schema v1 update manifest payload".into(),
                )
            })?;
        if manifest.schema != 1 {
            return Err(UpdateError::VerificationFailed(format!(
                "unsupported manifest payload schema: {}",
                manifest.schema
            )));
        }
        if manifest.channel != options.expected_channel {
            return Err(UpdateError::VerificationFailed(format!(
                "unexpected update channel '{}', expected '{}'",
                manifest.channel, options.expected_channel
            )));
        }
        if manifest.release_seq == 0 {
            return Err(UpdateError::ExpiredOrReplay(
                "releaseSeq must be positive".into(),
            ));
        }
        if manifest.release_seq < options.min_release_seq {
            return Err(UpdateError::ExpiredOrReplay(
                "update manifest releaseSeq regressed (replay/rollback rejected)".into(),
            ));
        }
        let published_unix = parse_rfc3339_utc(&manifest.published_at).ok_or_else(|| {
            UpdateError::VerificationFailed("invalid publishedAt timestamp".into())
        })?;
        let expires_unix = parse_rfc3339_utc(&manifest.expires_at)
            .ok_or_else(|| UpdateError::VerificationFailed("invalid expiresAt timestamp".into()))?;
        if expires_unix <= published_unix {
            return Err(UpdateError::VerificationFailed(
                "expiresAt must be strictly later than publishedAt".into(),
            ));
        }
        if options.now_unix >= expires_unix {
            return Err(UpdateError::ExpiredOrReplay(
                "update manifest has expired".into(),
            ));
        }

        let current_ver = semver::Version::parse(options.current_version)
            .map_err(|_| UpdateError::InvalidPolicy("invalid current version".into()))?;
        let target_ver = semver::Version::parse(&manifest.version)
            .map_err(|_| UpdateError::VerificationFailed("invalid update version".into()))?;
        let min_ver = semver::Version::parse(&manifest.minimum_version)
            .map_err(|_| UpdateError::VerificationFailed("invalid minimumVersion".into()))?;
        if manifest.channel == "stable" && (!target_ver.pre.is_empty() || !min_ver.pre.is_empty()) {
            return Err(UpdateError::VerificationFailed(
                "stable channel manifest must not contain prerelease versions".into(),
            ));
        }
        if min_ver > target_ver {
            return Err(UpdateError::VerificationFailed(
                "minimumVersion exceeds manifest version".into(),
            ));
        }

        let Some(artifact) = manifest.platforms.remove(options.platform.key) else {
            return Ok(None);
        };
        let release = Self {
            channel: manifest.channel,
            release_seq: manifest.release_seq,
            version: manifest.version,
            published_at: manifest.published_at,
            expires_at: manifest.expires_at,
            minimum_version: manifest.minimum_version,
            notes: manifest.notes,
            release_url: manifest.release_url,
            target: artifact.target,
            format: artifact.format,
            runtime_protocol: artifact.runtime_protocol,
            file: artifact.file,
            url: artifact.url,
            mirrors: artifact.mirrors,
            size: artifact.size,
            sha256: artifact.sha256,
            os_signing: artifact.os_signing,
        };
        release.validate()?;
        if release.target != options.platform.target
            || release.format != options.platform.format
            || release.file != options.platform.file
        {
            return Err(UpdateError::VerificationFailed(
                "update artifact does not match this platform".into(),
            ));
        }
        if target_ver <= current_ver {
            return Ok(None);
        }
        if current_ver < min_ver {
            // Custom mirror mode NEVER directs the user back to GitHub.
            let manual_url = match options.custom_mirror_origin {
                Some(origin) => format!("{origin}/v{}/{}", release.version, release.file),
                None => release.release_url.clone(),
            };
            return Err(UpdateError::ManualUpgradeRequired {
                minimum_version: release.minimum_version,
                release_url: manual_url,
            });
        }
        Ok(Some(release))
    }

    pub fn validate(&self) -> std::result::Result<(), UpdateError> {
        let platform = [WINDOWS_X64, MACOS_ARM64, MACOS_ARM64_NO_EXTENSION]
            .into_iter()
            .find(|p| p.target == self.target && p.file == self.file)
            .ok_or_else(|| UpdateError::VerificationFailed("unsupported update target".into()))?;
        if self.runtime_protocol != 1 || self.format != platform.format {
            return Err(UpdateError::VerificationFailed(
                "update target, format, file, or protocol mismatch".into(),
            ));
        }
        let version = semver::Version::parse(&self.version)
            .map_err(|_| UpdateError::VerificationFailed("invalid update version".into()))?;
        let minimum = semver::Version::parse(&self.minimum_version)
            .map_err(|_| UpdateError::VerificationFailed("invalid minimumVersion".into()))?;
        if minimum > version
            || self.release_seq == 0
            || self.size == 0
            || self.size > MAX_PACKAGE_BYTES
            || self.notes.len() > MAX_NOTES_BYTES
            || !is_lower_sha256(&self.sha256)
        {
            return Err(UpdateError::VerificationFailed(
                "invalid update artifact metadata bounds".into(),
            ));
        }
        validate_github_release_asset_url(&self.url, platform.file)?;
        validate_builtin_https_url(&self.release_url, "releaseUrl")?;
        for mirror in &self.mirrors {
            let parsed = url::Url::parse(mirror)
                .map_err(|_| UpdateError::VerificationFailed("invalid mirror asset URL".into()))?;
            if parsed.scheme() != "https"
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(UpdateError::VerificationFailed(
                    "invalid mirror asset URL".into(),
                ));
            }
        }
        Ok(())
    }
}

fn validate_github_release_asset_url(
    raw: &str,
    expected_file: &str,
) -> std::result::Result<(), UpdateError> {
    let url = validate_builtin_https_url(raw, "artifact url")?;
    if url.host_str() != Some("github.com") {
        return Err(UpdateError::VerificationFailed(
            "canonical artifact url must point to github.com".into(),
        ));
    }
    let parts: Vec<_> = url
        .path_segments()
        .ok_or_else(|| UpdateError::VerificationFailed("invalid artifact url path".into()))?
        .collect();
    if parts.len() != 6 || parts[2..4] != ["releases", "download"] || parts[5] != expected_file {
        return Err(UpdateError::VerificationFailed(
            "canonical artifact url is not a complete GitHub release asset".into(),
        ));
    }
    Ok(())
}

/// Read up to `max_bytes`, failing if the file exceeds `max_bytes` (strict `limit + 1` bound).
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    crate::inspect_directory(path)?;
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(reject("file exceeds maximum permitted size"));
    }
    Ok(bytes)
}

pub fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Strict RFC3339 UTC timestamp parser (`YYYY-MM-DDTHH:MM:SSZ`) -> Unix seconds.
pub fn parse_rfc3339_utc(input: &str) -> Option<u64> {
    let b = input.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let year: i64 = input[0..4].parse().ok()?;
    let month: u32 = input[5..7].parse().ok()?;
    let day: u32 = input[8..10].parse().ok()?;
    let hour: u32 = input[11..13].parse().ok()?;
    let minute: u32 = input[14..16].parse().ok()?;
    let second: u32 = input[17..19].parse().ok()?;
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    // Howard Hinnant's days-from-civil algorithm (exact for all proleptic Gregorian dates >= 1970).
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + (hour as u64) * 3_600 + (minute as u64) * 60 + (second as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn embedded_repo_update_config_validates() {
        let cfg = embedded_config().expect("embedded release/update.json must be valid");
        assert_eq!(cfg.schema, 1);
        assert_eq!(embedded_config_digest().len(), 64);
    }

    #[test]
    fn neutral_empty_template_validates_but_keys_without_sources_are_rejected() {
        let empty = UpdateConfig {
            schema: 1,
            default_source: "auto".into(),
            sources: vec![],
            public_keys: vec![],
            windows_publishers: vec![],
        };
        empty.validate().unwrap();
        assert!(!empty.is_configured());

        let half_configured = UpdateConfig {
            public_keys: vec![UpdatePublicKey {
                id: "2026-v1".into(),
                algorithm: "ed25519".into(),
                status: KeyStatus::Active,
                public_key: STANDARD.encode([7u8; 32]),
            }],
            ..empty
        };
        assert!(half_configured.validate().is_err());
    }

    #[test]
    fn rfc3339_utc_parser_handles_epoch_leap_days_and_rejects_invalid() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc("2026-12-08T12:00:00Z"),
            Some(1_796_731_200)
        );
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T23:59:59Z"),
            Some(1_709_251_199)
        );
        assert_eq!(parse_rfc3339_utc("2025-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_utc("2026-12-08T12:00:00+08:00"), None);
    }

    #[test]
    fn shared_schema_v1_cross_language_test_vectors() {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct VectorFile {
            now_utc: String,
            update_config: UpdateConfig,
            cases: Vec<VectorCase>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct VectorCase {
            name: String,
            expect_valid: bool,
            min_release_seq: u64,
            envelope: String,
        }
        let vectors_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../release/test-vectors/update-v1/vectors.json");
        let raw = std::fs::read_to_string(&vectors_path).expect("read shared test vectors");
        let vectors: VectorFile = serde_json::from_str(&raw).expect("parse shared test vectors");
        vectors.update_config.validate().unwrap();
        let now_unix = parse_rfc3339_utc(&vectors.now_utc).unwrap();

        assert!(vectors.cases.len() >= 10);
        for tc in vectors.cases {
            let opts = AuthenticateOptions {
                current_version: "1.0.0",
                platform: &WINDOWS_X64,
                expected_channel: "stable",
                now_unix,
                min_release_seq: tc.min_release_seq,
                custom_mirror_origin: None,
            };
            let outcome =
                Release::authenticate(tc.envelope.as_bytes(), &vectors.update_config, &opts);
            if tc.expect_valid {
                let release = outcome
                    .unwrap_or_else(|e| panic!("vector '{}' failed unexpectedly: {e}", tc.name))
                    .expect("expected newer release");
                assert_eq!(release.version, "1.2.0", "{}", tc.name);
                assert_eq!(release.release_seq, 100, "{}", tc.name);
                assert!(release.notes.contains("签名棘轮"), "{}", tc.name);
            } else {
                assert!(
                    outcome.is_err(),
                    "vector '{}' unexpectedly succeeded",
                    tc.name
                );
            }
        }
    }

    #[test]
    fn manual_upgrade_required_never_falls_back_to_github_in_custom_mirror_mode() {
        let vectors_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../release/test-vectors/update-v1/vectors.json");
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&vectors_path).unwrap()).unwrap();
        let cfg: UpdateConfig = serde_json::from_value(raw["updateConfig"].clone()).unwrap();
        let envelope = raw["cases"][0]["envelope"].as_str().unwrap();
        let now_unix = parse_rfc3339_utc(raw["nowUtc"].as_str().unwrap()).unwrap();

        let opts = AuthenticateOptions {
            current_version: "0.9.0",
            platform: &WINDOWS_X64,
            expected_channel: "stable",
            now_unix,
            min_release_seq: 0,
            custom_mirror_origin: Some("https://mirror.corp.local:8443/cage"),
        };
        let err = Release::authenticate(envelope.as_bytes(), &cfg, &opts).unwrap_err();
        match err {
            UpdateError::ManualUpgradeRequired {
                minimum_version,
                release_url,
            } => {
                assert_eq!(minimum_version, "1.0.0");
                assert_eq!(
                    release_url,
                    "https://mirror.corp.local:8443/cage/v1.2.0/cage-windows-x86_64-setup.exe"
                );
            }
            other => panic!("expected ManualUpgradeRequired, got {other:?}"),
        }
    }

    #[test]
    fn per_hop_redirect_and_ssrf_policy_enforces_source_boundaries() {
        let gh = RequestPolicy::GithubReleases {
            feed_url: "https://github.com/example/cage/releases/latest/download/release.json"
                .into(),
            asset_prefix: "https://github.com/example/cage/releases/download/".into(),
            redirect_hosts: vec!["objects.githubusercontent.com".into()],
        };
        let feed = gh
            .validate_initial_url(
                "https://github.com/example/cage/releases/latest/download/release.json",
                HopKind::Feed,
            )
            .unwrap();
        let hop1 = gh
            .validate_redirect_hop(
                &feed,
                "https://github.com/example/cage/releases/download/v1.2.0/release.json",
                HopKind::Feed,
                0,
            )
            .unwrap();
        assert!(
            gh.validate_redirect_hop(
                &hop1,
                "https://objects.githubusercontent.com/github-production-release-asset/1?X-Amz-Signature=abc",
                HopKind::Feed,
                1,
            )
            .is_ok()
        );
        // Must reject downgrade to HTTP, arbitrary host, or exceeding max hops.
        assert!(
            gh.validate_redirect_hop(
                &hop1,
                "http://objects.githubusercontent.com/1",
                HopKind::Feed,
                1
            )
            .is_err()
        );
        assert!(
            gh.validate_redirect_hop(&hop1, "https://evil.example/release.json", HopKind::Feed, 1)
                .is_err()
        );
        assert!(
            gh.validate_redirect_hop(
                &hop1,
                "https://objects.githubusercontent.com/1",
                HopKind::Feed,
                MAX_REDIRECTS
            )
            .is_err()
        );

        // Public sources reject private/loopback/metadata IPs; custom mirror allows enterprise IP.
        for blocked in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:169.254.169.254",
        ] {
            assert!(
                gh.validate_resolved_ip(blocked.parse().unwrap()).is_err(),
                "{blocked}"
            );
        }
        assert!(
            gh.validate_resolved_ip("140.82.121.4".parse().unwrap())
                .is_ok()
        );

        let custom = RequestPolicy::CustomMirror {
            origin: NormalizedOriginScope::parse("https://mirror.corp.local:8443/cage/", true)
                .unwrap(),
        };
        assert!(
            custom
                .validate_resolved_ip("10.0.0.5".parse().unwrap())
                .is_ok()
        );
        let init = custom
            .validate_initial_url(
                "https://mirror.corp.local:8443/cage/release.json",
                HopKind::Feed,
            )
            .unwrap();
        assert!(
            custom
                .validate_redirect_hop(
                    &init,
                    "https://mirror.corp.local:8443/cage/v1.2.0/release.json",
                    HopKind::Feed,
                    0
                )
                .is_ok()
        );
        // Must reject port change, path escape, or query parameters on custom mirror.
        assert!(
            custom
                .validate_redirect_hop(
                    &init,
                    "https://mirror.corp.local/cage/release.json",
                    HopKind::Feed,
                    0
                )
                .is_err()
        );
        assert!(
            custom
                .validate_redirect_hop(
                    &init,
                    "https://mirror.corp.local:8443/other/release.json",
                    HopKind::Feed,
                    0
                )
                .is_err()
        );
        assert!(
            custom
                .validate_redirect_hop(
                    &init,
                    "https://mirror.corp.local:8443/cage/release.json?token=1",
                    HopKind::Feed,
                    0
                )
                .is_err()
        );
    }

    #[test]
    fn sanitize_url_strips_query_fragment_and_userinfo() {
        assert_eq!(
            sanitize_url_for_log(
                "https://user:pass@mirror.example:8443/cage/file.exe?sig=secret#frag"
            ),
            "https://mirror.example:8443/cage/file.exe"
        );
    }
}
