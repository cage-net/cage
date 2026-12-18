use crate::{ProxyConfig, ProxyNode, RuleSet};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderFormat {
    #[default]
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

impl ProviderFormat {
    pub fn geo_file(self) -> Option<geo::DataFile> {
        match self {
            Self::GeoipMmdb => Some(geo::DataFile::Ip),
            Self::GeositeDat => Some(geo::DataFile::Site),
            Self::AsnMmdb => Some(geo::DataFile::Asn),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ProviderUpdate {
    Direct {},
    Outbound { outbound: String },
    DirectFirst { outbound: String },
}

impl Default for ProviderUpdate {
    fn default() -> Self {
        Self::Direct {}
    }
}

impl ProviderUpdate {
    pub fn outbound(&self) -> Option<&str> {
        match self {
            Self::Direct {} => None,
            Self::Outbound { outbound } | Self::DirectFirst { outbound } => Some(outbound),
        }
    }
    pub(super) fn validate(&self) -> Result<(), String> {
        if let Some(name) = self.outbound()
            && (name.trim().is_empty()
                || name.trim() != name
                || ["DIRECT", "REJECT", "PASS"]
                    .iter()
                    .any(|value| name.eq_ignore_ascii_case(value)))
        {
            return Err("Provider update requires a valid proxy, endpoint, or proxy group".into());
        }
        Ok(())
    }
    pub(super) fn resolve(
        &mut self,
        resolve: &impl Fn(&str) -> Result<String, String>,
    ) -> Result<(), String> {
        self.validate()?;
        match self {
            Self::Direct {} => {}
            Self::Outbound { outbound } | Self::DirectFirst { outbound } => {
                *outbound = resolve(outbound)?
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub format: ProviderFormat,
    #[serde(default, rename = "update", skip_serializing_if = "Option::is_none")]
    pub provider_update: Option<ProviderUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_credential_id: Option<String>,
    #[serde(default = "default_interval")]
    pub update_interval_hours: u64,
}
fn default_interval() -> u64 {
    24
}

impl Provider {
    pub fn validate(&self) -> Result<(), String> {
        if self.oauth_credential_id.as_ref().is_some_and(|id| {
            id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
                || self.authorization.is_some()
        }) {
            return Err("Invalid provider authorization reference".into());
        }
        if let Some(update) = &self.provider_update {
            update.validate()?;
        }
        let valid = self.id.len() <= 32
            && self
                .id
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
            && self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
        if !valid || ["local", "all", "direct", "reject", "pass"].contains(&self.id.as_str()) {
            return Err(
                "Provider ID must start with a lowercase letter, contain only lowercase letters, digits, underscores, or hyphens, and not use a reserved name"
                    .into(),
            );
        }
        if self.name.trim().is_empty() {
            return Err("Provider name is required".into());
        }
        if self.update_interval_hours > 8760 {
            return Err("Update interval cannot exceed 8760 hours; use 0 for manual updates only".into());
        }
        for (name, value) in [
            ("User-Agent", &self.user_agent),
            ("Authorization", &self.authorization),
        ] {
            if let Some(value) = value {
                if value.len() > 8192 || http::HeaderValue::from_str(value).is_err() {
                    return Err(format!("Invalid {name} header"));
                }
            }
        }
        let url: http::Uri = self.url.parse().map_err(|_| "Invalid provider URL")?;
        if !matches!(url.scheme_str(), Some("https" | "http"))
            || url.host().is_none()
            || self.url.contains('#')
            || url.authority().is_some_and(|a| a.as_str().contains('@'))
        {
            return Err("Please enter a valid HTTP or HTTPS provider URL".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resources {
    #[serde(default)]
    pub proxies: Vec<ProxyNode>,
    #[serde(default)]
    pub rule_sets: Vec<RuleSet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<crate::ScriptDefinition>,
}

pub(crate) fn validate_update(config: &ProxyConfig) -> Result<(), String> {
    if let Some(update) = &config.provider_update {
        update.validate()?;
        if let Some(name) = update.outbound()
            && !config
                .outbound_names()
                .any(|candidate| candidate.eq_ignore_ascii_case(name))
            && !config
                .proxy_groups
                .iter()
                .any(|group| group.name.eq_ignore_ascii_case(name))
        {
            return Err(format!("Provider update outbound does not exist: {name}"));
        }
    }
    Ok(())
}
