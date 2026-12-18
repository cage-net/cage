//! ACME automatic certificate configuration schema and static validation.
use config_model::DnsProviderConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Whether this build includes ACME automatic certificate support.
pub const ACME_SUPPORTED: bool = cfg!(feature = "acme");

/// Global default ACME settings; individual TLS inbounds may override fields or add hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AcmeConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub accounts: BTreeMap<String, AcmeAccount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_account_ref: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dns_providers: BTreeMap<String, DnsProviderConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dns_zones: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab: Option<AcmeEab>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_challenge",
        skip_serializing_if = "Option::is_none"
    )]
    pub challenge: Option<AcmeChallenge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_before_days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeAccount {
    pub directory: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eab: Option<AcmeEab>,
}

/// External Account Binding (required by CAs such as ZeroSSL and Google Trust Services).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcmeEab {
    pub kid: String,
    #[serde(rename = "hmacKey")]
    pub hmac_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Http01Mode {
    #[default]
    OnDemand,
    Persistent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AcmeChallenge {
    #[serde(rename = "http-01")]
    Http01 {
        #[serde(
            default,
            with = "super::listen_addresses",
            skip_serializing_if = "Vec::is_empty"
        )]
        listen: Vec<SocketAddr>,
        #[serde(default)]
        mode: Http01Mode,
        #[serde(default, rename = "redirectToHttps")]
        redirect_to_https: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        webroot: Option<String>,
    },
    #[serde(rename = "dns-01")]
    Dns01 {
        #[serde(
            default,
            rename = "providerRef",
            skip_serializing_if = "Option::is_none"
        )]
        provider_ref: Option<String>,
    },
    #[serde(rename = "dns-persist-01")]
    DnsPersist01 {},
    /// Reserved: TLS-ALPN-01 support planned for a future release.
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01 {},
}

fn deserialize_challenge<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<AcmeChallenge>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        Short(String),
        Object(AcmeChallenge),
    }
    match Option::<Input>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Input::Object(challenge)) => Ok(Some(challenge)),
        Some(Input::Short(kind)) => match kind.as_str() {
            "http-01" => Ok(Some(AcmeChallenge::default())),
            "dns-01" => Ok(Some(AcmeChallenge::Dns01 { provider_ref: None })),
            "dns-persist-01" => Ok(Some(AcmeChallenge::DnsPersist01 {})),
            _ => Err(serde::de::Error::unknown_variant(
                &kind,
                &["http-01", "dns-01", "dns-persist-01"],
            )),
        },
    }
}

impl Default for AcmeChallenge {
    fn default() -> Self {
        Self::Http01 {
            listen: Vec::new(),
            mode: Http01Mode::OnDemand,
            redirect_to_https: false,
            webroot: None,
        }
    }
}

/// ACME certificate settings attached under inbound `tls.acme`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct InboundAcme {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_ref: Option<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab: Option<AcmeEab>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_challenge",
        skip_serializing_if = "Option::is_none"
    )]
    pub challenge: Option<AcmeChallenge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_before_days: Option<u32>,
}

/// Effective HTTP-01 settings after merging global defaults with inbound overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveHttp01 {
    pub listen: Vec<SocketAddr>,
    pub mode: Http01Mode,
    pub redirect_to_https: bool,
    pub webroot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectiveChallenge {
    Http01(EffectiveHttp01),
    Dns01 { provider_ref: Option<String> },
    DnsPersist01,
}

/// Effective ACME configuration for an inbound after merging global defaults, ready for server manager setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveAcme {
    pub account_ref: Option<String>,
    pub directory: String,
    pub email: Option<String>,
    pub eab: Option<AcmeEab>,
    pub profile: Option<String>,
    pub hosts: Vec<String>,
    pub challenge: EffectiveChallenge,
    pub storage: Option<String>,
    pub renew_before_days: Option<u32>,
}

pub fn default_http01_listen() -> Vec<SocketAddr> {
    vec![
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 80),
    ]
}

/// Merge global `acme` with inbound `tls.acme` and perform full validation.
pub fn resolve_inbound_acme(
    inbound_name: &str,
    inbound: &InboundAcme,
    global: Option<&AcmeConfig>,
) -> Result<EffectiveAcme, String> {
    let inline_account =
        inbound.directory.is_some() || inbound.email.is_some() || inbound.eab.is_some();
    if inline_account && inbound.account_ref.is_some() {
        return Err(format!(
            "'{inbound_name}': ACME accountRef and inline account parameters are mutually exclusive"
        ));
    }
    let account_ref = inbound.account_ref.as_ref().or_else(|| {
        let global = global.filter(|_| !inline_account)?;
        global.default_account_ref.as_ref().or_else(|| {
            if global.accounts.len() == 1 {
                global.accounts.keys().next()
            } else {
                None
            }
        })
    });
    let account = match account_ref {
        Some(name) => Some(
            global
                .and_then(|config| config.accounts.get(name))
                .ok_or_else(|| {
                    format!("'{inbound_name}' references unknown ACME account '{name}'")
                })?,
        ),
        None if !inline_account && global.is_some_and(|config| config.accounts.len() > 1) => {
            return Err(format!(
                "'{inbound_name}' must specify ACME accountRef or configure a default account"
            ));
        }
        None => None,
    };
    let directory_raw = inbound
        .directory
        .as_deref()
        .or_else(|| account.map(|account| account.directory.as_str()))
        .or_else(|| global.and_then(|g| g.directory.as_deref()))
        .unwrap_or("letsencrypt");
    let directory = directory_raw.trim().to_owned();
    validate_directory(&directory)
        .map_err(|msg| format!("Inbound '{inbound_name}' has invalid ACME directory: {msg}"))?;

    let email = match account {
        Some(account) => account.email.as_deref(),
        None => inbound
            .email
            .as_deref()
            .or_else(|| global.and_then(|g| g.email.as_deref())),
    }
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_owned);
    if let Some(ref addr) = email
        && !is_valid_email(addr)
    {
        return Err(format!(
            "Inbound '{inbound_name}' has invalid ACME email: '{addr}'"
        ));
    }

    let eab = match account {
        Some(account) => account.eab.clone(),
        None => inbound.eab.clone().or_else(|| {
            let global = global?;
            let default_directory = global.directory.as_deref().unwrap_or("letsencrypt").trim();
            global
                .eab
                .clone()
                .filter(|_| directory == default_directory)
        }),
    };
    if let Some(ref creds) = eab {
        validate_eab(creds)
            .map_err(|msg| format!("Inbound '{inbound_name}' has invalid ACME EAB: {msg}"))?;
    }

    let profile = inbound
        .profile
        .as_deref()
        .or_else(|| global.and_then(|g| g.profile.as_deref()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let challenge = inbound
        .challenge
        .clone()
        .or_else(|| global.and_then(|g| g.challenge.clone()))
        .unwrap_or_else(|| {
            if inbound
                .hosts
                .iter()
                .any(|host| host.trim().starts_with("*."))
            {
                AcmeChallenge::Dns01 { provider_ref: None }
            } else {
                AcmeChallenge::default()
            }
        });

    let (challenge, allow_wildcard, allow_ip) = match challenge {
        AcmeChallenge::Http01 {
            listen,
            mode,
            redirect_to_https,
            webroot,
        } => {
            let webroot = webroot
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if webroot.is_some()
                && (redirect_to_https || !listen.is_empty() || mode == Http01Mode::Persistent)
            {
                return Err(format!(
                    "Inbound '{inbound_name}' HTTP-01 webroot mode cannot be combined with listen, persistent, or redirectToHttps"
                ));
            }
            if redirect_to_https && mode != Http01Mode::Persistent {
                return Err(format!(
                    "Inbound '{inbound_name}' requires HTTP-01 mode 'persistent' when redirectToHttps is enabled"
                ));
            }
            let parsed_listen = if webroot.is_some() {
                Vec::new()
            } else if listen.is_empty() {
                default_http01_listen()
            } else {
                let mut addrs = Vec::with_capacity(listen.len());
                for addr in listen {
                    if !addrs.contains(&addr) {
                        addrs.push(addr);
                    }
                }
                addrs
            };
            (
                EffectiveChallenge::Http01(EffectiveHttp01 {
                    listen: parsed_listen,
                    mode,
                    redirect_to_https,
                    webroot,
                }),
                false,
                true,
            )
        }
        AcmeChallenge::Dns01 { provider_ref } => {
            let global = global
                .filter(|config| !config.dns_providers.is_empty())
                .ok_or_else(|| {
                    format!("'{inbound_name}' requires a DNS provider when using DNS-01")
                })?;
            if let Some(name) = &provider_ref {
                if !global.dns_providers.contains_key(name) {
                    return Err(format!(
                        "'{inbound_name}' references unknown DNS provider '{name}'"
                    ));
                }
            } else if global.dns_providers.len() > 1 && global.dns_zones.is_empty() {
                return Err(format!(
                    "'{inbound_name}' requires providerRef or dnsZones when using DNS-01"
                ));
            }
            (EffectiveChallenge::Dns01 { provider_ref }, true, false)
        }
        AcmeChallenge::DnsPersist01 {} => {
            if account_ref.is_none() {
                return Err(format!(
                    "'{inbound_name}' requires a named ACME account when using DNS-PERSIST-01"
                ));
            }
            (EffectiveChallenge::DnsPersist01, true, false)
        }
        AcmeChallenge::TlsAlpn01 {} => {
            return Err(format!(
                "Inbound '{inbound_name}' configured tls-alpn-01, which is not yet supported; use http-01 instead"
            ));
        }
    };

    if inbound.hosts.is_empty() {
        return Err(format!(
            "Inbound '{inbound_name}' ACME hosts cannot be empty"
        ));
    }
    let mut normalized_hosts = BTreeSet::new();
    for raw in &inbound.hosts {
        let parsed = normalize_host(inbound_name, raw, allow_wildcard, allow_ip)?;
        normalized_hosts.insert(parsed);
    }

    let storage = global
        .and_then(|g| g.storage.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let renew_before_days = inbound
        .renew_before_days
        .or_else(|| global.and_then(|g| g.renew_before_days));

    Ok(EffectiveAcme {
        account_ref: account_ref.cloned(),
        directory,
        email,
        eab,
        profile,
        hosts: normalized_hosts.into_iter().collect(),
        challenge,
        storage,
        renew_before_days,
    })
}

/// Validate the standalone top-level `acme` block on its own (even if some fields are overridden per inbound).
pub fn validate_global_acme(acme: &AcmeConfig) -> Result<(), String> {
    if let Some(dir) = &acme.directory {
        validate_directory(dir.trim())
            .map_err(|msg| format!("Invalid global ACME directory: {msg}"))?;
    }
    if let Some(email) = acme
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !is_valid_email(email)
    {
        return Err(format!("Invalid global ACME email: '{email}'"));
    }
    if let Some(creds) = &acme.eab {
        validate_eab(creds).map_err(|msg| format!("Invalid global ACME EAB: {msg}"))?;
    }
    if let Some(name) = &acme.default_account_ref
        && !acme.accounts.contains_key(name)
    {
        return Err(format!("Default ACME account does not exist: {name}"));
    }
    for (name, account) in &acme.accounts {
        if let Some(error) = super::label_error(name, "ACME account name") {
            return Err(error);
        }
        validate_directory(account.directory.trim())
            .map_err(|error| format!("ACME account '{name}' has invalid directory: {error}"))?;
        if let Some(email) = account.email.as_deref().map(str::trim)
            && !is_valid_email(email)
        {
            return Err(format!("ACME account '{name}' has an invalid email"));
        }
        if let Some(creds) = &account.eab {
            validate_eab(creds)
                .map_err(|error| format!("ACME account '{name}' has invalid EAB: {error}"))?;
        }
    }
    for (name, provider) in &acme.dns_providers {
        if let Some(error) = super::label_error(name, "DNS provider name") {
            return Err(error);
        }
        if provider.api_token_file.as_os_str().is_empty() {
            return Err(format!("DNS provider '{name}' requires an API token file"));
        }
    }
    let mut zones = BTreeSet::new();
    for (zone, provider) in &acme.dns_zones {
        let normalized = normalize_host("ACME DNS zone", zone, false, false)?;
        if !zones.insert(normalized) {
            return Err(format!("Duplicate ACME DNS zone: {zone}"));
        }
        if !acme.dns_providers.contains_key(provider) {
            return Err(format!(
                "ACME DNS zone '{zone}' references unknown provider '{provider}'"
            ));
        }
    }
    if let Some(challenge) = &acme.challenge {
        match challenge {
            AcmeChallenge::Http01 {
                listen,
                mode,
                redirect_to_https,
                webroot,
            } => {
                let has_webroot = webroot.as_deref().is_some_and(|w| !w.trim().is_empty());
                if has_webroot
                    && (*redirect_to_https || !listen.is_empty() || *mode == Http01Mode::Persistent)
                {
                    return Err(
                        "Global HTTP-01 webroot mode cannot be combined with listen, persistent, or redirectToHttps"
                            .into(),
                    );
                }
                if *redirect_to_https && *mode != Http01Mode::Persistent {
                    return Err(
                        "Global HTTP-01 requires mode 'persistent' when redirectToHttps is enabled"
                            .into(),
                    );
                }
            }
            AcmeChallenge::Dns01 { provider_ref } => {
                if let Some(name) = provider_ref
                    && !acme.dns_providers.contains_key(name)
                {
                    return Err(format!(
                        "Global ACME references unknown DNS provider '{name}'"
                    ));
                }
            }
            AcmeChallenge::DnsPersist01 {} => {}
            AcmeChallenge::TlsAlpn01 {} => {
                return Err(
                    "Global ACME tls-alpn-01 challenge is not yet supported; use http-01 instead"
                        .into(),
                );
            }
        }
    }
    Ok(())
}

/// Verify that merged HTTP-01 listener configs across inbounds have no mode/redirect conflicts on the same port and do not collide with service inbound ports.
pub fn validate_http01_conflicts(
    items: &[(&str, &EffectiveHttp01)],
    inbound_listeners: &[(&str, &[SocketAddr])],
) -> Result<(), String> {
    let mut active_servers: Vec<(&str, &EffectiveHttp01)> = Vec::new();
    for &(name, http) in items {
        if http.webroot.is_some() {
            continue;
        }
        for &(other_name, other_http) in &active_servers {
            if addresses_overlap(&http.listen, &other_http.listen) {
                let mut left_listen = http.listen.clone();
                let mut right_listen = other_http.listen.clone();
                left_listen.sort();
                right_listen.sort();
                if left_listen != right_listen
                    || http.mode != other_http.mode
                    || http.redirect_to_https != other_http.redirect_to_https
                {
                    return Err(format!(
                        "Inbounds '{name}' and '{other_name}' have overlapping ACME HTTP-01 listen ports with mismatched listen/mode/redirectToHttps settings"
                    ));
                }
            }
        }
        for &(inbound_name, addrs) in inbound_listeners {
            if addresses_overlap(&http.listen, addrs) {
                return Err(format!(
                    "Inbound '{name}' ACME HTTP-01 listen address conflicts with inbound '{inbound_name}'"
                ));
            }
        }
        active_servers.push((name, http));
    }
    Ok(())
}

pub(super) fn addresses_overlap(a: &[SocketAddr], b: &[SocketAddr]) -> bool {
    for left in a {
        for right in b {
            if left.port() != right.port() || left.port() == 0 {
                continue;
            }
            match (left.ip(), right.ip()) {
                (IpAddr::V4(l), IpAddr::V4(r)) => {
                    if l == r || l.is_unspecified() || r.is_unspecified() {
                        return true;
                    }
                }
                (IpAddr::V6(l), IpAddr::V6(r)) => {
                    if l == r || l.is_unspecified() || r.is_unspecified() {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

fn validate_directory(dir: &str) -> Result<(), String> {
    match dir {
        "letsencrypt" | "letsencrypt-staging" | "zerossl" | "google" => Ok(()),
        url if url.starts_with("https://") => {
            let rest = &url["https://".len()..];
            let authority = rest.split('/').next().unwrap_or("");
            if authority.is_empty()
                || authority.contains('@')
                || url
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err("Invalid HTTPS URL format".into());
            }
            Ok(())
        }
        "" => Err("cannot be empty".into()),
        _ => Err(
            "only letsencrypt, letsencrypt-staging, zerossl, google, or an https:// URL is supported"
                .into(),
        ),
    }
}

fn validate_eab(eab: &AcmeEab) -> Result<(), String> {
    if eab.kid.trim().is_empty() {
        return Err("kid cannot be empty".into());
    }
    let key = eab.hmac_key.trim();
    if key.is_empty() {
        return Err("hmacKey cannot be empty".into());
    }
    let valid_chars = key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='));
    if !valid_chars || key.len() < 4 {
        return Err("hmacKey is not a valid Base64/Base64URL string".into());
    }
    Ok(())
}

fn is_valid_email(email: &str) -> bool {
    if email
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && domain.contains('.')
}

fn normalize_host(
    inbound_name: &str,
    raw: &str,
    allow_wildcard: bool,
    allow_ip: bool,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "Inbound '{inbound_name}' ACME hosts contains an empty entry"
        ));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .filter(|inner| inner.parse::<IpAddr>().is_ok())
        .unwrap_or(trimmed);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if !allow_ip {
            return Err(format!(
                "Inbound '{inbound_name}' configured IP host '{ip}', but this challenge type only supports domains"
            ));
        }
        if !is_public_ip(ip) {
            return Err(format!(
                "Inbound '{inbound_name}' IP certificates only support public IPv4/IPv6 addresses; '{ip}' is not allowed"
            ));
        }
        return Ok(ip.to_string());
    }

    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.starts_with("*.") && !allow_wildcard {
        return Err(format!(
            "Inbound '{inbound_name}' HTTP-01 challenge does not support wildcard domain '{normalized}'; use DNS-01 for wildcard certificates"
        ));
    }
    validate_dns_name(inbound_name, &normalized)?;
    Ok(normalized)
}

fn validate_dns_name(inbound_name: &str, domain: &str) -> Result<(), String> {
    if domain.len() > 253 || domain.contains([':', '/', '\\', '@', ' ']) {
        return Err(format!(
            "Inbound '{inbound_name}' has invalid ACME domain format: '{domain}'"
        ));
    }
    let body = domain.strip_prefix("*.").unwrap_or(domain);
    if body.contains('*') || !body.contains('.') {
        return Err(format!(
            "Inbound '{inbound_name}' ACME domain '{domain}' must be a valid FQDN"
        ));
    }
    for label in body.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "Inbound '{inbound_name}' has invalid ACME domain format: '{domain}'"
            ));
        }
    }
    Ok(())
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
            {
                return false;
            }
            let o = v4.octets();
            o[0] != 0 && !(o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let s = v6.segments();
            if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xfe00) == 0xfc00 {
                return false;
            }
            !(s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProxyConfig;

    fn base_vless_config(tls_json: serde_json::Value) -> ProxyConfig {
        crate::fixtures::parse(serde_json::json!({
            "inbounds": [{
                "name": "vless-in",
                "type": "vless",
                "listen": ["0.0.0.0:443"],
                "users": [{ "uuid": "11111111-1111-4111-8111-111111111111" }],
                "tls": tls_json
            }]
        }))
        .unwrap()
    }

    #[test]
    fn http01_listen_accepts_single_or_multiple_addresses() {
        use serde_json::json;
        for (input, expected) in [
            (json!("127.0.0.1:8080"), vec!["127.0.0.1:8080"]),
            (
                json!(["127.0.0.1:8080", "[::1]:8080"]),
                vec!["127.0.0.1:8080", "[::1]:8080"],
            ),
        ] {
            let config = base_vless_config(
                json!({"cert":{"type":"acme","hosts":["example.test"],"challenge":{"type":"http-01","mode":{"type":"on-demand","listen":input}}}}),
            );
            let order = config.inbounds[0]
                .tls
                .as_ref()
                .unwrap()
                .cert
                .acme
                .as_ref()
                .unwrap();
            let effective = resolve_inbound_acme("vless-in", order, None).unwrap();
            let EffectiveChallenge::Http01(http) = effective.challenge else {
                panic!("expected HTTP-01");
            };
            assert_eq!(
                http.listen,
                expected
                    .into_iter()
                    .map(|address| address.parse::<SocketAddr>().unwrap())
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                serde_json::to_value(order).unwrap()["challenge"]["listen"],
                input
            );
        }
        assert!(
            serde_json::from_value::<AcmeChallenge>(json!({
                "type":"http-01","listen":"invalid"
            }))
            .is_err()
        );
    }

    #[test]
    fn validates_domain_and_public_ip_acme_with_global_defaults() {
        let mut cfg = base_vless_config(serde_json::json!({
            "acme": { "hosts": ["Example.COM", "[2001:db8::10]", "198.51.100.5"] }
        }));
        cfg.acme = Some(AcmeConfig {
            directory: Some("letsencrypt-staging".into()),
            email: Some("ops@example.com".into()),
            challenge: Some(AcmeChallenge::Http01 {
                listen: Vec::new(),
                mode: Http01Mode::Persistent,
                redirect_to_https: true,
                webroot: None,
            }),
            ..Default::default()
        });

        let policy_res = cfg.policy();
        if ACME_SUPPORTED {
            assert!(policy_res.is_ok(), "{policy_res:?}");
            let eff = cfg.effective().unwrap();
            let inbound_acme = eff.inbounds[0]
                .tls
                .as_ref()
                .unwrap()
                .cert
                .acme
                .as_ref()
                .unwrap();
            let resolved =
                resolve_inbound_acme("vless-in", inbound_acme, eff.acme.as_ref()).unwrap();
            assert_eq!(resolved.directory, "letsencrypt-staging");
            assert_eq!(
                resolved.hosts,
                vec!["198.51.100.5", "2001:db8::10", "example.com"]
            );
            let EffectiveChallenge::Http01(http) = resolved.challenge else {
                panic!("expected HTTP-01");
            };
            assert_eq!(http.mode, Http01Mode::Persistent);
            assert!(http.redirect_to_https);
        } else {
            assert!(policy_res.is_err());
        }
    }

    #[test]
    fn rejects_invalid_acme_combinations_and_conflicts() {
        // 1. certificate and acme are mutually exclusive
        assert!(serde_json::from_value::<ProxyConfig>(serde_json::json!({"inbounds":[{"type":"vless","name":"test","users":[],"tls":{"cert":{"type":"acme","hosts":["proxy.example.com"],"certificate":"/tmp/cert.pem"}}}]})).is_err());

        if !ACME_SUPPORTED {
            return;
        }

        // 2. Private IPs are rejected
        let err = base_vless_config(serde_json::json!({
            "acme": { "hosts": ["192.168.1.10"] }
        }))
        .policy()
        .unwrap_err();
        assert!(err.contains("public"), "{err}");

        // 3. HTTP-01 rejects wildcards and suggests DNS-01
        let err = base_vless_config(serde_json::json!({
            "acme": { "hosts": ["*.example.com"] }
        }))
        .policy()
        .unwrap_err();
        assert!(err.contains("DNS-01"), "{err}");

        // 4. redirectToHttps requires persistent mode
        assert!(serde_json::from_value::<ProxyConfig>(serde_json::json!({"inbounds":[{"name":"a","type":"vless","users":[],"tls":{"cert":{"type":"acme","hosts":["proxy.example.com"],"challenge":{"type":"http-01","mode":{"type":"on-demand","redirectToHttps":true}}}}}]})).is_err());

        // 5. Conflicting HTTP-01 configs on the same port across inbounds
        let cfg: ProxyConfig = crate::fixtures::parse(serde_json::json!({"inbounds":[{"name":"a","type":"vless","listen":["0.0.0.0:443"],"users":[{"uuid":"11111111-1111-4111-8111-111111111111"}],"tls":{"cert":{"type":"acme","hosts":["a.example.com"],"challenge":{"type":"http-01","mode":{"type":"persistent","redirectToHttps":true}}}}},{"name":"b","type":"trojan","listen":["0.0.0.0:8443"],"users":[{"password":"secret"}],"tls":{"cert":{"type":"acme","hosts":["b.example.com"],"challenge":{"type":"http-01","mode":{"type":"on-demand"}}}}}]}))
        .unwrap();
        let err = cfg.policy().unwrap_err();
        assert!(err.contains("mismatched") || err.contains("conflict"), "{err}");

        // 6. Port 80 collision with a proxy inbound
        let err = crate::fixtures::parse(serde_json::json!({"inbounds":[{"name":"a","type":"vless","listen":["0.0.0.0:80"],"users":[{"uuid":"11111111-1111-4111-8111-111111111111"}],"tls":{"cert":{"type":"acme","hosts":["a.example.com"]}}}]}))
        .unwrap()
        .policy()
        .unwrap_err();
        assert!(err.contains("conflict"), "{err}");
    }

    #[test]
    fn named_acme_uses_default_account_and_selects_dns01_for_wildcards() {
        let mut value = serde_json::json!({"certs":{"edge":{"type":"acme","hosts":["*.example.com","*.example.net"]},"testing":{"type":"acme","hosts":["test.example.com"],"challenge":{"type":"dns-01"},"account":"testing"}},"acme":{"accounts":{"primary":{"directory":"letsencrypt"},"testing":{"directory":"letsencrypt-staging","email":"test@example.com"}},"dnsProviders":{"cf":{"type":"cloudflare","apiTokenFile":"/cf"},"do":{"type":"digitalocean","apiTokenFile":"/do"}},"dnsZones":{"example.com":"cf","example.net":"do"},"account":"primary"},"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":"edge"},"fallback":"http://127.0.0.1:8080"}]});
        let config: ProxyConfig = crate::fixtures::parse(value.clone()).unwrap();
        if ACME_SUPPORTED {
            config.validate().unwrap();
        }
        for (id, name) in [("edge", "primary"), ("testing", "testing")] {
            let order = config.certs[id].acme.as_ref().unwrap();
            let resolved = resolve_inbound_acme(id, order, config.acme.as_ref()).unwrap();
            assert_eq!(resolved.account_ref.as_deref(), Some(name));
            assert_eq!(
                resolved.challenge,
                EffectiveChallenge::Dns01 { provider_ref: None }
            );
        }
        value["acme"].as_object_mut().unwrap().remove("account");
        let config: ProxyConfig = crate::fixtures::parse(value).unwrap();
        assert!(
            resolve_inbound_acme(
                "edge",
                config.certs["edge"].acme.as_ref().unwrap(),
                config.acme.as_ref()
            )
            .is_err()
        );
    }
}
