//! Persistent DNS authorizations currently use the Google Trust Services format.

use crate::{GOOGLE_DIRECTORY, HostId, store};
use std::collections::BTreeMap;

pub(crate) const ISSUER: &str = "pki.goog";
const GOOGLE_STAGING_DIRECTORY: &str = "https://dv.acme-v02.test-api.pki.goog/directory";

pub(crate) fn account_key(directory: &str, name: Option<&str>) -> Result<String, String> {
    if !matches!(directory, GOOGLE_DIRECTORY | GOOGLE_STAGING_DIRECTORY) {
        return Err("DNS-PERSIST-01 currently supports only Google Trust Services ACME directories".into());
    }
    let name = name
        .filter(|name| !name.is_empty())
        .ok_or("DNS-PERSIST-01 requires a named ACME account")?;
    Ok(format!(
        "dns-persist-{}",
        store::account_key(directory, None, None, Some(name))
    ))
}

pub(crate) fn validation_names(hosts: &[HostId]) -> Result<BTreeMap<&str, bool>, String> {
    let mut names = BTreeMap::new();
    for host in hosts {
        let HostId::Dns(name) = host else {
            return Err("DNS-PERSIST-01 validation requires domain names".into());
        };
        if let Some(base) = name.strip_prefix("*.") {
            names.insert(base, true);
        } else {
            names.entry(name.as_str()).or_insert(false);
        }
    }
    if names.is_empty() {
        return Err("ACME certificate host list is empty".into());
    }
    Ok(names)
}

pub(crate) fn txt_records(names: BTreeMap<&str, bool>, account_url: &str) -> Vec<String> {
    names.into_iter().map(|(name, wildcard)| {
        let policy = if wildcard { "; policy=wildcard" } else { "" };
        format!("_validation-persist.{name}. 300 IN TXT \"{ISSUER}; accounturi={account_url}{policy}\"")
    }).collect()
}
