//! Provider source caching and background refresh without writing snapshots, errors, or timestamps into user config.
mod cache;
pub mod geo_query;
mod credentials;
pub use credentials::{TokenResponse, http_client};
mod parse;
mod refresh;
#[cfg(test)]
mod tests;

pub(crate) use cache::{CachedSnapshot, hydrate};
pub(crate) use refresh::{fetch_initial, start};

pub(crate) fn prepare_geo(
    config: &engine::ProxyConfig,
    directory: Option<&std::path::Path>,
    mobile: Option<bool>,
    refresh: engine::providers::GeoRefresh<'_>,
) -> Result<bool, String> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(engine::providers::prepare_geo_with(
        config, mobile, refresh, async |provider, draft, target, etag| {
            credentials::fetch(directory, provider, async |authorized| {
                engine::providers::fetch_geo(authorized, draft, target, etag).await
            }).await
        },
    ))
}

pub(crate) fn prepare_submission(
    config: &mut engine::ProxyConfig,
    directory: &std::path::Path,
) -> Result<Vec<CachedSnapshot>, String> {
    let snapshots = if let Some(id) = config.missing_provider() {
        fetch_initial(config, id, Some(directory))?
    } else {
        Vec::new()
    };
    prepare_geo(config, Some(directory), None, engine::providers::GeoRefresh::Due)?;
    Ok(snapshots)
}

/// Resolve referenced sources before a mobile profile is saved. The caller
/// atomically stores the returned resources alongside the unmodified profile.
pub fn prepare_mobile(config: &mut engine::ProxyConfig) -> Result<(), String> {
    if let Some(source) = config.missing_provider() {
        fetch_initial(config, source, None)?;
    }
    prepare_geo(config, None, Some(cfg!(target_os = "android")), engine::providers::GeoRefresh::Due)?;
    Ok(())
}

/// Refresh one mobile provider, preserving its previous cache until download and parsing succeed.
pub fn refresh_mobile(config: &mut engine::ProxyConfig, id: &str, initial: bool) -> Result<(), String> {
    let definitions = config.provider_definitions()?;
    let provider = definitions.iter().find(|provider| provider.id == id).ok_or("Subscription not found")?;
    if provider.format.geo_file().is_some() {
        prepare_geo(config, None, Some(cfg!(target_os = "android")), engine::providers::GeoRefresh::Source(id))?;
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
        .map_err(|error| error.to_string())?;
    let (body, headers, _) = runtime.block_on(credentials::fetch(None, provider, async |source| {
        engine::providers::fetch_detailed(source, config, initial).await
    })).map_err(|error| error.message)?;
    let resources = parse::parse_provider(&body, &headers, provider)?;
    let mut config_with_update = config.clone();
    config_with_update.provider_resources.insert(id.to_owned(), resources);
    prepare_geo(
        &config_with_update, None, Some(cfg!(target_os = "android")),
        engine::providers::GeoRefresh::Due,
    )?;
    *config = config_with_update;
    Ok(())
}

use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub use runtime_api::providers::{DiscoveryResult, Request, Snapshot};
