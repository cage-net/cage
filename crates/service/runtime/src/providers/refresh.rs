use super::{
    DiscoveryResult, Request, Snapshot,
    cache::{CachedSnapshot, path, request_key},
    now,
    parse::parse_provider_with_meta,
};
use crate::{Controller, SavedState};
use engine::{
    ProxyConfig,
    providers::{FetchError, FetchOutcome, Provider},
};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Weak},
};

/// Fetches only the providers needed to compose the config, keeping downloaded results in memory until the config commits.
pub(crate) fn fetch_initial(
    config: &mut ProxyConfig,
    first: String,
    directory: Option<&Path>,
) -> Result<Vec<CachedSnapshot>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut snapshots = Vec::new();
        let mut missing = Some(first);
        while let Some(id) = missing {
            let definitions = config.provider_definitions()?;
            let provider = definitions.iter().find(|p| p.id == id).ok_or("Subscription not found")?;
            let started_at = now();
            let result = tokio::time::timeout_at(
                deadline,
                super::credentials::fetch(directory, provider, async |source| {
                    engine::providers::fetch_detailed(source, config, true).await
                }),
            )
            .await
            .unwrap_or_else(|_| Err("Provider update timed out".into()))
            .and_then(|(body, headers, via)| {
                parse_provider_with_meta(&body, &headers, provider)
                    .map(|(resources, meta)| (resources, meta, via))
                    .map_err(Into::into)
            });
            let (resources, meta, via) = result.map_err(|error| {
                format!("Failed to fetch subscription: {}: {}", provider.name, error.message)
            })?;
            let etag = meta.etag.clone();
            snapshots.push(CachedSnapshot {
                snapshot: Snapshot {
                    url: provider.url.clone(),
                    id: id.clone(),
                    resources: resources.clone(),
                    etag,
                    meta: Some(meta),
                    last_attempt_at: Some(started_at),
                    last_updated_at: Some(now()),
                    last_updated_via: Some(via),
                    ..Snapshot::default()
                },
                request_key: Some(request_key(provider)),
            });
            config.provider_resources.insert(id, resources);
            missing = config.missing_provider();
        }
        Ok(snapshots)
    })
}

fn apply_header_updates(snapshot: &mut Snapshot, headers: &[(String, String)]) {
    let raw = subscription::Headers::from_pairs(
        headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    );
    let parsed = subscription::parse_headers(&raw);
    let has_meta = parsed.userinfo.is_some()
        || parsed.title.is_some()
        || parsed.web_page_url.is_some()
        || parsed.support_url.is_some();
    if !has_meta {
        return;
    }
    let meta = snapshot
        .meta
        .get_or_insert_with(subscription::SubscriptionMeta::default);
    if let Some(ui) = parsed.userinfo {
        if let Some(account) = &mut meta.account {
            if ui.upload.is_some() {
                account.upload_bytes = ui.upload;
            }
            if ui.download.is_some() {
                account.download_bytes = ui.download;
            }
            if let (Some(upload), Some(download)) = (ui.upload, ui.download) {
                account.used_bytes = Some(upload.saturating_add(download));
            }
            if let Some(total) = ui.total.filter(|&v| v > 0) {
                account.quota_bytes = Some(total);
            }
            if let Some(expire) = ui.expire.filter(|&v| v > 0) {
                account.expires_at = Some(expire);
            }
        }
        let previous = meta.userinfo.unwrap_or_default();
        let keep_usage = meta.account.is_none()
            && (ui.upload.is_none() || ui.download.is_none())
            && (previous.upload.is_some() || previous.download.is_some());
        let (upload, download) = if keep_usage {
            (previous.upload, previous.download)
        } else {
            (ui.upload.or(previous.upload), ui.download.or(previous.download))
        };
        meta.userinfo = Some(subscription::UserInfo {
            upload,
            download,
            total: ui.total.or(previous.total),
            expire: ui.expire.or(previous.expire),
        });
    }
    if meta.title.is_none() {
        meta.title = parsed.title;
    }
    if meta.web_page_url.is_none() {
        meta.web_page_url = parsed.web_page_url;
    }
    if meta.support_url.is_none() {
        meta.support_url = parsed.support_url;
    }
}

fn format_fetch_error(
    error: &FetchError,
) -> (String, Option<String>, Option<String>, Option<u64>, bool) {
    if let Some(status) = error.status {
        let headers = subscription::Headers::from_pairs(
            error.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        );
        let parsed = subscription::parse_provider_error(
            status,
            error.body.as_deref().unwrap_or(&[]),
            &headers,
        );
        let retry_after_at = parsed.retry_after.map(|secs| now().saturating_add(secs));
        let stop = parsed.should_stop_auto_refresh();
        return (
            parsed.display_message(),
            parsed.code,
            parsed.action_url,
            retry_after_at,
            stop,
        );
    }
    (error.message.clone(), None, None, None, false)
}

fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    ))
}

fn normalize_discovery_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Err("Enter a provider domain or URL".into());
    }
    if let Some(subscription::app_link::AppLink::DiscoverProvider { host }) =
        subscription::app_link::AppLink::parse(&trimmed)
    {
        return Ok(format!("https://{host}/.well-known/cage-provider.json"));
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed
    } else {
        let host_part = trimmed.split(['/', '?', '#']).next().unwrap_or("");
        let host_only = if let Some(inner) = host_part.strip_prefix('[') {
            inner.split(']').next().unwrap_or("")
        } else {
            host_part.split(':').next().unwrap_or("")
        };
        let is_local = matches!(
            host_only.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "::1"
        );
        if is_local {
            format!("http://{trimmed}")
        } else {
            format!("https://{trimmed}")
        }
    };
    let clean = with_scheme.split('#').next().unwrap_or(&with_scheme);
    if !subscription::discovery::is_safe_endpoint_url(clean) {
        return Err("Only HTTPS or local HTTP provider URLs are supported".into());
    }
    let origin = origin_of(clean).ok_or_else(|| "Invalid provider URL".to_owned())?;
    if clean.contains("/.well-known/cage-provider.json") {
        Ok(clean.to_owned())
    } else {
        Ok(format!("{origin}/.well-known/cage-provider.json"))
    }
}

enum UpdateAttempt {
    Modified {
        resources: engine::providers::Resources,
        meta: subscription::SubscriptionMeta,
        via: String,
    },
    NotModified {
        headers: Vec<(String, String)>,
        via: String,
    },
}

struct UpdateFailure {
    message: String,
    code: Option<String>,
    action_url: Option<String>,
    retry_after_at: Option<u64>,
    stop_auto_refresh: bool,
    headers: Vec<(String, String)>,
}

impl Controller {
    pub(crate) fn provider_request(&self, request: Request) -> Result<String, String> {
        match request {
            Request::Read => {
                let state = self.state.lock().unwrap();
                serde_json::to_string(&self.provider_snapshots(state.saved.config.as_ref()))
                    .map_err(|e| e.to_string())
            }
            Request::Discover {
                target,
                authorization,
            } => self.discover_provider(&target, authorization.as_deref()),
            Request::Update { id } => self.update_provider(id),
            Request::GeoStatus | Request::GeoSites | Request::GeoLookup { .. } => {
                let files = {
                    let state = self.state.lock().unwrap();
                    state.saved.config.as_ref()
                        .map(engine::providers::geo_data_files).transpose()?.unwrap_or_default()
                };
                let mut cache = self.geo_queries.lock().unwrap();
                cache.refresh(files);
                match request {
                    Request::GeoStatus => serde_json::to_string(&cache.status),
                    Request::GeoSites => serde_json::to_string(&cache.sites()?),
                    Request::GeoLookup { ips } => serde_json::to_string(&cache.lookup(&ips)?),
                    _ => unreachable!(),
                }.map_err(|error| error.to_string())
            }
            Request::UpdateGeo => {
                let _updating = self.provider_update.lock().unwrap();
                let (config, revision) = {
                    let state = self.state.lock().unwrap();
                    (state.saved.config.clone(), state.saved.revision)
                };
                let mode = engine::providers::GeoRefresh::All;
                let changed = if let Some(config) = config {
                    self.refresh_geo(config, revision, mode)?
                } else {
                    // Allow downloads before the first profile without applying an empty profile.
                    let empty = serde_json::from_str("{}").map_err(|e| e.to_string())?;
                    super::prepare_geo(&empty, Some(self.provider_directory()), None, mode)?
                };
                Ok(changed.to_string())
            }
            Request::StoreCredential { id, credential } => {
                super::credentials::store(Some(self.provider_directory()), &id, &credential)?;
                Ok("null".into())
            }
        }
    }

    fn discover_provider(
        &self,
        target: &str,
        authorization: Option<&str>,
    ) -> Result<String, String> {
        let discovery_url = normalize_discovery_url(target)?;
        let config = {
            let state = self.state.lock().unwrap();
            state.saved.config.clone()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let result = runtime.block_on(async {
            let (body, _) = engine::providers::fetch_url(&discovery_url, None, config.as_ref())
                .await
                .map_err(|err| format_fetch_error(&err).0)?;
            let discovery =
                subscription::parse_discovery_for_origin(&body, &discovery_url)
                    .map_err(|err| err.to_string())?;
            let mut rule_set_catalog = None;
            let mut catalog_error = None;
            if let Some(rs_cap) = &discovery.capabilities.rule_sets {
                let same_origin = origin_of(&rs_cap.endpoint) == origin_of(&discovery_url);
                let effective_auth = if same_origin {
                    authorization.map(str::trim).filter(|s| !s.is_empty())
                } else {
                    None
                };
                match engine::providers::fetch_url(
                    &rs_cap.endpoint,
                    effective_auth,
                    config.as_ref(),
                )
                .await
                {
                    Ok((cat_body, _)) => match subscription::parse_rule_set_catalog(&cat_body) {
                        Ok(catalog) => rule_set_catalog = Some(catalog),
                        Err(err) => catalog_error = Some(err.to_string()),
                    },
                    Err(err) => catalog_error = Some(format_fetch_error(&err).0),
                }
            }
            Ok::<_, String>(DiscoveryResult {
                discovery_url,
                discovery,
                rule_set_catalog,
                catalog_error,
            })
        })?;
        serde_json::to_string(&result).map_err(|e| e.to_string())
    }

    fn update_provider(&self, id: String) -> Result<String, String> {
        // Serialize provider updates; never hold the config controller lock across network waits.
        let _updating = self.provider_update.lock().unwrap();
        let (provider, revision, config) = {
            let state = self.state.lock().unwrap();
            let config = state.saved.config.as_ref().ok_or("No providers configured yet")?;
            let provider = config
                .provider_definitions()?
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or("Subscription not found")?;
            (provider, state.saved.revision, config.clone())
        };
        if provider.format.geo_file().is_some() {
            self.refresh_geo(config, revision, engine::providers::GeoRefresh::Source(&id))?;
            let state = self.state.lock().unwrap();
            return serde_json::to_string(&self.provider_snapshots(state.saved.config.as_ref()))
                .map_err(|error| error.to_string());
        }
        let directory = self.provider_directory();
        let mut cached =
            crate::storage::read_json::<CachedSnapshot>(&path(directory, &id))
                .ok()
                .flatten()
                .unwrap_or_else(|| CachedSnapshot {
                    snapshot: Snapshot {
                        id: id.clone(),
                        url: provider.url.clone(),
                        ..Snapshot::default()
                    },
                    request_key: None,
                });
        let key = request_key(&provider);
        let snapshot = &cached.snapshot;
        let same_source = snapshot.url == provider.url && snapshot.last_updated_at.is_some()
            && cached.request_key.as_deref() == Some(key.as_str());
        let if_none_match = same_source.then(|| snapshot.etag.clone()).flatten();
        let refresh_urls: Vec<String> = if same_source {
            snapshot
                .meta
                .as_ref()
                .and_then(|m| m.provider.as_ref())
                .map(|p| p.refresh_urls.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        cached.snapshot.last_attempt_at = Some(now());

        let fetched: Result<UpdateAttempt, UpdateFailure> = (|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| UpdateFailure {
                    message: e.to_string(),
                    code: None,
                    action_url: None,
                    retry_after_at: None,
                    stop_auto_refresh: false,
                    headers: Vec::new(),
                })?;
            let outcome = runtime
                .block_on(super::credentials::fetch(Some(directory), &provider, async |source| {
                    engine::providers::fetch_conditional(
                        source, &config, if_none_match.as_deref(), &refresh_urls,
                    ).await
                }))
                .map_err(|err| {
                    let (message, code, action_url, retry_after_at, stop_auto_refresh) =
                        format_fetch_error(&err);
                    UpdateFailure {
                        message,
                        code,
                        action_url,
                        retry_after_at,
                        stop_auto_refresh,
                        headers: err.headers,
                    }
                })?;
            match outcome {
                FetchOutcome::NotModified { headers, via } => {
                    Ok(UpdateAttempt::NotModified { headers, via })
                }
                FetchOutcome::Modified { body, headers, via } => {
                    let (resources, meta) = parse_provider_with_meta(&body, &headers, &provider)
                        .map_err(|message| UpdateFailure {
                            message,
                            code: None,
                            action_url: None,
                            retry_after_at: None,
                            stop_auto_refresh: false,
                            headers: Vec::new(),
                        })?;
                    Ok(UpdateAttempt::Modified {
                        resources,
                        meta,
                        via,
                    })
                }
            }
        })();

        let result: Result<(), UpdateFailure> = fetched.and_then(|attempt| match attempt {
            UpdateAttempt::NotModified { headers, via } => {
                let state = self.state.lock().unwrap();
                if self.shutdown.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(UpdateFailure {
                        message: "Background service is stopping.".into(),
                        code: None,
                        action_url: None,
                        retry_after_at: None,
                        stop_auto_refresh: false,
                        headers: Vec::new(),
                    });
                }
                if state.saved.revision != revision {
                    return Err(UpdateFailure {
                        message: "Configuration changed; retry the update".into(),
                        code: None,
                        action_url: None,
                        retry_after_at: None,
                        stop_auto_refresh: false,
                        headers: Vec::new(),
                    });
                }
                let snapshot = &mut cached.snapshot;
                apply_header_updates(snapshot, &headers);
                snapshot.url = provider.url.clone();
                snapshot.last_updated_at = Some(now());
                snapshot.last_updated_via = Some(via);
                snapshot.error = None;
                snapshot.error_code = None;
                snapshot.error_action_url = None;
                snapshot.retry_after_at = None;
                snapshot.stop_auto_refresh = false;
                self.save_provider(&cached).map_err(|message| UpdateFailure {
                    message,
                    code: None,
                    action_url: None,
                    retry_after_at: None,
                    stop_auto_refresh: false,
                    headers: Vec::new(),
                })?;
                Ok(())
            }
            UpdateAttempt::Modified {
                resources,
                meta,
                via,
            } => {
                let mut config = config;
                config.provider_resources.insert(id.clone(), resources.clone());
                super::prepare_geo(&config, Some(directory), None, engine::providers::GeoRefresh::Due)
                    .map_err(|message| UpdateFailure {
                        message,
                        code: None,
                        action_url: None,
                        retry_after_at: None,
                        stop_auto_refresh: false,
                        headers: Vec::new(),
                    })?;
                let mut state = self.state.lock().unwrap();
                if self.shutdown.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(UpdateFailure {
                        message: "Background service is stopping.".into(),
                        code: None,
                        action_url: None,
                        retry_after_at: None,
                        stop_auto_refresh: false,
                        headers: Vec::new(),
                    });
                }
                if state.saved.revision != revision {
                    return Err(UpdateFailure {
                        message: "Configuration changed; retry the update".into(),
                        code: None,
                        action_url: None,
                        retry_after_at: None,
                        stop_auto_refresh: false,
                        headers: Vec::new(),
                    });
                }
                let (effective, engine) =
                    self.validate_engine(&config).map_err(|message| UpdateFailure {
                        message,
                        code: None,
                        action_url: None,
                        retry_after_at: None,
                        stop_auto_refresh: false,
                        headers: Vec::new(),
                    })?;
                let prepared = Arc::new(self.prepare_dns(&effective, engine).map_err(
                    |message| UpdateFailure {
                        message,
                        code: None,
                        action_url: None,
                        retry_after_at: None,
                        stop_auto_refresh: false,
                        headers: Vec::new(),
                    },
                )?);
                let mut next = cached.snapshot.clone();
                next.url = provider.url.clone();
                next.resources = resources;
                next.etag = meta.etag.clone();
                next.meta = Some(meta);
                next.last_updated_at = Some(now());
                next.last_updated_via = Some(via);
                next.error = None;
                next.error_code = None;
                next.error_action_url = None;
                next.retry_after_at = None;
                next.stop_auto_refresh = false;
                let saved = SavedState {
                    revision: revision + 1,
                    enabled: state.saved.enabled,
                    config: Some(config),
                };
                let next = CachedSnapshot {
                    snapshot: next,
                    request_key: Some(key),
                };
                self.save_submission(&saved, std::slice::from_ref(&next))
                    .map_err(|message| UpdateFailure {
                        message,
                        code: None,
                        action_url: None,
                        retry_after_at: None,
                        stop_auto_refresh: false,
                        headers: Vec::new(),
                    })?;
                if let Some(live) = &state.live {
                    live.publish(prepared, saved.revision);
                }
                let previous = std::mem::replace(&mut state.saved, saved);
                self.notify_config_transition(
                    &state,
                    (previous.revision, previous.enabled),
                    previous.config.as_ref(),
                );
                Ok(())
            }
        });

        if let Err(failure) = result {
            let state = self.state.lock().unwrap();
            if state.saved.revision != revision {
                return Err("Configuration changed; retry the update".into());
            }
            if !failure.headers.is_empty() {
                apply_header_updates(&mut cached.snapshot, &failure.headers);
            }
            let snapshot = &mut cached.snapshot;
            snapshot.error = Some(failure.message);
            snapshot.error_code = failure.code;
            snapshot.error_action_url = failure.action_url;
            snapshot.retry_after_at = failure.retry_after_at;
            snapshot.stop_auto_refresh = failure.stop_auto_refresh;
            self.save_provider(&cached)?;
        }
        let state = self.state.lock().unwrap();
        serde_json::to_string(&self.provider_snapshots(state.saved.config.as_ref()))
            .map_err(|e| e.to_string())
    }

    fn refresh_geo(
        &self,
        config: ProxyConfig,
        revision: u64,
        mode: engine::providers::GeoRefresh<'_>,
    ) -> Result<bool, String> {
        let changed = super::prepare_geo(&config, Some(self.provider_directory()), None, mode)?;
        if changed {
            let mut state = self.state.lock().unwrap();
            let enabled = state.saved.enabled;
            self.apply_config(&mut state, config.clone(), revision, &[])?;
            self.notify_config_transition(&state, (revision, enabled), Some(&config));
        }
        Ok(changed)
    }
}

pub(crate) fn start(controller: &Arc<Controller>) {
    let controller: Weak<Controller> = Arc::downgrade(controller);
    std::thread::Builder::new()
        .name("cage-providers".into())
        .spawn(move || {
            let mut checked = BTreeMap::<String, u64>::new();
            let mut geo_checked = 0;
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                let Some(controller) = controller.upgrade() else {
                    break;
                };
                if controller
                    .shutdown
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    break;
                }
                let current_ts = now();
                if current_ts.saturating_sub(geo_checked) >= 60 {
                    geo_checked = current_ts;
                    let active = {
                        let state = controller.state.lock().unwrap();
                        state.saved.enabled.then(|| (state.saved.config.clone(), state.saved.revision))
                    };
                    if let Some((Some(config), revision)) = active {
                        let _updating = controller.provider_update.lock().unwrap();
                        if let Err(error) = controller.refresh_geo(config, revision, engine::providers::GeoRefresh::Due) {
                            tracing::warn!(%error, "Failed to update geodata");
                        }
                    }
                }
                let due: Vec<Provider> = {
                    let state = controller.state.lock().unwrap();
                    let snapshots = controller.provider_snapshots(state.saved.config.as_ref());
                    state
                        .saved
                        .config
                        .as_ref()
                        .and_then(|config| config.provider_definitions().ok())
                        .unwrap_or_default()
                        .iter()
                        .filter(|provider| provider.format.geo_file().is_none())
                        .filter(|p| {
                            let snap = snapshots.iter().find(|s| s.id == p.id);
                            if snap.is_some_and(|s| {
                                s.stop_auto_refresh
                                    || s.retry_after_at.is_some_and(|until| current_ts < until)
                            }) {
                                return false;
                            }
                            let attempted = snap.and_then(|s| s.last_attempt_at).unwrap_or(0);
                            p.update_interval_hours > 0
                                && current_ts.saturating_sub(attempted)
                                    >= p.update_interval_hours * 3600
                                && current_ts.saturating_sub(*checked.get(&p.id).unwrap_or(&0))
                                    >= 60
                        })
                        .cloned()
                        .collect()
                };
                for provider in due {
                    checked.insert(provider.id.clone(), now());
                    let _ = controller.provider_request(Request::Update { id: provider.id });
                }
            }
        })
        .expect("Failed to start provider refresh thread");
}

#[cfg(test)]
mod discovery_url_tests {
    use super::normalize_discovery_url;

    #[test]
    fn rejects_legacy_connect_and_remote_http_discovery_targets() {
        assert_eq!(
            normalize_discovery_url("cage://provider/discover?host=ACME.example").unwrap(),
            "https://acme.example/.well-known/cage-provider.json"
        );
        assert_eq!(
            normalize_discovery_url("localhost:8080").unwrap(),
            "http://localhost:8080/.well-known/cage-provider.json"
        );
        assert!(normalize_discovery_url("cage://connect?host=acme.example").is_err());
        assert!(normalize_discovery_url("http://acme.example").is_err());
        assert!(normalize_discovery_url("http://acme.example/.well-known/cage-provider.json").is_err());
        assert!(normalize_discovery_url("javascript:alert(1)").is_err());
    }
}
