//! Configuration preparation, submission, and revision change notifications.
use super::{Controller, State};
use crate::{SavedState, events, group_health, link_check, providers, save_state, stopped};
use engine::{BackendKind, Engine, ProxyConfig};
use std::{
    borrow::Cow,
    path::Path,
    sync::{Arc, Mutex},
};

impl Controller {
    pub(super) fn check_revision(state: &State, expected: u64) -> Result<(), String> {
        if expected != state.saved.revision {
            Err("Configuration was updated elsewhere. Reload and try again.".into())
        } else {
            Ok(())
        }
    }

    /// Inherits the current capture mode and scope when omitted from a submitted configuration.
    pub(super) fn inherit(
        &self,
        config: &mut ProxyConfig,
        previous: Option<&ProxyConfig>,
    ) -> Result<(), String> {
        providers::hydrate(
            config,
            self.storage.state.parent().unwrap_or(Path::new(".")),
        )?;
        let Some((backend, capture)) = &self.fixed else {
            return Ok(());
        };
        let platform = std::env::consts::OS;
        if !config.platforms.contains_key(platform)
            && config.backend.is_none()
            && config.capture.is_none()
            && let Some(settings) = previous.and_then(|config| config.platforms.get(platform))
        {
            config.platforms.insert(platform.into(), settings.clone());
        }
        if let Some(settings) = config.platforms.get_mut(platform) {
            let settings = settings
                .as_object_mut()
                .ok_or("Platform capture configuration must be an object")?;
            if platform == "linux"
                && let Some(capture) = capture
            {
                let section = settings
                    .entry("capture")
                    .or_insert_with(|| serde_json::json!({}));
                if section.get("ebpf").is_none() {
                    let mut ebpf = capture.clone();
                    if backend.as_deref() != Some("linux") {
                        ebpf["enabled"] = serde_json::json!(false);
                    }
                    section["ebpf"] = ebpf;
                }
            } else if platform == "windows"
                && let Some(backend) = backend
            {
                let section = settings
                    .entry("capture")
                    .or_insert_with(|| serde_json::json!({}));
                if section.get("netfilter").is_none() {
                    section["netfilter"] = serde_json::json!({"enabled":backend=="netfilter"});
                }
            }
        } else {
            if platform == "linux"
                && config.capture.is_none()
                && let Some(capture) = capture
            {
                config.capture = Some(capture.clone());
                config.capture_enabled = Some(backend.as_deref() == Some("linux"));
            }
            if platform == "windows" && config.netfilter_enabled.is_none() {
                config.netfilter_enabled = backend.as_ref().map(|backend| backend == "netfilter");
            }
            config.refresh_backend(platform);
        }
        Ok(())
    }

    pub(super) fn check_capture(&self, config: &ProxyConfig) -> Result<(), String> {
        let Some((backend, capture)) = &self.fixed else {
            return Ok(());
        };
        let effective = config.effective()?;
        if (&effective.backend, &effective.capture) != (backend, capture) {
            return Err(
                "Capture mode and scope changes require editing the configuration file and restarting the service."
                    .into(),
            );
        }
        Ok(())
    }

    pub(super) fn prepare_engine(&self, config: &ProxyConfig) -> Result<Engine, String> {
        let effective = config.effective()?;
        let engine = Engine::from_effective_config_with_default_dns(
            &effective,
            engine::DefaultDns::for_backend(self.backend_kind),
        )?;
        self.prepare_dns(&effective, engine)
    }

    pub(crate) fn prepare_dns(
        &self,
        config: &ProxyConfig,
        mut engine: Engine,
    ) -> Result<Engine, String> {
        if let Some(service) = engine.dns().filter(|service| !service.is_default()) {
            // The digest of the full effective config isolates changes to outbounds, proxy groups, routing, and local answers without storing raw config text.
            let context = serde_json::to_vec(config).map_err(|e| e.to_string())?;
            let observer = Arc::new(Mutex::new(events::Observer::new(
                self.runtime_events.sink.clone(),
                events::Source::DnsCache,
            )));
            let directory = self.storage.state.parent().unwrap_or(Path::new("."));
            service.persist_cache_observed(
                directory,
                &context,
                Arc::new(move |failed| observer.lock().unwrap().update(failed, 0)),
            );
            engine.set_fake_ip_storage(directory);
            service.observe_quality(self.dns_quality.collector.clone(), &context);
        }
        Ok(engine)
    }

    pub(crate) fn apply_config(
        &self,
        state: &mut State,
        mut config: ProxyConfig,
        expected_revision: u64,
        snapshots: &[providers::CachedSnapshot],
    ) -> Result<(), String> {
        Self::check_revision(state, expected_revision)?;
        self.check_capture(&config)?;
        assign_quality_ids(&mut config, state.saved.config.as_ref());
        let (effective, engine) = self.validate_engine(&config)?;
        // Bypass rules, per-app capture, and DNS hijack are re-applied by each backend with the new engine revision.
        let commit_inbounds = match (&state.live, &state.saved.config) {
            (Some(live), Some(old)) => {
                if self.backend_kind == BackendKind::Linux && engine::fake_ip_ranges_changed(old, &config) {
                    return Err("Listen address or capture scope changes require turning off the proxy first.".into());
                }
                live.prepare_reload(old, &effective)?
            }
            _ => None,
        };
        let prepared = Arc::new(self.prepare_dns(&effective, engine)?);
        if self.backend_kind == BackendKind::Linux && prepared.bypass_cidr().len() > 64 {
            return Err("Linux native bypass supports at most 64 CIDRs".into());
        }
        // Reject the apply if listen addresses cannot be bound, leaving the current config unchanged.
        self.listen(Some(&config))?;
        let saved = SavedState {
            revision: state.saved.revision + 1,
            enabled: state.worker.is_some(),
            config: Some(config),
        };
        if let Err(error) = self.save_submission(&saved, snapshots) {
            let _ = self.listen(state.saved.config.as_ref());
            return Err(error);
        }
        if let Some(live) = &state.live {
            live.publish(prepared, saved.revision);
        }
        if let Some(commit) = commit_inbounds {
            if let Err(error) = commit() {
                // The backend exited after the save. Reconcile from disk on its next start.
                state.saved = saved;
                state.error = Some(error.clone());
                return Err(error);
            }
        }
        state.saved = saved;
        state.error = None;
        Ok(())
    }

    pub(super) fn enable_config(
        &self,
        state: &mut State,
        config: Option<ProxyConfig>,
        expected_revision: u64,
        snapshots: &[providers::CachedSnapshot],
    ) -> Result<(), String> {
        Self::check_revision(state, expected_revision)?;
        if state.worker.is_some() {
            return Err("Proxy is already active.".into());
        }
        let previous = state.saved.clone();
        let prepared = if let Some(mut config) = config {
            self.check_capture(&config)?;
            assign_quality_ids(&mut config, state.saved.config.as_ref());
            let (effective, engine) = self.validate_engine(&config)?;
            let prepared = self.prepare_dns(&effective, engine)?;
            self.listen(Some(&config))?;
            state.saved.config = Some(config);
            state.saved.revision += 1;
            Some(prepared)
        } else {
            None
        };
        if let Err(error) = self.start(state, prepared) {
            state.saved = previous;
            let _ = self.listen(state.saved.config.as_ref());
            state.error = Some(error.clone());
            return Err(error);
        }
        state.saved.enabled = true;
        if let Err(error) = self.save_submission(&state.saved, snapshots) {
            let _ = state.worker.take().unwrap().stop();
            state.live = None;
            state.saved = previous;
            let _ = self.listen(state.saved.config.as_ref());
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn disable_config(
        &self,
        state: &mut State,
        expected_revision: u64,
    ) -> Result<(), String> {
        Self::check_revision(state, expected_revision)?;
        let saved = SavedState {
            enabled: false,
            ..state.saved.clone()
        };
        save_state(&self.storage, &saved)?;
        state.saved = saved;
        session::SessionManager::global().abort_all();
        let result = state
            .worker
            .take()
            .map(|mut worker| worker.stop())
            .unwrap_or(Ok(()));
        state.live = None;
        state.error = result.err();
        if let Some(error) = &state.error {
            return Err(error.clone());
        }
        Ok(())
    }

    pub(crate) fn notify_config_transition(
        &self,
        state: &State,
        previous: (u64, bool),
        previous_config: Option<&ProxyConfig>,
    ) {
        let SavedState {
            revision,
            enabled,
            config,
        } = &state.saved;
        if !stopped(&self.shutdown) && previous != (*revision, *enabled) {
            self.traffic_rates.lock().unwrap().set_connections_enabled(
                config
                    .as_ref()
                    .is_some_and(|config| config.connection_rate_history),
            );
            self.diagnostics.interrupt();
            self.egress.update_config(config.clone());
            self.link_checks.update(link_check::Context {
                revision: *revision,
                enabled: *enabled,
                config: config.clone(),
            });
            self.group_health.update(group_health::Context {
                revision: *revision,
                enabled: *enabled,
                config: config.clone(),
            });
        }
        if previous.0 != *revision {
            let mut event = self
                .runtime_events
                .sink
                .event(events::Kind::ConfigChanged, events::Source::Backend);
            event.revision = Some(*revision);
            self.runtime_events.sink.emit(event);
            self.group_events(previous_config, config.as_ref(), *revision);
        }
    }

    fn group_events(
        &self,
        previous: Option<&ProxyConfig>,
        current: Option<&ProxyConfig>,
        revision: u64,
    ) {
        let (Some(previous), Some(current)) = (
            previous.and_then(|c| c.effective().ok()),
            current.and_then(|c| c.effective().ok()),
        ) else {
            return;
        };
        for group in &current.proxy_groups {
            // Selection changes for auto-select groups are recorded by the health-check task.
            if group.kind.is_auto() {
                continue;
            }
            let Some(old) = previous.proxy_groups.iter().find(|g| g.name == group.name) else {
                continue;
            };
            let before = old.selected_proxy(&previous.proxies);
            let after = group.selected_proxy(&current.proxies);
            let identity = |proxy: Option<&engine::ProxyNode>| {
                proxy.map(|p| p.id.clone().unwrap_or_else(|| p.name.clone()))
            };
            if identity(before) != identity(after) {
                let mut event = self
                    .runtime_events
                    .sink
                    .event(events::Kind::GroupChanged, events::Source::Backend);
                event.revision = Some(revision);
                event.subject = Some(group.name.clone());
                event.previous = before.map(|p| p.name.clone());
                event.current = after.map(|p| p.name.clone());
                self.runtime_events.sink.emit(event);
            }
        }
    }

    pub(crate) fn validate(&self, config: &ProxyConfig) -> Result<(), String> {
        self.validate_engine(config).map(|_| ())
    }

    pub(crate) fn validate_engine<'a>(
        &self,
        config: &'a ProxyConfig,
    ) -> Result<(Cow<'a, ProxyConfig>, Engine), String> {
        let effective = config.effective()?;
        let config = effective.as_ref();
        let engine = Engine::from_effective_config_with_default_dns(
            config,
            engine::DefaultDns::for_backend(self.backend_kind),
        )?;
        config
            .application_filter
            .validate_backend(self.backend_kind)?;
        #[cfg(target_os = "linux")]
        if self.backend_kind == BackendKind::Linux {
            if let (Some(dns), Some(capture)) = (&config.dns, &config.capture) {
                #[derive(serde::Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct SystemCapture {
                    #[serde(default)]
                    local: bool,
                    #[serde(default)]
                    bypass_uids: Vec<u32>,
                }
                let capture: SystemCapture = serde_json::from_value(capture.clone())
                    .map_err(|error| format!("Invalid capture scope format: {error}"))?;
                dns.validate_system_capture(
                    capture.local,
                    unsafe { libc::geteuid() },
                    &capture.bypass_uids,
                )?;
            }
        }
        if self.backend_kind == BackendKind::MacosPacket {
            engine.validate_packet_tunnel()?;
        }
        if self.backend_kind == BackendKind::Netfilter {
            engine.netfilter_process_rules()?;
        }
        Ok((effective, engine))
    }
}

/// Matches legacy configs by previous name; when unmatched by name, only accepts a unique unused entry with identical connection parameters.
pub(super) fn assign_quality_ids(config: &mut ProxyConfig, previous: Option<&ProxyConfig>) {
    let identities = config.quality_identities();
    let old = previous
        .map(ProxyConfig::quality_identities)
        .unwrap_or_default();
    let mut used: std::collections::HashSet<String> =
        config.proxies.iter().filter_map(|p| p.id.clone()).collect();
    for (index, proxy) in config.proxies.iter_mut().enumerate() {
        if proxy.id.is_some() {
            continue;
        }
        let named = old
            .iter()
            .find(|item| item.name.eq_ignore_ascii_case(&proxy.name) && !used.contains(&item.id));
        let candidates: Vec<_> = old
            .iter()
            .filter(|item| item.revision == identities[index].revision && !used.contains(&item.id))
            .collect();
        let unique_current = identities
            .iter()
            .filter(|item| item.revision == identities[index].revision)
            .count()
            == 1;
        let id = named
            .or_else(|| (unique_current && candidates.len() == 1).then(|| candidates[0]))
            .map(|item| item.id.clone())
            .unwrap_or_else(session::instance_id);
        used.insert(id.clone());
        proxy.id = Some(id);
    }
}
