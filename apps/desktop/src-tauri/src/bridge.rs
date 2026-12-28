//! Desktop control adapter; prefers the installed service and falls back to an in-process shared proxy host in portable mode.
use crate::backend::{Backend, ProxyLogEvent};
use crate::capture_settings;
#[cfg(windows)]
use runtime_api::service_endpoint;
use runtime_api::{Action, ClientError, RuntimeClient, RuntimeStatus, portable_endpoint};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
#[cfg(not(target_os = "macos"))]
use tauri::Manager;
use tauri::ipc::Channel;

pub struct Bridge {
    directory: PathBuf,
    managed: Option<Arc<RwLock<capture_settings::Settings>>>,
    closing: AtomicBool,
    #[cfg(windows)]
    vpn: crate::windows_vpn::Vpn,
    #[cfg(windows)]
    mutation: Mutex<()>,
    local: Mutex<Option<proxy_host::Host>>,
    subscribers: Mutex<HashMap<u64, Channel<ProxyLogEvent>>>,
    next_subscription: AtomicU64,
}

impl Bridge {
    #[cfg(not(target_os = "macos"))]
    pub fn new(app: &tauri::App) -> Result<Arc<Self>, String> {
        Self::with_paths(
            app.path().app_data_dir().map_err(|e| e.to_string())?,
            app.path().resource_dir().map_err(|e| e.to_string())?,
        )
    }

    #[cfg(any(not(target_os = "macos"), test))]
    pub fn with_paths(
        directory: PathBuf,
        _resource_directory: PathBuf,
    ) -> Result<Arc<Self>, String> {
        Self::with_settings(directory, None)
    }

    pub fn managed(
        directory: PathBuf,
        settings: Arc<RwLock<capture_settings::Settings>>,
    ) -> Result<Arc<Self>, String> {
        Self::with_settings(directory, Some(settings))
    }

    fn with_settings(
        directory: PathBuf,
        managed: Option<Arc<RwLock<capture_settings::Settings>>>,
    ) -> Result<Arc<Self>, String> {
        let bridge = Arc::new(Self {
            #[cfg(windows)]
            vpn: crate::windows_vpn::Vpn::new(&directory)?,
            #[cfg(windows)]
            mutation: Mutex::new(()),
            directory,
            managed,
            closing: AtomicBool::new(false),
            local: Mutex::new(None),
            subscribers: Mutex::new(HashMap::new()),
            next_subscription: AtomicU64::new(1),
        });
        let weak = Arc::downgrade(&bridge);
        std::thread::spawn(move || {
            let mut seen = HashMap::new();
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                let Some(bridge) = weak.upgrade() else {
                    break;
                };
                if bridge.subscribers.lock().unwrap().is_empty() {
                    continue;
                }
                let snapshot = crate::connections::sample().0;
                let mut next = HashMap::new();
                let mut items: Vec<_> = snapshot.closed.iter().chain(&snapshot.active).collect();
                items.sort_by_key(|item| std::cmp::Reverse(item.start_time));
                for item in items.into_iter().take(200) {
                    let id = item.id.clone();
                    next.insert(id.clone(), item.status_text.clone());
                    if seen.get(&id) == Some(&item.status_text) {
                        continue;
                    }
                    let flow = &item.flow;
                    let route_kind = match item.route_kind() {
                        session::RouteKind::Direct => Some("direct".to_owned()),
                        session::RouteKind::Proxy => Some("proxy".to_owned()),
                        session::RouteKind::Pass => Some("pass".to_owned()),
                        session::RouteKind::Blocked => Some("reject".to_owned()),
                        session::RouteKind::Pending
                        | session::RouteKind::Unforwarded
                        | session::RouteKind::Unknown => Some("system".to_owned()),
                    };
                    let status_code = item
                        .status_code
                        .clone()
                        .or_else(|| session::status_code_for_reason(&item.status_text).map(str::to_owned));
                    let event = ProxyLogEvent {
                        id,
                        timestamp: item.start_time,
                        app_name: flow.app_name.clone(),
                        app_identifier: flow.app_identifier.clone(),
                        app_path: flow.app_path.clone(),
                        target_host: flow.target_host.clone(),
                        target_port: flow.target_port,
                        domain: flow.domain.clone(),
                        domain_source: flow.domain_source.clone(),
                        route: flow
                            .outbound_name
                            .clone()
                            .unwrap_or_else(|| item.route.clone()),
                        route_kind,
                        status: item.status_text.clone(),
                        status_code,
                        result: None,
                        result_code: None,
                        result_params: std::collections::BTreeMap::new(),
                        query_type: None,
                    };
                    bridge
                        .subscribers
                        .lock()
                        .unwrap()
                        .retain(|_, channel| channel.send(event.clone()).is_ok());
                }
                seen = next;
            }
        });
        Ok(bridge)
    }

    fn transparent_status(&self) -> Result<RuntimeStatus, String> {
        {
            let mut local = self.local.lock().unwrap();
            if let Some(host) = local.as_mut()
                && runtime::stopped(&host.controller.shutdown)
            {
                // Reading status after `ctl shutdown` only cleans up resources without restoring the saved enabled intent.
                host.shutdown()?;
                let mut status = host.status();
                status.can_toggle = true;
                return Ok(status);
            }
        }
        self.connect()?
            .status()
            .map_err(crate::l10n::render_client_error)
    }

    fn call_action(&self, action: Action) -> Result<runtime::Response, String> {
        self.connect()?
            .call(action)
            .map_err(crate::l10n::render_client_error)
    }

    fn connect_with_capability(&self, capability: &str, feature: &str) -> Result<RuntimeClient, String> {
        let client = self.connect()?;
        if !client
            .status()
            .map_err(crate::l10n::render_client_error)?
            .capabilities
            .iter()
            .any(|name| name == capability)
        {
            return Err(crate::l10n::unsupported_capability(feature));
        }
        Ok(client)
    }

    fn connect(&self) -> Result<RuntimeClient, String> {
        let client = self.connect_runtime()?;
        crate::connections::set_runtime_client(client.clone());
        Ok(client)
    }

    pub fn release_local(&self) -> Result<(), String> {
        if let Some(mut host) = self.local.lock().unwrap().take() {
            host.shutdown()?;
        }
        Ok(())
    }

    fn connect_runtime(&self) -> Result<RuntimeClient, String> {
        let mut local = self.local.lock().unwrap();
        if self.closing.load(Ordering::Acquire) {
            return Err(crate::l10n::text("runtime.appExiting"));
        }
        if local
            .as_ref()
            .is_some_and(|host| runtime::stopped(&host.controller.shutdown))
        {
            local.take();
        }
        if let Some(host) = local.as_ref() {
            return Ok(host.client());
        }
        if self.managed.is_some() {
            #[cfg(windows)]
            let endpoint = format!(r"\\.\pipe\cage-desktop-capture-{}", std::process::id());
            #[cfg(unix)]
            let endpoint = session::management::runtime_directory()
                .join("desktop-capture.sock")
                .to_string_lossy()
                .into_owned();
            return self.start_local(&mut local, endpoint);
        }
        match RuntimeClient::discover() {
            Ok(client) => return Ok(client),
            Err(ClientError::NotRunning) => {}
            Err(error) => return Err(crate::l10n::render_client_error(error)),
        }
        #[cfg(windows)]
        if std::env::var_os("CAGE_CONTROL_ENDPOINT").is_none()
            && maintenance::windows::service_snapshot()
                .map_err(|e| e.to_string())?
                .is_some()
        {
            // A stopped/maintained machine service must never cause a second,
            // portable backend to capture traffic under the desktop process.
            maintenance::windows::start_service()
                .map_err(|_| crate::l10n::text("runtime.startRetry"))?;
            let client = RuntimeClient::new(service_endpoint());
            for _ in 0..50 {
                if client.status().is_ok() {
                    return Ok(client);
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            return Err(crate::l10n::text("runtime.notReady"));
        }
        self.start_local(&mut local, portable_endpoint())
    }

    fn start_local(
        &self,
        local: &mut Option<proxy_host::Host>,
        endpoint: String,
    ) -> Result<RuntimeClient, String> {
        if local.is_none() {
            std::fs::create_dir_all(&self.directory).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&self.directory, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| e.to_string())?;
            }
            runtime::logging::init_with_existing_logger(&self.directory)?;
            let build = proxy_host::BuildInfo {
                features: proxy_host::build_features()
                    .into_iter()
                    .map(String::from)
                    .collect(),
                allocator: allocator::ALLOCATOR.into(),
            };
            let storage = runtime::Storage::in_directory(&self.directory);
            if let Some(settings) = &self.managed {
                let settings = settings.clone();
                let proxy_journal = self.directory.join("system-proxy-recovery");
                let backend: Arc<runtime::Backend> = Arc::new(move |config, live, stop, ready| {
                    let settings = settings.read().unwrap().clone();
                    crate::capture_runtime::serve(
                        &settings,
                        config,
                        live,
                        stop,
                        ready,
                        &proxy_journal,
                    )
                });
                *local = Some(proxy_host::Host::start_managed(
                    storage,
                    endpoint.clone(),
                    None,
                    build,
                    backend,
                )?);
                return Ok(RuntimeClient::new(endpoint));
            }
            // Desktop Windows transparent mode requires externally supplied NetFilter2 components;
            // fall back cleanly to Listeners when not installed.
            #[cfg(windows)]
            let fallback = if maintenance::windows::netfilter::inspect_status().installed {
                engine::BackendKind::Netfilter
            } else {
                engine::BackendKind::Listeners
            };
            #[cfg(not(windows))]
            let fallback = engine::BackendKind::Listeners;
            *local = Some(proxy_host::Host::start_with_backend(
                storage,
                endpoint.clone(),
                None,
                build,
                fallback,
            )?);
        }
        Ok(RuntimeClient::new(endpoint))
    }
}

impl Backend for Bridge {
    #[cfg(windows)]
    fn app_icon(&self, path: &str) -> Option<String> {
        crate::windows_icon::load(path)
    }

    fn memory_usage(&self) -> Result<runtime::memory::Snapshot, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("memoryStats"));
        }
        runtime::measurement::decode(self.call_action(Action::MemoryUsage)?)
    }

    fn data_usage(&self) -> Result<runtime::DataUsage, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("storageStats"));
        }
        runtime::measurement::decode(self.call_action(Action::DataUsage)?)
    }

    fn set_management_password(&self, password: String) -> Result<(), String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("remoteManagement"));
        }
        self.call_action(Action::SetManagementPassword { password })?;
        Ok(())
    }
    fn shutdown(&self) {
        self.closing.store(true, Ordering::Release);
        // Only clean up the host owned by this process; installed or external services keep running.
        self.local.lock().unwrap().take();
    }

    fn log_settings(
        &self,
        level: Option<runtime::logging::LogLevel>,
    ) -> Result<runtime::logging::Settings, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("runtimeLogs"));
        }
        let reply = self.call_action(Action::LogSettings { level })?;
        serde_json::from_str(
            reply
                .answer
                .as_deref()
                .ok_or_else(|| crate::l10n::text("runtime.noLogSettings"))?,
        )
        .map_err(|e| e.to_string())
    }

    fn read_runtime_logs(&self) -> Result<String, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("runtimeLogs"));
        }
        self.call_action(Action::ReadLogs)?
            .answer
            .ok_or_else(|| crate::l10n::text("runtime.noRuntimeLogs"))
    }

    fn history(
        &self,
        request: runtime::history::Request,
    ) -> Result<runtime::history::Page, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return self.vpn.history(request);
        }
        let client = self.connect_with_capability("connectionHistory", "history")?;
        runtime::measurement::decode(
            client
                .call(Action::History { request })
                .map_err(crate::l10n::render_client_error)?,
        )
    }
    fn rule_usage(
        &self,
        request: runtime::rule_usage::Request,
    ) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("ruleUsage"));
        }
        self.connect_with_capability("ruleUsage", "ruleUsage")?
            .call(Action::RuleUsage { request })
            .map_err(crate::l10n::render_client_error)
    }
    fn application_usage(
        &self,
        request: runtime::usage::Request,
    ) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("applicationUsage"));
        }
        self.connect_with_capability("applicationUsage", "applicationUsage")?
            .call(Action::ApplicationUsage { request })
            .map_err(crate::l10n::render_client_error)
    }
    fn runtime_events(
        &self,
        request: runtime::events::Request,
    ) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("runtimeEvents"));
        }
        self.connect_with_capability("runtimeEvents", "runtimeEvents")?
            .call(Action::Events { request })
            .map_err(crate::l10n::render_client_error)
    }
    fn tls_capture(&self, request: serde_json::Value) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("mitm"));
        }
        self.connect_with_capability("mitm", "mitm")?
            .call(Action::TlsCapture { request })
            .map_err(crate::l10n::render_client_error)
    }
    fn network_diagnostics(
        &self,
        request: serde_json::Value,
    ) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("networkDiagnostics"));
        }
        self.connect_with_capability("networkDiagnostics", "networkDiagnostics")?
            .call(Action::NetworkDiagnostics { request })
            .map_err(crate::l10n::render_client_error)
    }
    fn providers(&self, request: runtime::providers::Request) -> Result<runtime::Response, String> {
        self.connect_with_capability("providers", "providers")?
            .call(Action::Providers { request })
            .map_err(crate::l10n::render_client_error)
    }
    fn link_check(
        &self,
        request: runtime::link_check::Request,
    ) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("linkChecks"));
        }
        self.connect_with_capability("linkChecks", "linkChecks")?
            .call(Action::LinkCheck { request })
            .map_err(crate::l10n::render_client_error)
    }
    fn dns_records(
        &self,
        request: runtime::dns_records::Request,
    ) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("dnsRecords"));
        }
        self.connect_with_capability("dnsRecords", "dnsRecords")?
            .call(Action::DnsRecords { request })
            .map_err(crate::l10n::render_client_error)
    }
    fn dns_quality(&self, query: runtime::dns_quality::Query) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("dnsQuality"));
        }
        self.connect_with_capability("dnsQualityStatistics", "dnsQuality")?
            .call(Action::DnsQuality { query })
            .map_err(crate::l10n::render_client_error)
    }
    fn dns_query(&self, name: String, kind: Option<String>) -> Result<Option<String>, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("dnsQuery"));
        }
        Ok(self.call_action(Action::Lookup { name, kind })?.answer)
    }
    fn reset_dns_quality(&self) -> Result<(), String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("dnsQuality"));
        }
        runtime::measurement::decode(
            self.connect_with_capability("dnsQualityReset", "resetDnsQuality")?
                .call(Action::ResetDnsQuality)
                .map_err(crate::l10n::render_client_error)?,
        )
    }
    fn reset_quality(&self) -> Result<(), String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("quality"));
        }
        runtime::measurement::decode::<()>(
            self.connect_with_capability("qualityReset", "resetQuality")?
                .call(Action::ResetQuality)
                .map_err(crate::l10n::render_client_error)?,
        )
    }
    fn quality(&self, query: runtime::quality::Query) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("quality"));
        }
        self.connect_with_capability("qualityStatistics", "quality")?
            .call(Action::Quality { query })
            .map_err(crate::l10n::render_client_error)
    }
    fn measure(&self, request: runtime::measurement::Request) -> Result<runtime::Response, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return Err(crate::l10n::vpn_unsupported("latencyTest"));
        }
        self.connect_with_capability("measurements", "latencyTest")?
            .call(Action::Measure { request })
            .map_err(crate::l10n::render_client_error)
    }

    fn status(&self) -> Result<RuntimeStatus, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return self.vpn.status();
        }
        self.transparent_status()
    }

    #[cfg(target_os = "linux")]
    fn set_capture_mode(&self, mode: &str) -> Result<RuntimeStatus, String> {
        let status = self.transparent_status()?;
        if mode == "transparent" && status.backend == "linux" {
            Ok(status)
        } else {
            Err(crate::l10n::text("common.unconfiguredCaptureMode"))
        }
    }

    fn set_enabled(
        &self,
        enabled: bool,
        config: Option<engine::ProxyConfig>,
        expected_revision: Option<u64>,
        expected_instance: Option<String>,
    ) -> Result<RuntimeStatus, String> {
        #[cfg(windows)]
        let _guard = self.mutation.lock().unwrap();
        #[cfg(windows)]
        if self.vpn.selected() {
            return self.vpn.change(
                if enabled { "Enable" } else { "Disable" },
                config.as_ref(),
                expected_revision,
                expected_instance,
            );
        }
        let client = self.connect()?;
        let status = client.status().map_err(crate::l10n::render_client_error)?;
        match runtime::toggle_action(
            &status,
            enabled,
            config,
            expected_revision,
            expected_instance,
        )? {
            Some(action) => Ok(client
                .call(action)
                .map_err(crate::l10n::render_client_error)?
                .status),
            None => Ok(status),
        }
    }

    fn saved_config(&self) -> Result<Option<engine::ProxyConfig>, String> {
        #[cfg(windows)]
        if self.vpn.selected() {
            return self.vpn.config();
        }
        Ok(self.call_action(Action::Config)?.config)
    }

    fn apply(
        &self,
        config: engine::ProxyConfig,
        expected_revision: Option<u64>,
        expected_instance: Option<String>,
    ) -> Result<RuntimeStatus, String> {
        #[cfg(windows)]
        let _guard = self.mutation.lock().unwrap();
        #[cfg(windows)]
        if self.vpn.selected() {
            return self
                .vpn
                .change("Apply", Some(&config), expected_revision, expected_instance);
        }
        let client = self.connect()?;
        let status = client.status().map_err(crate::l10n::render_client_error)?;
        let action = runtime::apply_action(&status, config, expected_revision, expected_instance)?;
        Ok(client
            .call(action)
            .map_err(crate::l10n::render_client_error)?
            .status)
    }

    #[cfg(windows)]
    fn set_capture_mode(&self, mode: &str) -> Result<RuntimeStatus, String> {
        let _guard = self.mutation.lock().unwrap();
        let vpn = match mode {
            "vpn" => true,
            "transparent" => false,
            _ => return Err(crate::l10n::text("common.invalidCaptureMode")),
        };
        if vpn == self.vpn.selected() {
            return self.status();
        }
        if vpn {
            let target = self.vpn.status()?;
            if !target.can_toggle {
                return Err(crate::l10n::render_status_message(&target));
            }
            let source = self.transparent_status()?;
            let client = RuntimeClient::discover().ok();
            let config = client
                .as_ref()
                .map(|c| c.call(Action::Config))
                .transpose()?
                .and_then(|r| r.config);
            if let Some(config) = &config {
                crate::windows_vpn::Vpn::validate(config)?;
            }
            if source.enabled {
                client
                    .as_ref()
                    .ok_or_else(|| crate::l10n::text("runtime.notRunning"))?
                    .call(Action::Disable {
                        expected_revision: source.revision,
                    })?;
            }
            let result = (|| {
                let status = if source.enabled {
                    self.vpn.change("Enable", config.as_ref(), None, None)?
                } else if let Some(config) = &config {
                    self.vpn.change("Apply", Some(config), None, None)?
                } else {
                    target
                };
                self.vpn.select(true)?;
                Ok(status)
            })();
            if result.is_err() && source.enabled {
                let rollback = self.vpn.change("Disable", None, None, None).and_then(|_| {
                    let c = client.as_ref().unwrap();
                    c.call(Action::Enable {
                        config,
                        expected_revision: c.status()?.revision,
                    })
                    .map(|_| ())
                    .map_err(String::from)
                });
                if let Err(error) = rollback {
                    return Err(crate::l10n::format(
                        "common.modeSwitchRestoreFailed",
                        &[("detail", &error)],
                    ));
                }
            }
            result
        } else {
            let source = self.vpn.status()?;
            let config = self.vpn.config()?;
            let client = self.connect()?;
            self.vpn.change("Disable", None, None, None)?;
            let result = (|| {
                let status = client.status()?;
                let action = if source.enabled {
                    Action::Enable {
                        config: config.clone(),
                        expected_revision: status.revision,
                    }
                } else if let Some(config) = config.clone() {
                    Action::Apply {
                        config,
                        expected_revision: status.revision,
                    }
                } else {
                    self.vpn.select(false)?;
                    return Ok(status);
                };
                let status = client.call(action)?.status;
                self.vpn.select(false)?;
                Ok(status)
            })();
            if result.is_err() && source.enabled {
                let rollback = client
                    .status()
                    .and_then(|s| {
                        client.call(Action::Disable {
                            expected_revision: s.revision,
                        })
                    })
                    .map_err(String::from)
                    .and_then(|_| self.vpn.change("Enable", config.as_ref(), None, None));
                if let Err(error) = rollback {
                    return Err(crate::l10n::format(
                        "common.modeSwitchRestoreFailed",
                        &[("detail", &error)],
                    ));
                }
            }
            result
        }
    }

    fn subscribe_logs(&self, channel: Channel<ProxyLogEvent>) -> Result<u64, String> {
        let id = self.next_subscription.fetch_add(1, Ordering::Relaxed);
        self.subscribers.lock().unwrap().insert(id, channel);
        Ok(id)
    }

    fn unsubscribe_logs(&self, id: u64) {
        self.subscribers.lock().unwrap().remove(&id);
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.local.get_mut().unwrap().take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_bridge_owns_runtime_and_shutdown_leaves_external_hosts_running() {
        let id = session::instance_id();
        let directory = std::env::temp_dir().join(format!("cage-desktop-local-{id}"));
        let storage = runtime::Storage::in_directory(&directory);
        let config = serde_json::from_str(r#"{"rules":["MATCH,DIRECT"]}"#).unwrap();
        runtime::save_state(
            &storage,
            &runtime::SavedState {
                revision: 0,
                enabled: false,
                config: Some(config),
            },
        )
        .unwrap();
        #[cfg(windows)]
        let endpoint = format!(r"\\.\pipe\cage-desktop-test-{id}");
        #[cfg(unix)]
        let endpoint = directory
            .join("control.sock")
            .to_string_lossy()
            .into_owned();
        let bridge = Bridge::with_paths(directory.clone(), directory.clone()).unwrap();
        let client = bridge
            .start_local(&mut bridge.local.lock().unwrap(), endpoint.clone())
            .unwrap();
        let status = client.status().unwrap();
        assert!(!status.enabled);
        assert_eq!(status.backend, "listeners");
        assert!(
            status
                .capabilities
                .iter()
                .any(|name| name == "measurements")
        );
        assert!(
            status
                .capabilities
                .iter()
                .any(|name| name == "connectionHistory")
        );
        let controller = bridge
            .local
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .controller
            .clone();
        client.call(Action::Shutdown).unwrap();
        for _ in 0..2 {
            let stopped = bridge.transparent_status().unwrap();
            assert!(!stopped.enabled);
            assert!(stopped.can_toggle);
            assert_eq!(stopped.instance_id, status.instance_id);
        }
        bridge.shutdown();
        assert!(runtime::stopped(&controller.shutdown));
        assert!(matches!(client.status(), Err(ClientError::NotRunning)));
        assert!(bridge.connect().is_err());
        drop(controller);
        // An unowned host, such as the installed service, survives UI shutdown.
        let mut external =
            proxy_host::Host::start(storage, endpoint, None, proxy_host::BuildInfo::default())
                .unwrap();
        bridge.shutdown();
        assert!(!runtime::stopped(&external.controller.shutdown));
        assert!(client.status().is_ok());
        external.shutdown().unwrap();
        drop(external);
        drop(bridge);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
