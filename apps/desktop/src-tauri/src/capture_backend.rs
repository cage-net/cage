//! Switches between platform capture and the local inbound host behind a single entry point for proxy toggles and config applies.
use crate::{
    backend::{Backend, ProxyLogEvent, Shared},
    bridge::Bridge,
    capture_settings::{self, Choices, Mode, Settings},
};
use engine::ProxyConfig;
use runtime::RuntimeStatus;
use serde::Serialize;
use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tauri::ipc::Channel;

pub struct CaptureBackend {
    legacy: Shared,
    local: Arc<Bridge>,
    preferences: Arc<RwLock<Settings>>,
    path: PathBuf,
    proxy_journal: PathBuf,
    _settings_lock: std::fs::File,
    recovered: Mutex<bool>,
    mutation: Mutex<()>,
    log_id: AtomicU64,
    log_subscriptions: Mutex<HashMap<u64, (Shared, u64)>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStatus {
    settings: Settings,
    choices: Choices,
    supported: Vec<Mode>,
}

impl CaptureBackend {
    pub fn new(legacy: Shared, directory: &Path) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
        let settings_lock = std::fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join("capture-settings.lock"))
            .map_err(|error| error.to_string())?;
        settings_lock
            .try_lock()
            .map_err(|_| crate::l10n::text("capture.lockBusy"))?;
        let path = directory.join("capture-settings.json");
        let preferences = Arc::new(RwLock::new(read(&path)?));
        let capture_directory = directory.join("capture");
        let proxy_journal = capture_directory.join("system-proxy-recovery");
        let local = Bridge::managed(capture_directory, preferences.clone())?;
        Ok(Arc::new(Self {
            legacy,
            local,
            preferences,
            path,
            proxy_journal,
            _settings_lock: settings_lock,
            recovered: Mutex::new(false),
            mutation: Mutex::new(()),
            log_id: AtomicU64::new(0),
            log_subscriptions: Mutex::new(HashMap::new()),
        }))
    }

    fn active(&self) -> Shared {
        self.backend(self.preferences.read().unwrap().mode)
    }

    fn recover(&self) -> Result<(), String> {
        let mut recovered = self.recovered.lock().unwrap();
        if !*recovered {
            crate::capture_platform::recover_system_proxy(&self.proxy_journal)?;
            *recovered = true;
        }
        Ok(())
    }

    fn backend(&self, mode: Option<Mode>) -> Shared {
        if mode.is_some_and(Mode::is_local) {
            self.local.clone()
        } else {
            self.legacy.clone()
        }
    }

    pub fn capture_status(&self, config: &ProxyConfig) -> Result<CaptureStatus, String> {
        let mut supported = vec![Mode::Transparent];
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            supported.push(Mode::Vpn);
        }
        if cfg!(feature = "tun") {
            supported.push(Mode::Tun);
        }
        supported.push(Mode::SystemProxy);
        Ok(CaptureStatus {
            settings: self.preferences.read().unwrap().clone(),
            choices: capture_settings::choices(config)?,
            supported,
        })
    }

    pub fn set_capture_settings(
        &self,
        next: Settings,
        config: ProxyConfig,
    ) -> Result<RuntimeStatus, String> {
        self.recover()?;
        let _mutation = self.mutation.lock().unwrap();
        let previous = self.preferences.read().unwrap().clone();
        let mode = next
            .mode
            .ok_or_else(|| crate::l10n::text("capture.selectMode"))?;
        if !self.capture_status(&config)?.supported.contains(&mode) {
            return Err(crate::l10n::text("capture.modeUnsupported"));
        }
        #[cfg(windows)]
        if mode == Mode::Transparent && !maintenance::windows::netfilter::inspect_status().installed
        {
            return Err(crate::l10n::text("capture.netfilterRequired"));
        }
        if previous == next {
            return self.status();
        }

        let old_backend = self.backend(previous.mode);
        let old_status = old_backend.status()?;
        let old_mode = previous.mode.unwrap_or_else(|| infer_mode(&old_status));
        let old_enabled = old_status.enabled || old_status.phase == "error";
        let old_config = if old_enabled {
            old_backend.saved_config()?
        } else {
            None
        };
        let new_backend = self.backend(Some(mode));
        if mode == Mode::SystemProxy
            && !next.system_proxy.exclude.iter().all(|host| {
                !host.is_empty() && !host.chars().any(|ch| ch.is_control() || ch == ';')
            })
        {
            return Err(crate::l10n::text("capture.invalidProxyBypass"));
        }

        let changes_host = old_mode.is_local() || mode.is_local();
        if changes_host && old_enabled {
            disable(&*old_backend)?;
        }
        let result = (|| {
            if old_mode.is_local() && !mode.is_local() {
                self.local.release_local()?;
            }
            *self.preferences.write().unwrap() = next.clone();
            if changes_host && !mode.is_local() {
                crate::connections::clear_runtime_client();
            }
            let mut status = if mode.is_local() {
                new_backend.status()?
            } else {
                self.legacy.set_capture_mode(mode.name())?
            };
            if status.phase == "approval_required" {
                return Err(crate::l10n::render_status_message(&status));
            }
            if changes_host && old_enabled {
                status = enable(&*new_backend, Some(config))?;
            }
            write(&self.path, &next)?;
            Ok(display_status(status, Some(mode)))
        })();
        match result {
            Ok(status) => Ok(status),
            Err(error) => {
                let mut rollback_errors = Vec::new();
                if changes_host && let Err(rollback) = disable(&*new_backend) {
                    rollback_errors.push(rollback);
                }
                if mode.is_local()
                    && !old_mode.is_local()
                    && let Err(rollback) = self.local.release_local()
                {
                    rollback_errors.push(rollback);
                }
                *self.preferences.write().unwrap() = previous;
                if !old_mode.is_local() {
                    crate::connections::clear_runtime_client();
                    if !mode.is_local()
                        && let Err(rollback) = self.legacy.set_capture_mode(old_mode.name())
                    {
                        rollback_errors.push(rollback);
                    }
                }
                if old_enabled
                    && changes_host
                    && rollback_errors.is_empty()
                    && let Err(rollback) = enable(&*old_backend, old_config)
                {
                    rollback_errors.push(rollback);
                }
                if rollback_errors.is_empty() {
                    Err(error)
                } else {
                    Err(crate::l10n::format(
                        "capture.rollbackFailed",
                        &[
                            ("error", &error),
                            (
                                "detail",
                                &rollback_errors.join(&crate::l10n::text("common.separator")),
                            ),
                        ],
                    ))
                }
            }
        }
    }
}

fn infer_mode(status: &RuntimeStatus) -> Mode {
    match status.backend.as_str() {
        "macos-packet" | "windows-vpn" => Mode::Vpn,
        _ => Mode::Transparent,
    }
}

fn display_status(mut status: RuntimeStatus, mode: Option<Mode>) -> RuntimeStatus {
    if let Some(mode) = mode.filter(|mode| mode.is_local()) {
        status.backend = mode.name().into();
    }
    status
}

fn disable(backend: &dyn Backend) -> Result<(), String> {
    let status = backend.set_enabled(false, None, None, None)?;
    if status.enabled || matches!(status.phase.as_str(), "error" | "approval_required") {
        return Err(crate::l10n::render_status_message(&status));
    }
    Ok(())
}

fn enable(backend: &dyn Backend, config: Option<ProxyConfig>) -> Result<RuntimeStatus, String> {
    let status = backend.set_enabled(true, config, None, None)?;
    if !status.enabled || matches!(status.phase.as_str(), "error" | "approval_required") {
        return Err(crate::l10n::render_status_message(&status));
    }
    Ok(status)
}

fn read(path: &Path) -> Result<Settings, String> {
    match std::fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|error| {
                crate::l10n::format("capture.settingsInvalid", &[("detail", &error.to_string())])
            })
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(error) => Err(crate::l10n::format(
            "capture.settingsReadFailed",
            &[("detail", &error.to_string())],
        )),
    }
}

fn write(path: &Path, settings: &Settings) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| crate::l10n::text("capture.settingsDirUnavailable"))?;
    std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
    serde_json::to_writer_pretty(file.as_file_mut(), settings)
        .map_err(|error| error.to_string())?;
    file.write_all(b"\n").map_err(|error| error.to_string())?;
    file.as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    file.persist(path).map_err(|error| error.to_string())?;
    Ok(())
}

macro_rules! forward {
    ($($name:ident($($argument:ident: $arg_type:ty),*) -> $output:ty;)*) => {
        $(
            fn $name(&self, $($argument: $arg_type),*) -> $output {
                self.active().$name($($argument),*)
            }
        )*
    };
}

impl Backend for CaptureBackend {
    fn status(&self) -> Result<RuntimeStatus, String> {
        self.recover()?;
        let mode = self.preferences.read().unwrap().mode;
        self.backend(mode)
            .status()
            .map(|status| display_status(status, mode))
    }

    fn set_enabled(
        &self,
        enabled: bool,
        config: Option<ProxyConfig>,
        expected_revision: Option<u64>,
        expected_instance: Option<String>,
    ) -> Result<RuntimeStatus, String> {
        self.recover()?;
        let _mutation = self.mutation.lock().unwrap();
        let mode = self.preferences.read().unwrap().mode;
        self.backend(mode)
            .set_enabled(enabled, config, expected_revision, expected_instance)
            .map(|status| display_status(status, mode))
    }

    fn apply(
        &self,
        config: ProxyConfig,
        expected_revision: Option<u64>,
        expected_instance: Option<String>,
    ) -> Result<RuntimeStatus, String> {
        let _mutation = self.mutation.lock().unwrap();
        let mode = self.preferences.read().unwrap().mode;
        self.backend(mode)
            .apply(config, expected_revision, expected_instance)
            .map(|status| display_status(status, mode))
    }

    fn shutdown(&self) {
        let _mutation = self.mutation.lock().unwrap();
        self.local.shutdown();
        self.legacy.shutdown();
    }

    fn subscribe_logs(&self, channel: Channel<ProxyLogEvent>) -> Result<u64, String> {
        let active = self.active();
        let subscription = active.subscribe_logs(channel)?;
        let id = self.log_id.fetch_add(1, Ordering::Relaxed);
        self.log_subscriptions
            .lock()
            .unwrap()
            .insert(id, (active, subscription));
        Ok(id)
    }

    fn unsubscribe_logs(&self, id: u64) {
        if let Some((backend, subscription)) = self.log_subscriptions.lock().unwrap().remove(&id) {
            backend.unsubscribe_logs(subscription);
        }
    }

    forward! {
        set_management_password(password: String) -> Result<(), String>;
        providers(request: runtime::providers::Request) -> Result<runtime::Response, String>;
        rule_usage(request: runtime::rule_usage::Request) -> Result<runtime::Response, String>;
        application_usage(request: runtime::usage::Request) -> Result<runtime::Response, String>;
        runtime_events(request: runtime::events::Request) -> Result<runtime::Response, String>;
        tls_capture(request: serde_json::Value) -> Result<runtime::Response, String>;
        network_diagnostics(request: serde_json::Value) -> Result<runtime::Response, String>;
        link_check(request: runtime::link_check::Request) -> Result<runtime::Response, String>;
        dns_records(request: runtime::dns_records::Request) -> Result<runtime::Response, String>;
        dns_quality(request: runtime::dns_quality::Query) -> Result<runtime::Response, String>;
        dns_query(name: String, kind: Option<String>) -> Result<Option<String>, String>;
        reset_dns_quality() -> Result<(), String>;
        reset_quality() -> Result<(), String>;
        history(request: runtime::history::Request) -> Result<runtime::history::Page, String>;
        quality(query: runtime::quality::Query) -> Result<runtime::Response, String>;
        measure(request: runtime::measurement::Request) -> Result<runtime::Response, String>;
        log_settings(level: Option<runtime::logging::LogLevel>) -> Result<runtime::logging::Settings, String>;
        read_runtime_logs() -> Result<String, String>;
        memory_usage() -> Result<runtime::memory::Snapshot, String>;
        data_usage() -> Result<runtime::DataUsage, String>;
        saved_config() -> Result<Option<ProxyConfig>, String>;
        validate(config: &ProxyConfig) -> Result<(), String>;
        dns_status() -> Result<bool, String>;
        set_dns_enabled(enabled: bool) -> Result<bool, String>;
        app_icon(path: &str) -> Option<String>;
    }
}
