//! Shared state sampling and proxy toggling for the menu bar and system tray.
//!
//! The sampler reads only status and rate statistics (not the connection list); it polls every second
//! while the proxy is enabled or transitioning, slows down while idle, and triggers an immediate sample after toggling.
use crate::backend::Shared;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::thread::Thread;
use std::time::{Duration, Instant};

/// Polling interval when the proxy is disabled and idle; no rates are shown, only external toggle changes need tracking.
const IDLE_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub status: Option<runtime::RuntimeStatus>,
    /// Upload and download rates; populated only after two consecutive samples from the same running instance while enabled.
    pub upload: Option<u64>,
    pub download: Option<u64>,
    #[cfg(target_os = "macos")]
    #[serde(skip)]
    pub active_connections: Option<u64>,
    /// Last 60 `[download, upload]` rate samples for the tray panel sparkline; missing values are recorded as zero.
    pub history: Vec<[u64; 2]>,
    pub busy: bool,
    pub can_toggle: bool,
    pub error: Option<String>,
}

pub struct Monitor {
    backend: Shared,
    config: Mutex<Option<engine::ProxyConfig>>,
    view: Mutex<View>,
    sampler: OnceLock<Thread>,
    busy: AtomicBool,
    stopped: AtomicBool,
    /// Invoked on toggle failure; each platform decides how to surface the error.
    on_error: Box<dyn Fn(String) + Send + Sync>,
}

impl Monitor {
    /// Starts the sampling thread and invokes `render` with the latest view after each sample.
    pub fn start(
        backend: Shared,
        on_error: impl Fn(String) + Send + Sync + 'static,
        render: impl Fn(&View) + Send + 'static,
    ) -> Arc<Self> {
        let monitor = Arc::new(Self {
            backend,
            config: Mutex::new(None),
            view: Mutex::new(View::default()),
            sampler: OnceLock::new(),
            busy: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            on_error: Box::new(on_error),
        });
        let sampler = monitor.clone();
        let thread = std::thread::spawn(move || {
            let mut previous_instance = None;
            while !sampler.stopped.load(Ordering::Relaxed) {
                let started = Instant::now();
                let status = sampler.backend.status();
                let (snapshot, available) = crate::connections::summary();
                let mut view = sampler.view.lock().unwrap();
                match status {
                    Ok(status) => {
                        if view.status.is_none() {
                            view.error = None;
                        }
                        let available = available && status.phase == "connected";
                        // The first sample from a new instance has no prior baseline, so rates are always zero and shown as unavailable.
                        let valid =
                            available && previous_instance.as_ref() == Some(&status.instance_id);
                        previous_instance = available.then(|| status.instance_id.clone());
                        view.upload = valid.then_some(snapshot.stats.upload_speed);
                        view.download = valid.then_some(snapshot.stats.download_speed);
                        #[cfg(target_os = "macos")]
                        {
                            view.active_connections = available.then_some(snapshot.stats.active_proxied_connections);
                        }
                        view.status = Some(status);
                    }
                    Err(error) => {
                        previous_instance = None;
                        view.status = None;
                        view.upload = None;
                        view.download = None;
                        #[cfg(target_os = "macos")]
                        {
                            view.active_connections = None;
                        }
                        view.error = Some(error);
                    }
                }
                let sample = [view.download.unwrap_or(0), view.upload.unwrap_or(0)];
                if view.history.len() >= 60 {
                    view.history.remove(0);
                }
                view.history.push(sample);
                let interval = match &view.status {
                    Some(status) if !status.enabled && status.phase == "disconnected" => {
                        IDLE_INTERVAL
                    }
                    _ => Duration::from_secs(1),
                };
                drop(view);
                render(&sampler.view());
                std::thread::park_timeout(interval.saturating_sub(started.elapsed()));
            }
        });
        let _ = monitor.sampler.set(thread.thread().clone());
        monitor
    }

    /// Menu toggles reuse the configuration currently being edited in the main window.
    pub fn set_config(&self, config: engine::ProxyConfig) {
        *self.config.lock().unwrap() = Some(config);
    }

    pub fn view(&self) -> View {
        let mut view = self.view.lock().unwrap().clone();
        view.busy = self.busy.load(Ordering::SeqCst);
        view.can_toggle = !view.busy
            && view.status.as_ref().is_some_and(|status| {
                status.can_toggle && (status.enabled || self.config.lock().unwrap().is_some())
            });
        view
    }

    /// Toggles the proxy based on the most recent sampled state; ignores duplicate requests while a toggle is in flight.
    pub fn toggle(self: &Arc<Self>) {
        if self.busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let observed = self.view.lock().unwrap().status.clone();
        let config = self.config.lock().unwrap().clone();
        self.view.lock().unwrap().error = None;
        let monitor = self.clone();
        std::thread::spawn(move || {
            let result = match observed {
                Some(status) if status.can_toggle => monitor.backend.set_enabled(
                    !status.enabled,
                    if status.enabled { None } else { config },
                    Some(status.revision),
                    Some(status.instance_id),
                ),
                _ => Err(crate::l10n::strings().cannot_toggle.into()),
            };
            let mut view = monitor.view.lock().unwrap();
            match result {
                Ok(status) => {
                    if matches!(
                        status.phase.as_str(),
                        "error" | "unavailable" | "approval_required"
                    ) {
                        view.error = Some(crate::l10n::render_status_message(&status));
                    }
                    view.status = Some(status);
                }
                Err(error) => view.error = Some(error),
            }
            let error = view.error.clone();
            drop(view);
            monitor.busy.store(false, Ordering::SeqCst);
            if let Some(sampler) = monitor.sampler.get() {
                sampler.unpark();
            }
            if let Some(error) = error {
                (monitor.on_error)(error);
            }
        });
    }

    pub fn refresh(&self) {
        if let Some(sampler) = self.sampler.get() {
            sampler.unpark();
        }
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}

/// Visual emphasis for the menu bar and system tray icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Appearance {
    Inactive = 0,
    Active = 1,
    Warning = 2,
}

pub fn appearance(view: &View) -> Appearance {
    match view.status.as_ref() {
        None => Appearance::Warning,
        Some(status)
            if matches!(
                status.phase.as_str(),
                "error" | "unavailable" | "approval_required"
            ) =>
        {
            Appearance::Warning
        }
        Some(status) if status.enabled => Appearance::Active,
        Some(_) => Appearance::Inactive,
    }
}

pub fn status_label(status: &runtime::RuntimeStatus) -> &'static str {
    let s = crate::l10n::strings();
    match status.phase.as_str() {
        "connecting" => s.status_connecting,
        "disconnecting" => s.status_disconnecting,
        "approval_required" => s.status_approval_required,
        "error" => s.status_error,
        "unavailable" => s.status_not_available,
        _ if status.enabled => s.status_proxy_on,
        _ => s.status_proxy_off,
    }
}

pub fn format_speed(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = "B/s";
    for next in ["KB/s", "MB/s", "GB/s", "TB/s"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if value >= 100.0 || unit == "B/s" {
        format!("{value:.0} {unit}")
    } else {
        format!("{value:.1} {unit}")
    }
}

#[cfg(test)]
mod tests {
    use super::{Appearance, View, appearance, format_speed};

    fn status_with(phase: &str, enabled: bool) -> runtime::RuntimeStatus {
        serde_json::from_value(serde_json::json!({
            "protocolVersion": 1,
            "backendVersion": "0.0.0",
            "instanceId": "test",
            "revision": 1,
            "enabled": enabled,
            "phase": phase,
            "backend": "windows",
            "canToggle": true,
            "message": "",
            "capabilities": []
        }))
        .unwrap()
    }

    #[test]
    fn menu_speed_units_and_bounds() {
        assert_eq!(format_speed(0), "0 B/s");
        assert_eq!(format_speed(1023), "1023 B/s");
        assert_eq!(format_speed(1024), "1.0 KB/s");
        assert_eq!(format_speed(1536 * 1024), "1.5 MB/s");
        assert_eq!(format_speed(u64::MAX), "16777216 TB/s");
    }

    #[test]
    fn appearance_maps_status_phases() {
        assert_eq!(appearance(&View::default()), Appearance::Warning);
        for phase in ["error", "unavailable", "approval_required"] {
            assert_eq!(
                appearance(&View {
                    status: Some(status_with(phase, true)),
                    ..View::default()
                }),
                Appearance::Warning
            );
            assert_eq!(
                appearance(&View {
                    status: Some(status_with(phase, false)),
                    ..View::default()
                }),
                Appearance::Warning
            );
        }
        assert_eq!(
            appearance(&View {
                status: Some(status_with("connected", true)),
                ..View::default()
            }),
            Appearance::Active
        );
        assert_eq!(
            appearance(&View {
                status: Some(status_with("connecting", true)),
                ..View::default()
            }),
            Appearance::Active
        );
        assert_eq!(
            appearance(&View {
                status: Some(status_with("disconnected", false)),
                ..View::default()
            }),
            Appearance::Inactive
        );
        assert_eq!(
            appearance(&View {
                status: Some(status_with("disconnecting", false)),
                ..View::default()
            }),
            Appearance::Inactive
        );
    }
}
