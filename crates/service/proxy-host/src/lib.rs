//! Shared proxy host for the CLI, system service, and desktop portable mode; UI-independent.
#[cfg(all(windows, feature = "netfilter"))]
use engine::LiveEngine;
use engine::{BackendKind, ProxyConfig};
pub use runtime::BuildInfo;
use runtime::{ControlServer, Controller, Storage};
use std::sync::Arc;
#[cfg(all(windows, feature = "netfilter"))]
use std::sync::atomic::AtomicBool;

pub const NETFILTER_SUPPORTED: bool = cfg!(all(windows, feature = "netfilter"));

pub fn build_features() -> Vec<&'static str> {
    let mut features = server::build_features();
    features.extend(control::build_features());
    if NETFILTER_SUPPORTED {
        features.push("netfilter");
    }
    features.sort_unstable();
    features.dedup();
    features
}

fn merge_build_info(mut build: BuildInfo) -> BuildInfo {
    for feature in build_features() {
        if !build.features.iter().any(|existing| existing == feature) {
            build.features.push(feature.into());
        }
    }
    build.features.sort();
    build.features.dedup();
    build
}

/// Without an enabled driver declaration, the service only opens configured listeners.
pub fn default_backend() -> BackendKind {
    BackendKind::Listeners
}

#[cfg(all(windows, feature = "netfilter"))]
fn serve_windows_backend(
    config: ProxyConfig,
    live: LiveEngine,
    stop: Arc<AtomicBool>,
    ready: runtime::Ready,
) -> Result<(), String> {
    let backend_config = config.clone();
    let backend_live = live.clone();
    let backend_stop = stop.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(server::serve_with_capture(
        config,
        live,
        stop,
        Some(ready),
        move |ready| {
            windows_capture::netfilter::serve_live(
                backend_config,
                backend_live,
                backend_stop,
                ready,
            )
        },
    ))
}

/// Owns the local control endpoint, HTTP endpoint, and proxy controller; stops the proxy on drop while preserving the persisted switch state.
/// Both construction and drop are blocking and must be called outside an async runtime.
pub struct Host {
    pub controller: Arc<Controller>,
    endpoint: String,
    server: Option<ControlServer>,
    http: Option<Arc<control::Endpoint>>,
    closed: bool,
}

impl Host {
    pub fn start(
        storage: Storage,
        endpoint: String,
        allowed_sid: Option<String>,
        build: BuildInfo,
    ) -> Result<Self, String> {
        Self::start_with_backend(storage, endpoint, allowed_sid, build, default_backend())
    }

    /// Allows callers to pick a fallback inbound backend for portable instances without a configured capture mode.
    pub fn start_with_backend(
        storage: Storage,
        endpoint: String,
        allowed_sid: Option<String>,
        build: BuildInfo,
        fallback: BackendKind,
    ) -> Result<Self, String> {
        // Capture backend and scope are read only at startup.
        let saved = runtime::load_state(&storage)?;
        let configured = saved
            .config
            .as_ref()
            .map(ProxyConfig::effective)
            .transpose()?;
        let backend_kind = match configured
            .as_ref()
            .and_then(|config| config.backend.as_deref())
        {
            Some(name) => BackendKind::from_name(name).ok_or("Invalid capture backend in configuration file")?,
            None => fallback,
        };
        if !matches!(
            backend_kind,
            BackendKind::Listeners | BackendKind::Linux | BackendKind::Netfilter
        ) {
            return Err("Invalid capture backend in configuration file".into());
        }
        #[cfg(not(windows))]
        if backend_kind == BackendKind::Netfilter {
            return Err("Windows capture is only supported on Windows".into());
        }
        #[cfg(not(target_os = "linux"))]
        if backend_kind == BackendKind::Linux {
            return Err("Linux capture is only supported on Linux".into());
        }
        if backend_kind == BackendKind::Linux
            && configured
                .as_ref()
                .is_none_or(|config| config.capture.is_none())
        {
            return Err("Linux capture requires a capture section in the configuration file".into());
        }
        #[cfg(not(all(windows, feature = "netfilter")))]
        if backend_kind == BackendKind::Netfilter {
            return Err("NetFilter capture requires a Windows background service built with NetFilter support".into());
        }
        let backend: Arc<runtime::Backend> = Arc::new(move |config, live, stop, ready| {
            let config = config.effective()?.into_owned();
            #[cfg(all(windows, feature = "netfilter"))]
            if backend_kind == BackendKind::Netfilter {
                return serve_windows_backend(config, live, stop, ready);
            }
            let capture = config
                .capture
                .clone()
                .filter(|_| backend_kind == BackendKind::Linux);
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(server::serve(
                config,
                capture.as_ref(),
                Some(live),
                stop,
                Some(ready),
            ))
        });

        let controller = Controller::new_with_backend_and_build(
            storage,
            backend,
            backend_kind,
            merge_build_info(build),
        )?;
        Self::start_controller(endpoint, allowed_sid, controller)
    }

    pub fn start_managed(
        storage: Storage,
        endpoint: String,
        allowed_sid: Option<String>,
        build: BuildInfo,
        backend: Arc<runtime::Backend>,
    ) -> Result<Self, String> {
        let controller =
            Controller::new_with_managed_backend(storage, backend, merge_build_info(build))?;
        Self::start_controller(endpoint, allowed_sid, controller)
    }

    fn start_controller(
        endpoint: String,
        allowed_sid: Option<String>,
        controller: Arc<Controller>,
    ) -> Result<Self, String> {
        // Acquire exclusive ownership of the control endpoint before restoring capture.
        let server = ControlServer::start(endpoint.clone(), controller.clone(), allowed_sid)?;
        // The HTTP control endpoint binds per config; port conflicts do not block the proxy and are retried on config apply.
        let http = control::Endpoint::attach(&controller)
            .inspect_err(|error| tracing::warn!("HTTP control endpoint did not start: {error}"))
            .ok();

        let host = Self {
            controller,
            endpoint,
            server: Some(server),
            http,
            closed: false,
        };
        host.controller.restore()?;
        Ok(host)
    }

    pub fn client(&self) -> runtime::RuntimeClient {
        runtime::RuntimeClient::new(self.endpoint.clone())
    }

    /// Returns stopped status to the UI even after the control endpoint has closed.
    pub fn status(&self) -> runtime::RuntimeStatus {
        self.controller
            .handle(runtime::Request {
                protocol_version: runtime::PROTOCOL_VERSION,
                request_id: "host-status".into(),
                action: runtime::Action::Status,
            })
            .status
    }

    pub fn failure(&self) -> Option<String> {
        if self.server.as_ref().is_some_and(ControlServer::is_finished) {
            return Some("Background control endpoint stopped unexpectedly".into());
        }
        if self.http.as_ref().is_some_and(|http| http.is_finished()) {
            return Some("HTTP control endpoint stopped unexpectedly".into());
        }
        self.controller.failure()
    }

    pub fn shutdown(&mut self) -> Result<(), String> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let result = self.controller.shutdown();
        // Finish proxy teardown before releasing the local control endpoint.
        self.server.take();
        self.http.take();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(engine::release_memory_devices());
        result
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod tests;
