mod configuration;
mod request;
#[cfg(test)]
mod tests;

#[cfg(feature = "connection-history")]
use crate::history;
use crate::{
    PROTOCOL_VERSION, Response, RuntimeStatus, SavedState, Storage, VERSION, diagnostics,
    dns_quality, dns_records, egress, events, group_health, link_check, load_state,
    management_auth, measurement, providers, quality, rule_usage, save_state, stopped,
    traffic_rates, usage,
};
use configuration::assign_quality_ids;
use engine::{BackendKind, Engine, LiveEngine, ProxyConfig};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    sync::{Arc, Mutex, OnceLock, atomic::Ordering, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};

pub type Ready = mpsc::SyncSender<()>;
pub type Backend =
    dyn Fn(ProxyConfig, LiveEngine, Arc<AtomicBool>, Ready) -> Result<(), String> + Send + Sync;

pub struct Worker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Result<(), String>>>,
}
impl Worker {
    fn stop(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        self.handle
            .take()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("Proxy thread exited abnormally".into()))
            })
            .unwrap_or(Ok(()))
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

pub(super) struct State {
    pub(super) saved: SavedState,
    pub(super) live: Option<LiveEngine>,
    worker: Option<Worker>,
    error: Option<String>,
    replies: VecDeque<(String, String, Response)>,
}

/// Reconciles the HTTP control listener with the configuration; no-op when settings are unchanged.
pub trait Listener: Send + Sync {
    fn reconcile(&self, settings: Option<&engine::ControllerConfig>) -> Result<(), String>;
}

/// Host build metadata: active features and memory allocator name reported in status.
#[derive(Clone, Debug, Default)]
pub struct BuildInfo {
    pub features: Vec<String>,
    pub allocator: String,
}

struct NetworkChangeDriver {
    notify: Arc<tokio::sync::Notify>,
    stop: Arc<tokio::sync::Notify>,
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
}

impl NetworkChangeDriver {
    fn start(target: Arc<OnceLock<std::sync::Weak<Controller>>>) -> Self {
        let notify = Arc::new(tokio::sync::Notify::new());
        let stop = Arc::new(tokio::sync::Notify::new());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("cage-net")
            .enable_all()
            .build()
            .ok();
        if let Some(rt) = &runtime {
            let worker_notify = notify.clone();
            let worker_stop = stop.clone();
            rt.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = worker_stop.notified() => break,
                        _ = worker_notify.notified() => {
                            let live = target
                                .get()
                                .and_then(std::sync::Weak::upgrade)
                                .and_then(|controller| controller.state.lock().unwrap().live.clone());
                            if let Some(live) = live {
                                live.notify_network_change().await;
                            }
                        }
                    }
                }
            });
        }
        Self {
            notify,
            stop,
            runtime: Mutex::new(runtime),
        }
    }

    fn trigger(&self) {
        self.notify.notify_one();
    }

    fn stop(&self) {
        self.stop.notify_waiters();
        if let Some(rt) = self.runtime.lock().unwrap().take() {
            rt.shutdown_background();
        }
    }
}

impl Drop for NetworkChangeDriver {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct Controller {
    #[cfg(feature = "mitm")]
    tls_capture: Arc<tls_capture::Capture>,
    measurements: measurement::Measurements,
    diagnostics: diagnostics::Diagnostics,
    egress: Arc<egress::Monitor>,
    network_changes: Arc<NetworkChangeDriver>,
    link_checks: link_check::Checks,
    group_health: group_health::Monitor,
    pub(super) state: Mutex<State>,
    pub(super) storage: Storage,
    management_auth: management_auth::ManagementAuth,
    pub(super) provider_update: Mutex<()>,
    /// Capture mode and scope read at startup; cannot be changed via the control protocol while running.
    fixed: Option<(Option<String>, Option<serde_json::Value>)>,
    backend: Arc<Backend>,
    backend_kind: BackendKind,
    features: Vec<String>,
    allocator: String,
    listener: OnceLock<Arc<dyn Listener>>,
    pub shutdown: AtomicBool,
    pub(crate) traffic_rates: Mutex<traffic_rates::TrafficRates>,
    // Keep storage fields last so trailing records can still be committed after proxy threads exit.
    quality: quality::Quality,
    application_usage: usage::Usage,
    rule_usage: rule_usage::Rules,
    dns_quality: dns_quality::Quality,
    dns_records: dns_records::Records,
    #[cfg(feature = "connection-history")]
    history: history::History,
    runtime_events: events::Journal,
}

impl Controller {
    /// Stores the configuration file and runtime state record in the same directory.
    pub fn new(directory: PathBuf, backend: Arc<Backend>) -> Result<Arc<Self>, String> {
        Self::new_with_backend(
            Storage::in_directory(&directory),
            backend,
            BackendKind::Listeners,
        )
    }

    pub fn new_with_backend(
        storage: Storage,
        backend: Arc<Backend>,
        backend_kind: BackendKind,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_backend_and_build(storage, backend, backend_kind, BuildInfo::default())
    }

    pub fn new_with_backend_and_build(
        storage: Storage,
        backend: Arc<Backend>,
        backend_kind: BackendKind,
        build: BuildInfo,
    ) -> Result<Arc<Self>, String> {
        Self::open(storage, backend, backend_kind, build, true)
    }

    /// Local traffic capture is chosen by the host; legacy capture fields in the proxy config are preserved on save.
    pub fn new_with_managed_backend(
        storage: Storage,
        backend: Arc<Backend>,
        build: BuildInfo,
    ) -> Result<Arc<Self>, String> {
        Self::open(storage, backend, BackendKind::Listeners, build, false)
    }

    fn open(
        storage: Storage,
        backend: Arc<Backend>,
        backend_kind: BackendKind,
        build: BuildInfo,
        config_selects_capture: bool,
    ) -> Result<Arc<Self>, String> {
        if let Some(directory) = storage.state.parent() {
            geo::set_data_directory(directory.join("geo"));
        }
        let mut saved = load_state(&storage)?;
        if let Some(config) = &mut saved.config {
            providers::hydrate(config, storage.state.parent().unwrap_or(Path::new(".")))?;
        }
        if let Some(config) = &mut saved.config {
            let before = serde_json::to_vec(config).map_err(|e| e.to_string())?;
            assign_quality_ids(config, None);
            if before != serde_json::to_vec(config).map_err(|e| e.to_string())? {
                saved.revision += 1;
                if let Err(error) = save_state(&storage, &saved) {
                    saved.revision -= 1;
                    tracing::warn!(%error, "Proxy statistics ID not saved yet");
                }
            }
        }
        // Auto-registered WARP credentials and ACME certificates live in the same data directory as the state record.
        engine::set_data_dir(storage.state.parent().map(Path::to_path_buf));
        #[cfg(feature = "acme")]
        acme::set_data_dir(storage.state.parent().map(Path::to_path_buf));
        let fixed = if config_selects_capture {
            Some(saved.config.as_ref()
                .map(|config| config.effective().map(|config| (config.backend.clone(), config.capture.clone())))
                .transpose()?.unwrap_or_default())
        } else {
            None
        };
        let mut all_features = build.features;
        for feature in crate::build_features() {
            if !all_features.iter().any(|existing| existing == feature) {
                all_features.push(feature.into());
            }
        }
        all_features.sort();
        all_features.dedup();
        let allocator = if build.allocator.is_empty() {
            "system".to_owned()
        } else {
            build.allocator
        };
        let directory = storage
            .state
            .parent()
            .unwrap_or(Path::new("."))
            .to_path_buf();
        let egress = egress::Monitor::start(Some(&directory), saved.config.clone());
        let controller_ref = Arc::new(OnceLock::<std::sync::Weak<Self>>::new());
        let network_changes = Arc::new(NetworkChangeDriver::start(controller_ref.clone()));
        let egress_for_events = egress.clone();
        let net_for_events = network_changes.clone();
        let runtime_events = events::Journal::start_with_network_observer(
            &directory,
            Arc::new(move |network| {
                egress_for_events.notify_network(network);
                net_for_events.trigger();
            }),
        );
        let egress_for_diag = egress.clone();
        let diag_dir = directory.clone();
        let diagnostics =
            diagnostics::Diagnostics::with_egress_observer(Arc::new(move |config, report| {
                egress_for_diag.record_manual(config, report, Some(&diag_dir));
            }));
        let event_sink = runtime_events.sink.clone();
        #[cfg(feature = "mitm")]
        let tls_capture = {
            let capture = tls_capture::Capture::open(
                &directory,
                session::SessionManager::global().instance_id().to_owned(),
            )?;
            tls_capture::install(capture.clone());
            capture
        };
        let mut traffic_rates = traffic_rates::TrafficRates::default();
        traffic_rates.set_connections_enabled(
            saved
                .config
                .as_ref()
                .is_some_and(|config| config.connection_rate_history),
        );
        let controller = Arc::new(Self {
            #[cfg(feature = "mitm")]
            tls_capture,
            #[cfg(feature = "connection-history")]
            history: history::History::start_observed(
                &directory,
                session::SessionManager::global().clone(),
                event_sink.clone(),
            ),
            quality: quality::Quality::start_observed(
                &directory,
                session::SessionManager::global().quality.clone(),
                event_sink.clone(),
            ),
            application_usage: usage::Usage::start(
                &directory,
                session::SessionManager::global().usage.clone(),
                event_sink.clone(),
            ),
            rule_usage: rule_usage::Rules::start(
                &directory,
                session::SessionManager::global().rule_usage.clone(),
                event_sink.clone(),
            ),
            dns_quality: dns_quality::Quality::start_observed(&directory, event_sink.clone()),
            dns_records: dns_records::Records::start_observed(&directory, event_sink.clone()),
            link_checks: link_check::Checks::start_observed(
                &directory,
                link_check::Context {
                    revision: saved.revision,
                    enabled: saved.enabled,
                    config: saved.config.clone(),
                },
                event_sink.clone(),
            ),
            group_health: group_health::Monitor::start(
                group_health::Context {
                    revision: saved.revision,
                    enabled: saved.enabled,
                    config: saved.config.clone(),
                },
                event_sink.clone(),
            ),
            egress,
            network_changes,
            runtime_events,
            measurements: measurement::Measurements::default(),
            diagnostics,
            state: Mutex::new(State {
                saved,
                live: None,
                worker: None,
                error: None,
                replies: VecDeque::new(),
            }),
            management_auth: management_auth::ManagementAuth::load(&storage.state),
            storage,
            provider_update: Mutex::new(()),
            fixed,
            backend,
            backend_kind,
            features: all_features,
            allocator,
            listener: OnceLock::new(),
            shutdown: AtomicBool::new(false),
            traffic_rates: Mutex::new(traffic_rates),
        });
        let _ = controller_ref.set(Arc::downgrade(&controller));
        traffic_rates::start(&controller);
        providers::start(&controller);
        Ok(controller)
    }

    pub fn notify_network_change(&self) {
        self.network_changes.trigger();
    }

    pub fn restore(&self) -> Result<(), String> {
        let (revision, config) = {
            let state = self.state.lock().unwrap();
            if !state.saved.enabled || state.worker.is_some() {
                return Ok(());
            }
            (state.saved.revision, state.saved.config.clone().ok_or("No proxy configuration is saved yet.")?)
        };
        providers::prepare_geo(
            &config, Some(self.provider_directory()), None, engine::providers::GeoRefresh::Due,
        )?;
        let mut state = self.state.lock().unwrap();
        if state.saved.revision == revision && state.saved.enabled && state.worker.is_none() {
            self.start(&mut state, None)?;
            self.runtime_events
                .sink
                .record(events::Kind::ProxyEnabled, events::Source::Backend);
        }
        Ok(())
    }

    pub fn failure(&self) -> Option<String> {
        let mut state = self.state.lock().unwrap();
        self.refresh(&mut state);
        if state.saved.enabled {
            state.error.clone()
        } else {
            None
        }
    }

    pub fn shutdown(&self) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        self.stop(&mut state)
    }

    fn stop(&self, state: &mut State) -> Result<(), String> {
        #[cfg(feature = "mitm")]
        self.tls_capture.stop();
        // Upgrades and system shutdowns do not alter the persisted enabled intent.
        self.shutdown.store(true, Ordering::Release);
        self.network_changes.stop();
        self.measurements.stop();
        self.diagnostics.stop();
        self.link_checks.stop();
        self.group_health.stop();
        session::SessionManager::global().abort_all();
        let closed = self.listen(None);
        if let Some(mut worker) = state.worker.take() {
            worker.stop()?;
        }
        state.live = None;
        self.quality.flush();
        self.application_usage.flush();
        self.rule_usage.flush();
        self.dns_quality.flush();
        self.dns_records.flush();
        closed
    }

    /// Attaches the HTTP control listener and starts listening according to the saved configuration.
    pub fn attach(&self, listener: Arc<dyn Listener>) -> Result<(), String> {
        let state = self.state.lock().unwrap();
        self.listener
            .set(listener)
            .map_err(|_| "Control endpoint is already attached".to_string())?;
        self.listen(state.saved.config.as_ref())
    }

    fn listen(&self, config: Option<&ProxyConfig>) -> Result<(), String> {
        match self.listener.get() {
            Some(listener) => {
                let effective = config.map(ProxyConfig::effective).transpose()?;
                listener.reconcile(effective.as_deref().and_then(|c| c.controller.as_ref()))
            }
            None => Ok(()),
        }
    }

    fn refresh(&self, state: &mut State) {
        if state
            .worker
            .as_ref()
            .is_some_and(|worker| worker.handle.as_ref().is_some_and(JoinHandle::is_finished))
        {
            let mut worker = state.worker.take().unwrap();
            state.error = Some(worker.stop().err().unwrap_or_else(|| "Proxy stopped unexpectedly".into()));
            state.live = None;
            self.runtime_events
                .sink
                .record(events::Kind::ProxyStopped, events::Source::Backend);
        }
    }

    fn status(&self, state: &State) -> RuntimeStatus {
        let enabled = state.worker.is_some();
        RuntimeStatus {
            protocol_version: PROTOCOL_VERSION,
            backend_version: VERSION.into(),
            backend: self.backend_kind.as_str().into(),
            instance_id: session::SessionManager::global().instance_id().to_owned(),
            revision: state.saved.revision,
            phase: if state.error.is_some() {
                "error"
            } else if enabled {
                "connected"
            } else {
                "disconnected"
            }
            .into(),
            enabled,
            can_toggle: !stopped(&self.shutdown),
            message: state.error.clone().unwrap_or_else(|| {
                if enabled {
                    "Proxy is active."
                } else {
                    "Proxy is off."
                }
                .into()
            }),
            message_code: if state.error.is_some() {
                None
            } else if enabled {
                Some("runtime.proxyEnabled".into())
            } else {
                Some("runtime.proxyStopped".into())
            },
            message_params: std::collections::BTreeMap::new(),
            capabilities: [
                "control",
                "providers",
                "providerUpdate",
                "flowReload",
                "connections",
                "connectionRateHistory",
                "revisionCheck",
                "requestReplay",
                "configRead",
                "dnsLookup",
                "measurements",
                "linkChecks",
                "runtimeEvents",
                "qualityStatistics",
                "applicationUsage",
                "applicationUsageQuarterHour",
                "ruleUsage",
                "ruleTest",
                "dnsQualityStatistics",
                "dnsQualityReset",
                "dnsRecords",
                "qualityReset",
                "autoGroups",
                "dataUsage",
            ]
            .into_iter()
            .chain(crate::memory::SUPPORTED.then_some("memoryUsage"))
            // On macOS, DNS logs are provided by the same extension.
            .chain((self.backend_kind == BackendKind::Macos).then_some("dnsLogs"))
            .chain(cfg!(feature = "mitm").then_some("mitm"))
            .chain(cfg!(feature = "acme").then_some("acme"))
            .chain(cfg!(feature = "connection-history").then_some("connectionHistory"))
            .chain(cfg!(feature = "connection-history").then_some("connectionHistoryRouteKind"))
            .chain(engine::SCRIPT_SUPPORTED.then_some("script"))
            .chain(engine::POST_QUANTUM_SUPPORTED.then_some("postQuantum"))
            .chain(engine::TLS_FINGERPRINT_SUPPORTED.then_some("tlsFingerprint"))
            .chain(engine::TLS_FINGERPRINT_SUPPORTED.then_some("tlsFingerprintProfiles"))
            .chain(engine::ECH_SUPPORTED.then_some("ech"))
            .chain(
                (engine::NETWORK_DIAGNOSTICS_SUPPORTED && engine::ECH_SUPPORTED)
                    .then_some("echDiagnostics"),
            )
            .chain(
                engine::NETWORK_DIAGNOSTICS_SUPPORTED
                    .then_some([
                        "networkDiagnostics",
                        "pathMtuDiagnostics",
                        "stunDiagnostics",
                        "natDiagnostics",
                        "dnsLeakDiagnostics",
                        "iperf3Diagnostics",
                        "egressDiagnostics",
                    ])
                    .into_iter()
                    .flatten(),
            )
            .map(str::to_owned)
            .collect(),
            tls_fingerprint_profiles: engine::tls_fingerprint_profiles(),
            features: self.features.clone(),
            allocator: self.allocator.clone(),
            groups: self.group_health.status(),
            network_identity: self.runtime_events.network_identity(),
            direct_egress: self.egress.current(),
        }
    }

    pub fn supports_local_pairing(&self) -> bool {
        self.backend_kind.is_macos()
    }

    pub fn management_auth(&self) -> &management_auth::ManagementAuth {
        &self.management_auth
    }

    fn start(&self, state: &mut State, prepared: Option<Engine>) -> Result<(), String> {
        let config = state
            .saved
            .config
            .clone()
            .ok_or("No proxy configuration is saved yet.")?;
        let engine = match prepared {
            Some(engine) => engine,
            None => {
                let (effective, engine) = self.validate_engine(&config)?;
                self.prepare_dns(&effective, engine)?
            }
        };
        let live = LiveEngine::new(Arc::new(engine), state.saved.revision);
        let stop = Arc::new(AtomicBool::new(false));
        let (ready, receiver) = mpsc::sync_channel(1);
        let backend = self.backend.clone();
        let worker_live = live.clone();
        let worker_stop = stop.clone();
        let handle = thread::spawn(move || backend(config, worker_live, worker_stop, ready));
        let mut worker = Worker {
            stop,
            handle: Some(handle),
        };
        match receiver.recv_timeout(Duration::from_secs(20)) {
            Ok(()) if !worker.handle.as_ref().unwrap().is_finished() => {
                state.live = Some(live);
                state.worker = Some(worker);
                state.error = None;
                Ok(())
            }
            _ => {
                let result = worker.stop();
                Err(result
                    .err()
                    .unwrap_or_else(|| "Proxy failed to finish starting.".into()))
            }
        }
    }
}
