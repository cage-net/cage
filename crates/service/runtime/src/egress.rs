//! Background maintenance of local direct-egress network info: probes on demand at startup and refreshes automatically when network or bypass settings change.
use engine::{
    ProxyConfig,
    egress::{EgressReport, Family, exit_revision, probe_local},
};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Condvar, Mutex},
    thread::JoinHandle,
    time::Duration,
};

const FILE: &str = "direct-egress.json";
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

pub type Prober = Arc<
    dyn Fn(Option<ProxyConfig>) -> Pin<Box<dyn Future<Output = EgressReport> + Send>> + Send + Sync,
>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cached {
    network_identity: Option<String>,
    exit_revision: String,
    report: EgressReport,
}

#[derive(Clone, PartialEq, Eq)]
struct Key {
    network_identity: Option<String>,
    exit_revision: String,
}

struct State {
    config: Option<ProxyConfig>,
    desired: Key,
    cached: Option<Cached>,
    attempted: Option<Key>,
    stopped: bool,
}

pub struct Monitor {
    state: Arc<(Mutex<State>, Condvar)>,
    cancel: Arc<tokio::sync::Notify>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

fn has_success(report: &EgressReport) -> bool {
    report.mode == "local"
        && [&report.ipv4, &report.ipv6]
            .into_iter()
            .flatten()
            .any(|stack| stack.status == "ok")
}

fn load_cached(path: &Path) -> Option<Cached> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn save_cached(path: &Path, cached: &Cached) {
    let Some(parent) = path.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec(cached) else {
        return;
    };
    let tmp = path.with_extension(format!("tmp-{}", session::instance_id()));
    if std::fs::write(&tmp, &bytes).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

pub fn default_prober() -> Prober {
    Arc::new(|config| {
        Box::pin(async move { probe_local(config.as_ref(), Family::Auto, PROBE_TIMEOUT).await })
    })
}

impl Monitor {
    pub fn start(directory: Option<&Path>, config: Option<ProxyConfig>) -> Arc<Self> {
        Self::start_with_prober(directory, config, dns::network_identity(), default_prober())
    }

    pub fn start_with_prober(
        directory: Option<&Path>,
        config: Option<ProxyConfig>,
        initial_network: Option<String>,
        prober: Prober,
    ) -> Arc<Self> {
        let storage_path = directory.map(|dir| dir.join(FILE));
        let desired = Key {
            network_identity: initial_network,
            exit_revision: exit_revision(config.as_ref()),
        };
        let cached = storage_path
            .as_deref()
            .and_then(load_cached)
            .filter(|entry| {
                entry.network_identity.is_some()
                    && entry.network_identity == desired.network_identity
                    && entry.exit_revision == desired.exit_revision
                    && has_success(&entry.report)
            });
        let attempted = cached.as_ref().map(|_| desired.clone());
        let state = Arc::new((
            Mutex::new(State {
                config,
                desired,
                cached,
                attempted,
                stopped: false,
            }),
            Condvar::new(),
        ));
        let cancel = Arc::new(tokio::sync::Notify::new());
        let worker_state = state.clone();
        let worker_cancel = cancel.clone();
        let path_for_worker = storage_path;
        let handle = std::thread::Builder::new()
            .name("cage-egress".into())
            .spawn(move || {
                run_worker(worker_state, path_for_worker, prober, worker_cancel);
            })
            .expect("Failed to create egress monitor thread");
        Arc::new(Self {
            state,
            cancel,
            worker: Mutex::new(Some(handle)),
        })
    }

    pub fn current(&self) -> Option<EgressReport> {
        self.state
            .0
            .lock()
            .unwrap()
            .cached
            .as_ref()
            .map(|entry| entry.report.clone())
    }

    pub fn update_config(&self, config: Option<ProxyConfig>) {
        let next_exit = exit_revision(config.as_ref());
        let (lock, cvar) = &*self.state;
        let mut state = lock.lock().unwrap();
        state.config = config;
        if state.desired.exit_revision != next_exit {
            state.desired.exit_revision = next_exit;
            cvar.notify_all();
        }
    }

    pub fn notify_network(&self, network: Option<String>) {
        let (lock, cvar) = &*self.state;
        let mut state = lock.lock().unwrap();
        if state.desired.network_identity != network {
            state.desired.network_identity = network;
            cvar.notify_all();
        }
    }

    /// Lets hosts without a dedicated event thread (such as the macOS app process when the proxy is off) sync the current network summary.
    pub fn refresh_network(&self) -> Option<String> {
        let current = dns::network_identity();
        self.notify_network(current.clone());
        current
    }

    pub fn record_manual(
        &self,
        config: Option<&ProxyConfig>,
        report: EgressReport,
        directory: Option<&Path>,
    ) {
        if report.mode != "local" {
            return;
        }
        let key = Key {
            network_identity: report
                .network_identity
                .clone()
                .or_else(dns::network_identity),
            exit_revision: exit_revision(config),
        };
        let entry = Cached {
            network_identity: key.network_identity.clone(),
            exit_revision: key.exit_revision.clone(),
            report,
        };
        if let Some(dir) = directory
            && has_success(&entry.report)
        {
            save_cached(&dir.join(FILE), &entry);
        }
        let (lock, _) = &*self.state;
        let mut state = lock.lock().unwrap();
        state.attempted = Some(key);
        state.cached = Some(entry);
    }

    pub fn stop(&self) {
        let (lock, cvar) = &*self.state;
        {
            let mut state = lock.lock().unwrap();
            state.stopped = true;
            cvar.notify_all();
        }
        self.cancel.notify_waiters();
        if let Some(worker) = self.worker.lock().unwrap().take() {
            let _ = worker.join();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_worker(
    state: Arc<(Mutex<State>, Condvar)>,
    storage_path: Option<PathBuf>,
    prober: Prober,
    cancel: Arc<tokio::sync::Notify>,
) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    let (lock, cvar) = &*state;
    loop {
        let (key, config) = {
            let mut guard = lock.lock().unwrap();
            loop {
                if guard.stopped {
                    return;
                }
                if guard.attempted.as_ref() != Some(&guard.desired) {
                    let key = guard.desired.clone();
                    let config = guard.config.clone();
                    guard.attempted = Some(key.clone());
                    break (key, config);
                }
                guard = cvar.wait(guard).unwrap();
            }
        };

        let mut report = runtime.block_on(async {
            tokio::select! {
                biased;
                _ = cancel.notified() => None,
                report = prober(config) => Some(report),
            }
        });
        let Some(ref mut report) = report else {
            return;
        };
        report.network_identity = key.network_identity.clone();

        let mut guard = lock.lock().unwrap();
        if guard.stopped {
            return;
        }
        // Update the cached result if neither network nor config changed during probing; otherwise the next round probes again with the new context.
        if guard.desired == key {
            let entry = Cached {
                network_identity: key.network_identity,
                exit_revision: key.exit_revision,
                report: report.clone(),
            };
            if let Some(path) = &storage_path
                && has_success(&entry.report)
            {
                save_cached(path, &entry);
            }
            guard.cached = Some(entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::egress::EgressStack;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn ok_report(ip: &str) -> EgressReport {
        EgressReport {
            mode: "local".into(),
            ipv4: Some(EgressStack {
                family: "ipv4".into(),
                status: "ok".into(),
                public_ip: Some(ip.into()),
                country: Some("CN".into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn probes_once_on_startup_persists_and_reuses_cache_until_network_or_exit_changes() {
        let dir = std::env::temp_dir().join(format!("cage-egress-test-{}", session::instance_id()));
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let prober: Prober = Arc::new(move |_| {
            let n = count.fetch_add(1, Ordering::SeqCst) + 1;
            Box::pin(async move { ok_report(&format!("203.0.113.{n}")) })
        });

        let monitor =
            Monitor::start_with_prober(Some(&dir), None, Some("net-1".into()), prober.clone());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while monitor.current().is_none() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            monitor
                .current()
                .unwrap()
                .ipv4
                .unwrap()
                .public_ip
                .as_deref(),
            Some("203.0.113.1")
        );
        monitor.stop();

        // After restart with the same network and egress config, hit the persisted cache without probing again.
        let restarted = Monitor::start_with_prober(Some(&dir), None, Some("net-1".into()), prober);
        assert_eq!(
            restarted
                .current()
                .unwrap()
                .ipv4
                .unwrap()
                .public_ip
                .as_deref(),
            Some("203.0.113.1")
        );
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Re-probe automatically once the network changes.
        restarted.notify_network(Some("net-2".into()));
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while restarted
            .current()
            .and_then(|r| r.ipv4)
            .and_then(|s| s.public_ip)
            .as_deref()
            != Some("203.0.113.2")
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Re-probe after changing bypass DSCP; changing regular proxy entries alone does not trigger a re-probe.
        let unchanged: ProxyConfig = serde_json::from_str(r#"{"rules":["MATCH,DIRECT"]}"#).unwrap();
        restarted.update_config(Some(unchanged));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let changed_dscp: ProxyConfig = serde_json::from_str(r#"{"egress":{"dscp":18}}"#).unwrap();
        restarted.update_config(Some(changed_dscp));
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while restarted
            .current()
            .and_then(|r| r.ipv4)
            .and_then(|s| s.public_ip)
            .as_deref()
            != Some("203.0.113.3")
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        restarted.stop();
        let _ = std::fs::remove_dir_all(dir);
    }
}
