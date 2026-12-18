//! Background measurement tasks shared by desktop, XPC, and HTTP; network operations never hold the controller lock.
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

pub use runtime_api::measurement::{LatencySnapshot, Request};

struct LatencyTask {
    state: Arc<Mutex<LatencySnapshot>>,
    abort: tokio::task::AbortHandle,
}

#[derive(Default)]
pub(crate) struct Measurements {
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    latency: Mutex<VecDeque<LatencyTask>>,
    speedtest: Mutex<Option<String>>,
    stopped: std::sync::atomic::AtomicBool,
}

impl Measurements {
    pub fn handle(&self, request: Request) -> Result<String, String> {
        let cancelling = matches!(request, Request::CancelLatency { .. });
        let mut runtime = self.runtime.lock().unwrap();
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("Background service is stopping.".into());
        }
        if runtime.is_none() {
            *runtime = Some(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("cage-measurement")
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?,
            );
        }
        let runtime = runtime.as_ref().unwrap();
        // Tasks spawned inside start() must also belong to this long-lived runtime.
        let _entered = runtime.enter();
        match request {
            Request::StartLatency { config } => {
                let config = config.effective()?.into_owned();
                config.outbounds()?;
                config.dns_exit()?;
                let mut tasks = self.latency.lock().unwrap();
                if tasks.iter().any(|task| task.state.lock().unwrap().running) {
                    return Err("A latency test is already running; wait for it to finish".into());
                }
                let snapshot = LatencySnapshot {
                    id: session::instance_id(),
                    running: true,
                    results: None,
                    error: None,
                };
                let state = Arc::new(Mutex::new(snapshot.clone()));
                let partial = state.clone();
                let worker = runtime.spawn(engine::latency::detect_each(config, move |result| {
                    let mut state = partial.lock().unwrap();
                    if state.running {
                        state.results.get_or_insert_with(Vec::new).push(result.clone());
                    }
                }));
                let abort = worker.abort_handle();
                let result = state.clone();
                runtime.spawn(async move {
                    let reply = worker
                        .await
                        .unwrap_or_else(|_| Err("Latency test interrupted".into()));
                    let mut state = result.lock().unwrap();
                    if !state.running {
                        return;
                    }
                    state.running = false;
                    match reply {
                        Ok(results) => state.results = Some(results),
                        Err(error) => state.error = Some(error),
                    }
                });
                tasks.push_back(LatencyTask { state, abort });
                // Retain recently completed results so another control client starting a new check does not drop them.
                while tasks.len() > 8 {
                    tasks.pop_front();
                }
                json(&snapshot)
            }
            Request::LatencyStatus { id } | Request::CancelLatency { id } => {
                let tasks = self.latency.lock().unwrap();
                let task = tasks
                    .iter()
                    .find(|task| task.state.lock().unwrap().id == id)
                    .ok_or("Latency test not found; start a new test")?;
                let mut state = task.state.lock().unwrap();
                if cancelling && state.running {
                    state.running = false;
                    state.error = Some("Latency test cancelled".into());
                    task.abort.abort();
                }
                json(&*state)
            }
            Request::StartSpeedtest { config, name } => {
                let snapshot = engine::speedtest::start(config, name)?;
                *self.speedtest.lock().unwrap() = Some(snapshot.id.clone());
                json(&snapshot)
            }
            Request::SpeedtestStatus { id } => json(&engine::speedtest::get(&id)?),
            Request::CancelSpeedtest { id } => {
                engine::speedtest::cancel(&id)?;
                json(&())
            }
        }
    }

    pub fn stop(&self) {
        let mut runtime = self.runtime.lock().unwrap();
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        for task in self.latency.lock().unwrap().iter() {
            let mut state = task.state.lock().unwrap();
            if state.running {
                state.running = false;
                state.error = Some("Latency test interrupted".into());
                task.abort.abort();
            }
        }
        if let Some(id) = self.speedtest.lock().unwrap().take() {
            let _ = engine::speedtest::cancel(&id);
        }
        if let Some(runtime) = runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Drop for Measurements {
    fn drop(&mut self) {
        self.stop();
    }
}

fn json(value: &impl Serialize) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| e.to_string())
}

/// Decodes responses uniformly across all control channels; never fall back to client-side networking when unsupported.
pub fn decode<T: serde::de::DeserializeOwned>(response: crate::Response) -> Result<T, String> {
    if let Some(error) = response.error {
        return Err(error);
    }
    serde_json::from_str(
        response
            .answer
            .as_deref()
            .ok_or("Background service did not return a test result; update the background service")?,
    )
    .map_err(|_| "Invalid background test response".into())
}
