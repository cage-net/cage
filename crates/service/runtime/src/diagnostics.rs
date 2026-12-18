//! Bounded, cancellable background diagnostic tasks. Results stay in memory only and never pollute traffic statistics.
use engine::ProxyConfig;
use std::sync::Arc;

type EgressObserver =
    Arc<dyn Fn(Option<&ProxyConfig>, engine::egress::EgressReport) + Send + Sync>;

#[cfg(feature = "network-diagnostics")]
mod imp {
    use super::EgressObserver;
    use engine::{
        ProxyConfig,
        diagnostics::{Params, Report, Tool},
    };
    use serde::{Deserialize, Serialize};
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(
        tag = "operation",
        rename_all = "camelCase",
        rename_all_fields = "camelCase",
        deny_unknown_fields
    )]
    pub enum Request {
        Start {
            params: Params,
            expected_revision: u64,
            expected_instance: String,
        },
        Read {
            id: String,
        },
        Cancel {
            id: String,
        },
        List,
        Clear,
    }

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Snapshot {
        pub id: String,
        pub instance_id: String,
        pub revision: u64,
        pub backend: String,
        pub params: Params,
        pub path_name: String,
        pub state: String,
        pub started_at: u64,
        pub finished_at: Option<u64>,
        pub error: Option<String>,
        pub report: Report,
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
    struct Task {
        snapshot: Arc<Mutex<Snapshot>>,
        abort: tokio::task::AbortHandle,
    }
    #[derive(Default)]
    struct Inner {
        runtime: Option<tokio::runtime::Runtime>,
        tasks: VecDeque<Task>,
        stopped: bool,
    }

    #[derive(Default)]
    pub(crate) struct Diagnostics {
        inner: Mutex<Inner>,
        on_local_egress: Option<EgressObserver>,
    }
    fn finish(snapshot: &mut Snapshot, state: &str, error: Option<String>) {
        if snapshot.state == "running" {
            snapshot.state = state.into();
            snapshot.finished_at = Some(now());
            snapshot.error = error;
        }
    }
    fn encode(value: &impl Serialize) -> Result<String, String> {
        serde_json::to_string(value).map_err(|e| e.to_string())
    }
    impl Diagnostics {
        pub fn with_egress_observer(on_local_egress: EgressObserver) -> Self {
            Self {
                inner: Mutex::new(Inner::default()),
                on_local_egress: Some(on_local_egress),
            }
        }
        pub fn request(
            &self,
            raw: serde_json::Value,
            config: Option<ProxyConfig>,
            revision: u64,
            backend: String,
            instance: String,
        ) -> Result<String, String> {
            let request: Request = serde_json::from_value(raw).map_err(|e| e.to_string())?;
            let mut inner = self.inner.lock().unwrap();
            if inner.stopped {
                return Err("Background service is stopping.".into());
            }
            inner.tasks.retain(|t| {
                t.snapshot
                    .lock()
                    .unwrap()
                    .finished_at
                    .is_none_or(|at| now().saturating_sub(at) < 30 * 60 * 1000)
            });
            let cancelling = matches!(&request, Request::Cancel { .. });
            match request {
            Request::Start {
                params,
                expected_revision,
                expected_instance,
            } => {
                if expected_revision != revision || expected_instance != instance {
                    return Err("Background state has changed; refresh and retry diagnostics".into());
                }
                let config = config
                    .map(|c| c.effective().map(|effective| effective.into_owned()))
                    .transpose()?;
                engine::diagnostics::validate(&params, config.as_ref())?;
                let path_name = if let Some(id) = &params.proxy_id {
                    config
                        .as_ref()
                        .and_then(|c| c.proxies.iter().find(|p| p.id.as_ref() == Some(id)))
                        .map(|p| p.name.clone())
                        .ok_or("Selected proxy no longer exists")?
                } else if matches!(params.tool, Tool::Traceroute | Tool::Ping | Tool::PathMtu) {
                    "System route".into()
                } else if params.tool == Tool::DnsLeak {
                    if params.dns_scope == engine::diagnostics_dns::Scope::Cage { "Cage DNS".into() } else { "System DNS".into() }
                } else if params.tool == Tool::Dns {
                    "System DNS".into()
                } else if params.tool == Tool::Egress {
                    if params.target.trim().is_empty() {
                        "Direct".into()
                    } else {
                        "Local query".into()
                    }
                } else {
                    "Direct".into()
                };
                if matches!(params.tool, Tool::Tcp | Tool::Http | Tool::Stun | Tool::Nat | Tool::DnsLeak | Tool::Iperf3) {
                    let config = config.as_ref().ok_or("No proxy configuration is saved yet.")?.effective()?;
                    config.dns_exit()?;
                } else if params.tool == Tool::Egress && params.target.trim().is_empty() {
                    if let Some(config) = &config {
                        config.effective()?.dns_exit()?;
                    }
                }
                if params.tool == Tool::Iperf3 && inner.tasks.iter().any(|t| {
                    let s = t.snapshot.lock().unwrap();
                    s.state == "running" && s.params.tool == Tool::Iperf3
                }) { return Err("A speed test is already running; wait for it to finish or stop it".into()); }
                if params.tool == Tool::Traceroute
                    && inner.tasks.iter().any(|t| {
                        let s = t.snapshot.lock().unwrap();
                        s.state == "running" && s.params.tool == Tool::Traceroute
                    })
                {
                    return Err("A traceroute is already running; wait for it to finish or stop it".into());
                }
                if inner
                    .tasks
                    .iter()
                    .filter(|t| t.snapshot.lock().unwrap().state == "running")
                    .count()
                    >= 2
                {
                    return Err("Two diagnostics are already running; wait for them to finish or stop one".into());
                }
                while inner.tasks.len() >= 20 {
                    let index = inner
                        .tasks
                        .iter()
                        .position(|t| t.snapshot.lock().unwrap().state != "running")
                        .ok_or("Diagnostic task queue is full")?;
                    inner.tasks.remove(index);
                }
                if inner.runtime.is_none() {
                    inner.runtime = Some(
                        tokio::runtime::Builder::new_multi_thread()
                            .worker_threads(2)
                            .max_blocking_threads(2)
                            .thread_name("cage-diagnostics")
                            .enable_all()
                            .build()
                            .map_err(|e| e.to_string())?,
                    );
                }
                let snapshot = Snapshot {
                    id: session::instance_id(),
                    instance_id: instance,
                    revision,
                    backend,
                    params: params.clone(),
                    path_name,
                    state: "running".into(),
                    started_at: now(),
                    finished_at: None,
                    error: None,
                    report: Report::default(),
                };
                let shared = Arc::new(Mutex::new(snapshot.clone()));
                let worker_state = shared.clone();
                let on_local_egress = self.on_local_egress.clone();
                let worker=inner.runtime.as_ref().unwrap().spawn(async move {
                    let update=worker_state.clone();
                    let budget=if matches!(params.tool,Tool::Traceroute|Tool::Ping|Tool::PathMtu|Tool::Stun|Tool::Nat|Tool::DnsLeak|Tool::Iperf3) {180} else {60};
                    let params_tool_is_iperf3 = params.tool == Tool::Iperf3;
                    let config_for_egress = config.clone();
                    let run=engine::diagnostics::run(config,params,move |report|{let mut s=update.lock().unwrap();if s.state=="running" {s.report=report.clone();}});
                    tokio::pin!(run);
                    let deadline=tokio::time::sleep(Duration::from_secs(budget));tokio::pin!(deadline);
                    let initial_network=dns::network_identity();let mut tick=tokio::time::interval(Duration::from_millis(500));let mut last=SystemTime::now();
                    let (report,state,error)=loop {tokio::select! {
                        mut report=&mut run => {
                            if let Some(egress) = report.egress.as_mut().filter(|e| e.mode == "local") {
                                egress.network_identity = initial_network.clone();
                            }
                            let failed = ((report.ping.is_some() || report.path_mtu.is_some()) && report.trace_outcome.as_deref() == Some("executionFailed")) || (params_tool_is_iperf3 && report.samples.iter().any(|s| s.error.is_some()));
                            let error = failed.then(|| report.samples.last().and_then(|s| s.error.clone())).flatten();
                            break (Some(report),if failed {"failed"} else {"completed"},error);
                        },
                        _=&mut deadline => break (None,"interrupted",Some("Diagnostic time limit reached".into())),
                        _=tick.tick() => {
                            let current=SystemTime::now();
                            if current.duration_since(last).is_ok_and(|d|d>Duration::from_secs(5)) {break (None,"interrupted",Some("System sleep or scheduling interruption occurred; retry diagnostics".into()));}
                            last=current;
                            if dns::network_identity()!=initial_network {break (None,"interrupted",Some("Network changed; retry diagnostics".into()));}
                        }
                    }};
                    let completed_egress = {
                        let mut snapshot=worker_state.lock().unwrap();
                        if snapshot.state=="running" {
                            let egress = if state == "completed" {
                                report.as_ref().and_then(|r| r.egress.as_ref()).filter(|e| e.mode == "local").cloned()
                            } else { None };
                            if let Some(report)=report {snapshot.report=report;}
                            finish(&mut snapshot,state,error);
                            egress
                        } else { None }
                    };
                    if let (Some(observer), Some(egress)) = (on_local_egress, completed_egress) {
                        observer(config_for_egress.as_ref(), egress);
                    }
                });
                // Watch for worker panics/aborts so tasks never stay stuck in the running state.
                let abort = worker.abort_handle();
                let observe = shared.clone();
                inner.runtime.as_ref().unwrap().spawn(async move {
                    if worker.await.is_err() {
                        finish(
                            &mut observe.lock().unwrap(),
                            "failed",
                            Some("Diagnostic task interrupted".into()),
                        );
                    }
                });
                inner.tasks.push_back(Task {
                    snapshot: shared,
                    abort,
                });
                encode(&snapshot)
            }
            Request::Read { id } | Request::Cancel { id } => {
                let task = inner
                    .tasks
                    .iter()
                    .find(|t| t.snapshot.lock().unwrap().id == id)
                    .ok_or("Diagnostic result expired; run the check again")?;
                let mut snapshot = task.snapshot.lock().unwrap();
                if cancelling && snapshot.state == "running" {
                    finish(&mut snapshot, "cancelled", None);
                    task.abort.abort();
                }
                encode(&*snapshot)
            }
            Request::List => encode(
                &inner
                    .tasks
                    .iter()
                    .map(|t| t.snapshot.lock().unwrap().clone())
                    .collect::<Vec<_>>(),
            ),
            Request::Clear => {
                inner
                    .tasks
                    .retain(|t| t.snapshot.lock().unwrap().state == "running");
                Ok("null".into())
            }
        }
    }
    pub fn interrupt(&self) {
        let inner = self.inner.lock().unwrap();
        for task in &inner.tasks {
            let mut snapshot = task.snapshot.lock().unwrap();
            if snapshot.state == "running" {
                finish(
                    &mut snapshot,
                    "interrupted",
                    Some("Background configuration or proxy state changed; retry diagnostics".into()),
                );
                task.abort.abort();
            }
        }
    }
    pub fn stop(&self) {
        self.interrupt();
        let mut inner = self.inner.lock().unwrap();
        inner.stopped = true;
        if let Some(runtime) = inner.runtime.take() {
            runtime.shutdown_background();
        }
    }
}
impl Drop for Diagnostics {
    fn drop(&mut self) {
        self.stop();
    }
}
}

#[cfg(feature = "network-diagnostics")]
pub use imp::{Request, Snapshot};
#[cfg(feature = "network-diagnostics")]
pub(crate) use imp::Diagnostics;

#[cfg(not(feature = "network-diagnostics"))]
#[derive(Default)]
pub(crate) struct Diagnostics;

#[cfg(not(feature = "network-diagnostics"))]
impl Diagnostics {
    pub fn with_egress_observer(_on_local_egress: EgressObserver) -> Self {
        Self
    }

    pub fn request(
        &self,
        _raw: serde_json::Value,
        _config: Option<ProxyConfig>,
        _revision: u64,
        _backend: String,
        _instance: String,
    ) -> Result<String, String> {
        Err(engine::feature_disabled("network-diagnostics"))
    }

    pub fn interrupt(&self) {}

    pub fn stop(&self) {}
}

#[cfg(all(test, feature = "network-diagnostics"))]
mod tests {
    use super::*;
    use std::time::Duration;
    fn invoke(manager: &Diagnostics, request: Request) -> Result<serde_json::Value, String> {
        let config = serde_json::from_str("{}").unwrap();
        manager
            .request(
                serde_json::to_value(request).unwrap(),
                Some(config),
                7,
                "listeners".into(),
                "test-instance".into(),
            )
            .map(|json| serde_json::from_str(&json).unwrap())
    }
    fn start(port: u16) -> Request {
        Request::Start {params:serde_json::from_value(serde_json::json!({"tool":"http","target":format!("http://127.0.0.1:{port}/"),"timeoutMs":15000})).unwrap(),expected_revision:7,expected_instance:"test-instance".into()}
    }
    #[test]
    fn stun_cancellation_retains_completed_steps_and_drops_future_updates() {
        let manager = Diagnostics::default();
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let request = Request::Start {
            params: serde_json::from_value(serde_json::json!({"tool":"stun","target":"127.0.0.1","port":silent.local_addr().unwrap().port(),"timeoutMs":200,"attempts":10})).unwrap(),
            expected_revision: 7, expected_instance: "test-instance".into(),
        };
        let first = invoke(&manager, request).unwrap();
        let id = first["id"].as_str().unwrap().to_owned();
        let until = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let snapshot = invoke(&manager, Request::Read { id: id.clone() }).unwrap();
            if snapshot["report"]["stun"]["probes"].as_array().is_some_and(|p| !p.is_empty()) { break; }
            assert!(std::time::Instant::now() < until, "{snapshot}");
            std::thread::sleep(Duration::from_millis(5));
        }
        let cancelled = invoke(&manager, Request::Cancel { id: id.clone() }).unwrap();
        assert_eq!(cancelled["state"], "cancelled");
        assert_eq!(cancelled["pathName"], "Direct");
        assert_eq!(cancelled["report"]["stun"]["probes"][0]["outcome"], "timeout");
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(invoke(&manager, Request::Read { id }).unwrap(), cancelled);
    }
    #[test]
    #[ignore = "requires local ICMP privileges"]
    fn native_ping_cancel_preserves_partial_results_without_late_writes() {
        let manager = Diagnostics::default();
        let request = Request::Start {
            params: serde_json::from_value(serde_json::json!({"tool":"ping","target":"127.0.0.1","attempts":10,"timeoutMs":2000})).unwrap(),
            expected_revision: 7, expected_instance: "test-instance".into(),
        };
        let first = invoke(&manager, request).unwrap();
        assert_eq!(first["pathName"], "System route");
        let id = first["id"].as_str().unwrap().to_owned();
        let until = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let snapshot = invoke(&manager, Request::Read { id: id.clone() }).unwrap();
            if snapshot["report"]["ping"]["received"].as_u64().unwrap_or(0) >= 1 { break; }
            assert_eq!(snapshot["state"], "running", "{snapshot}");
            assert!(std::time::Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        let cancelled = invoke(&manager, Request::Cancel { id: id.clone() }).unwrap();
        assert_eq!(cancelled["state"], "cancelled");
        assert_eq!(cancelled["report"]["ping"]["lossPercent"], 0.);
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(invoke(&manager, Request::Read { id }).unwrap(), cancelled);
    }

    #[test]
    fn bounded_tasks_cancel_without_late_results_and_keep_partial_evidence() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let manager = Diagnostics::default();
        let a = invoke(&manager, start(port)).unwrap();
        let b = invoke(&manager, start(port)).unwrap();
        assert!(invoke(&manager, start(port)).is_err());
        let id = a["id"].as_str().unwrap().to_owned();
        let cancelled = invoke(&manager, Request::Cancel { id: id.clone() }).unwrap();
        assert_eq!(cancelled["state"], "cancelled");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            invoke(&manager, Request::Read { id: id.clone() }).unwrap(),
            cancelled
        );
        assert_eq!(invoke(&manager, Request::Cancel { id }).unwrap(), cancelled);
        manager.interrupt();
        let id = b["id"].as_str().unwrap().into();
        assert_eq!(
            invoke(&manager, Request::Read { id }).unwrap()["state"],
            "interrupted"
        );
        invoke(&manager, Request::Clear).unwrap();
        assert_eq!(
            invoke(&manager, Request::List).unwrap(),
            serde_json::json!([])
        );
        manager.stop();
        assert!(invoke(&manager, start(port)).is_err());
    }
    #[test]
    fn rejects_stale_context_and_unsupported_proxy_requests() {
        let manager = Diagnostics::default();
        let mut request = start(9);
        if let Request::Start {
            ref mut expected_revision,
            ..
        } = request
        {
            *expected_revision = 6;
        }
        assert!(
            invoke(&manager, request)
                .unwrap_err()
                .contains("state has changed")
        );
        let request = Request::Start {
            params: serde_json::from_value(
                serde_json::json!({"tool":"dns","target":"localhost","proxyId":"x"}),
            )
            .unwrap(),
            expected_revision: 7,
            expected_instance: "test-instance".into(),
        };
        assert!(
            invoke(&manager, request)
                .unwrap_err()
                .contains("does not support routing through a proxy")
        );
        let pmtu_proxy = Request::Start {
            params: serde_json::from_value(
                serde_json::json!({"tool":"pathMtu","target":"1.1.1.1","proxyId":"x"}),
            )
            .unwrap(),
            expected_revision: 7,
            expected_instance: "test-instance".into(),
        };
        assert!(
            invoke(&manager, pmtu_proxy)
                .unwrap_err()
                .contains("does not support routing through a proxy")
        );
    }
    #[test]
    fn path_mtu_uses_system_route_without_saved_config() {
        let manager = Diagnostics::default();
        let request = Request::Start {
            params: serde_json::from_value(
                serde_json::json!({"tool":"pathMtu","target":"127.0.0.1","family":"ipv6"}),
            )
            .unwrap(),
            expected_revision: 7,
            expected_instance: "test-instance".into(),
        };
        let started: serde_json::Value = serde_json::from_str(
            &manager
                .request(
                    serde_json::to_value(request).unwrap(),
                    None,
                    7,
                    "listeners".into(),
                    "test-instance".into(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(started["pathName"], "System route");
        assert_eq!(started["params"]["maxMtu"], 1500);
        let id = started["id"].as_str().unwrap().to_owned();
        let until = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let s: serde_json::Value = serde_json::from_str(
                &manager
                    .request(
                        serde_json::to_value(Request::Read { id: id.clone() }).unwrap(),
                        None,
                        7,
                        "listeners".into(),
                        "test-instance".into(),
                    )
                    .unwrap(),
            )
            .unwrap();
            if s["state"] != "running" {
                assert_eq!(s["state"], "completed");
                assert_eq!(s["report"]["samples"][0]["errorKind"], "noAddress");
                break;
            }
            assert!(std::time::Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    #[test]
    fn completed_results_survive_control_requests_and_only_keep_twenty() {
        let manager = Diagnostics::default();
        for _ in 0..22 {
            let request = Request::Start {
                params: serde_json::from_value(
                    serde_json::json!({"tool":"dns","target":"127.0.0.1"}),
                )
                .unwrap(),
                expected_revision: 7,
                expected_instance: "test-instance".into(),
            };
            let snapshot = invoke(&manager, request).unwrap();
            let id = snapshot["id"].as_str().unwrap().to_owned();
            let until = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                let s = invoke(&manager, Request::Read { id: id.clone() }).unwrap();
                if s["state"] != "running" {
                    assert_eq!(s["state"], "completed");
                    assert_eq!(s["report"]["addresses"], serde_json::json!(["127.0.0.1"]));
                    break;
                }
                assert!(std::time::Instant::now() < until);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(
            invoke(&manager, Request::List)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            20
        );
    }
}
