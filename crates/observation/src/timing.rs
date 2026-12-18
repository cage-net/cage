//! Connection-level stage timing. Task-local context is active only while the wrapped future is polled and does not leak to other connections.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tokio::time::Instant;

const MAX_STAGES: usize = 128;
const MAX_REMOTE_RECORDS: usize = 8;
tokio::task_local! { static CONTEXT: (Trace, Option<usize>); }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Stage {
    pub id: usize,
    pub parent_id: Option<usize>,
    pub name: String,
    pub start_ms: f64,
    pub duration_ms: f64,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<crate::link::Snapshot>,
    pub trace_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote: Vec<Snapshot>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remote_expected: bool,
    pub duration_ms: f64,
    pub stages: Vec<Stage>,
    pub truncated: bool,
    /// Live transport diagnostics, frozen upon completion. Counters on multiplexed links are shared across sessions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, f64>,
}

impl Snapshot {
    pub fn valid_remote(&self, depth: usize) -> bool {
        depth < 4
            && self.stages.len() <= MAX_STAGES
            && self.remote.len() <= MAX_REMOTE_RECORDS
            && self.duration_ms.is_finite()
            && self.duration_ms >= 0.0
            && self.attributes.len() <= 32
            && self.attributes.values().all(|v| v.is_finite())
            && self.stages.iter().all(|s| {
                s.start_ms.is_finite()
                    && s.start_ms >= 0.0
                    && s.duration_ms.is_finite()
                    && s.duration_ms >= 0.0
                    && (s.start_ms + s.duration_ms).is_finite()
                    && s.name.len() <= 128
                    && matches!(
                        s.status.as_str(),
                        "running" | "completed" | "failed" | "cancelled"
                    )
            })
            && self.remote.iter().all(|s| s.valid_remote(depth + 1))
    }
}

struct State {
    link: Option<crate::link::Snapshot>,
    measurement_id: Option<String>,
    remote: Vec<Snapshot>,
    remote_expected: bool,
    stages: Vec<Stage>,
    truncated: bool,
    end: Option<f64>,
    attributes: Option<BTreeMap<String, f64>>,
}

struct Inner {
    revision: AtomicU64,
    id: u64,
    start: Instant,
    state: Mutex<State>,
    sampler: Mutex<Option<Sampler>>,
}

type Sampler = Arc<dyn Fn() -> BTreeMap<String, f64> + Send + Sync>;

#[derive(Clone)]
pub struct Trace(Arc<Inner>);

/// Identifies a remote record that the same flow can supplement later.
pub struct RemoteRecord {
    trace: Trace,
    index: usize,
}

impl RemoteRecord {
    pub fn extend_attributes(&self, attributes: BTreeMap<String, f64>) {
        if attributes.is_empty() {
            return;
        }
        let mut state = self.trace.0.state.lock().unwrap();
        if state.end.is_none() {
            state.remote[self.index].attributes.extend(attributes);
            self.trace.0.revision.fetch_add(1, Ordering::Release);
        }
    }
}

impl Default for Trace {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(Arc::new(Inner {
            revision: AtomicU64::new(1),
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            start: Instant::now(),
            state: Mutex::new(State {
                link: None,
                measurement_id: None,
                remote: Vec::new(),
                remote_expected: false,
                stages: Vec::new(),
                truncated: false,
                end: None,
                attributes: None,
            }),
            sampler: Mutex::new(None),
        }))
    }
}

pub fn current() -> Option<Trace> {
    CONTEXT.try_with(|(trace, _)| trace.clone()).ok()
}

impl Trace {
    pub fn link_start(&self, carrier: &str) {
        let mut state = self.0.state.lock().unwrap();
        if state.end.is_some() {
            return;
        }
        state.link = Some(crate::link::Snapshot {
            carrier: carrier.into(),
            client_server: "connecting".into(),
            server_target: "unknown".into(),
            ..Default::default()
        });
        self.0.revision.fetch_add(1, Ordering::Release);
    }
    pub fn link_connected(&self) {
        self.update_link(|link| link.client_server = "connected".into());
    }
    pub fn link_event(&self, event: crate::link::Event) {
        self.update_link(|link| link.apply(event));
    }
    pub fn proxy_failed(&self, status: u32) {
        self.update_link(|link| link.proxy_status = Some(status));
    }
    pub fn link_lost(&self, error: &std::io::Error) {
        self.update_link(|link| {
            link.client_server = "failed".into();
            link.transport_error = Some(error.to_string().chars().take(512).collect());
        });
    }
    fn update_link(&self, update: impl FnOnce(&mut crate::link::Snapshot)) {
        let mut state = self.0.state.lock().unwrap();
        if state.end.is_some() {
            return;
        }
        if let Some(link) = state.link.as_mut() {
            update(link);
            self.0.revision.fetch_add(1, Ordering::Release);
        }
    }

    pub fn revision(&self) -> u64 {
        self.0.revision.load(Ordering::Acquire)
    }

    pub fn is_finished(&self) -> bool {
        self.0.state.lock().unwrap().end.is_some()
    }

    pub fn set_measurement_id(&self, id: String) {
        self.0.state.lock().unwrap().measurement_id = Some(id);
        self.0.revision.fetch_add(1, Ordering::Release);
    }

    pub fn expect_remote(&self) {
        self.0.state.lock().unwrap().remote_expected = true;
    }

    /// Creates a remote record with a local ID for protocols that report in separate messages.
    pub fn record_remote(&self, mut snapshot: Snapshot) -> Option<RemoteRecord> {
        let mut state = self.0.state.lock().unwrap();
        let index = state.remote.len();
        if state.end.is_some() || index >= MAX_REMOTE_RECORDS {
            return None;
        }
        snapshot.measurement_id = Some(format!("remote-{}-{index}", self.id()));
        state.remote.push(snapshot);
        self.0.revision.fetch_add(1, Ordering::Release);
        Some(RemoteRecord {
            trace: self.clone(),
            index,
        })
    }

    pub fn update_remote(&self, snapshot: Snapshot) {
        let mut state = self.0.state.lock().unwrap();
        if state.end.is_some() {
            return;
        }
        if let Some(record) = state
            .remote
            .iter_mut()
            .find(|record| record.measurement_id == snapshot.measurement_id)
        {
            *record = snapshot;
            self.0.revision.fetch_add(1, Ordering::Release);
        } else if state.remote.len() < MAX_REMOTE_RECORDS {
            state.remote.push(snapshot);
            self.0.revision.fetch_add(1, Ordering::Release);
        }
    }

    /// The sampler must only read in-memory state without performing I/O, and should reference the transport weakly to avoid extending connection lifetime.
    pub fn set_sampler(&self, sampler: impl Fn() -> BTreeMap<String, f64> + Send + Sync + 'static) {
        *self.0.sampler.lock().unwrap() = Some(Arc::new(sampler));
    }

    fn sample(&self) -> BTreeMap<String, f64> {
        let sampler = self.0.sampler.lock().unwrap().clone();
        sampler
            .map(|sample| {
                sample()
                    .into_iter()
                    .filter(|(_, v)| v.is_finite())
                    .take(32)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn id(&self) -> u64 {
        self.0.id
    }

    pub async fn scope<T>(&self, future: impl Future<Output = T>) -> T {
        CONTEXT.scope((self.clone(), None), future).await
    }

    pub fn elapsed_ms(&self) -> f64 {
        self.0.start.elapsed().as_secs_f64() * 1000.0
    }

    fn start(&self, name: &'static str, parent_id: Option<usize>) -> Span {
        let start_ms = self.elapsed_ms();
        let mut state = self.0.state.lock().unwrap();
        let id = if state.end.is_some() {
            None
        } else if state.stages.len() == MAX_STAGES {
            state.truncated = true;
            None
        } else {
            let id = state.stages.len();
            state.stages.push(Stage {
                id,
                parent_id,
                name: name.into(),
                start_ms,
                duration_ms: 0.0,
                status: "running".into(),
            });
            Some(id)
        };
        self.0.revision.fetch_add(1, Ordering::Release);
        Span {
            trace: self.clone(),
            id,
            status: "cancelled",
        }
    }

    /// Manual stage that can be held across callbacks; recorded as cancelled if dropped without explicit completion.
    pub fn span(&self, name: &'static str) -> Span {
        let parent = CONTEXT
            .try_with(|(trace, parent)| {
                if Arc::ptr_eq(&trace.0, &self.0) {
                    *parent
                } else {
                    None
                }
            })
            .ok()
            .flatten();
        self.start(name, parent)
    }

    /// Point-in-time marker for events like first uplink/downlink bytes; does not equate to an HTTP request or response.
    pub fn mark(&self, name: &'static str) {
        let mut span = self.start(name, None);
        span.status = "completed";
    }

    pub fn snapshot(&self) -> Snapshot {
        let state = self.0.state.lock().unwrap();
        let duration_ms = state.end.unwrap_or_else(|| self.elapsed_ms());
        let mut stages = state.stages.clone();
        for stage in &mut stages {
            if stage.status == "running" {
                stage.duration_ms = (duration_ms - stage.start_ms).max(0.0);
            }
        }
        let truncated = state.truncated;
        let measurement_id = state.measurement_id.clone();
        let remote = state.remote.clone();
        let link = state.link.clone();
        let remote_expected = state.remote_expected;
        let attributes = state.attributes.clone();
        drop(state);
        Snapshot {
            trace_id: self.0.id,
            link,
            measurement_id,
            remote,
            remote_expected,
            duration_ms,
            stages,
            truncated,
            attributes: attributes.unwrap_or_else(|| self.sample()),
        }
    }

    /// Freezes the connection trace; any open stages end as cancelled and later callbacks will not mutate history.
    pub fn finish(&self) -> Snapshot {
        let attributes = self.sample();
        {
            let mut state = self.0.state.lock().unwrap();
            if state.end.is_none() {
                state.attributes = Some(attributes);
            }
            self.0.revision.fetch_add(1, Ordering::Release);
            let end = *state.end.get_or_insert_with(|| self.elapsed_ms());
            for stage in &mut state.stages {
                if stage.status == "running" {
                    stage.duration_ms = (end - stage.start_ms).max(0.0);
                    stage.status = "cancelled".into();
                }
            }
        }
        self.snapshot()
    }
}

pub struct Span {
    trace: Trace,
    id: Option<usize>,
    status: &'static str,
}

impl Span {
    pub fn complete(mut self) {
        self.status = "completed";
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        let Some(id) = self.id else { return };
        let elapsed = self.trace.elapsed_ms();
        let mut state = self.trace.0.state.lock().unwrap();
        if state.end.is_some() {
            return;
        }
        let stage = &mut state.stages[id];
        stage.duration_ms = (elapsed - stage.start_ms).max(0.0);
        stage.status = self.status.into();
        self.trace.0.revision.fetch_add(1, Ordering::Release);
        tracing::debug!(target: "cage::timing", trace_id = self.trace.0.id, stage_id = id,
            parent_id = stage.parent_id, stage = %stage.name, elapsed_ms = stage.duration_ms,
            status = self.status, "connection stage finished");
    }
}

/// Allows any layer to record a named stage; nested calls preserve the parent stage, and both errors and cancellation close the span.
pub async fn measure<T, E>(
    name: &'static str,
    future: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let Ok((trace, parent)) = CONTEXT.try_with(Clone::clone) else {
        return future.await;
    };
    let mut span = trace.start(name, parent);
    let result = CONTEXT.scope((trace, span.id.or(parent)), future).await;
    span.status = if result.is_ok() {
        "completed"
    } else {
        "failed"
    };
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn nested_stages_preserve_offsets_failures_and_parentage() {
        let trace = Trace::default();
        let result = trace
            .scope(measure("outbound", async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                measure("handshake", async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Err::<(), _>("refused")
                })
                .await
            }))
            .await;
        assert_eq!(result, Err("refused"));
        let stages = trace.snapshot().stages;
        assert_eq!(stages[0].duration_ms, 30.0);
        assert_eq!(stages[1].start_ms, 10.0);
        assert_eq!(stages[1].duration_ms, 20.0);
        assert_eq!(stages[1].parent_id, Some(0));
        assert!(stages.iter().all(|s| s.status == "failed"));
        assert!(current().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_cancels_only_its_own_trace_and_history_is_frozen() {
        let trace = Trace::default();
        trace
            .scope(async {
                let result = tokio::time::timeout(
                    Duration::from_millis(50),
                    measure("open-bi", std::future::pending::<Result<(), ()>>()),
                )
                .await;
                assert!(result.is_err());
                let other = Trace::default();
                other
                    .scope(measure("other", async { Ok::<_, ()>(()) }))
                    .await
                    .unwrap();
                assert_eq!(other.snapshot().stages.len(), 1);
            })
            .await;
        let frozen = trace.finish();
        assert_eq!(frozen.stages.len(), 1);
        assert_eq!(frozen.stages[0].status, "cancelled");
        assert_eq!(frozen.stages[0].duration_ms, 50.0);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(trace.snapshot().duration_ms, frozen.duration_ms);
        for _ in 0..MAX_STAGES + 1 {
            trace.mark("late");
        }
        assert_eq!(trace.snapshot().stages.len(), 1);
    }

    #[tokio::test]
    async fn retained_stages_are_bounded() {
        let trace = Trace::default();
        for _ in 0..MAX_STAGES + 1 {
            trace.mark("event");
        }
        assert_eq!(trace.snapshot().stages.len(), MAX_STAGES);
        assert!(trace.snapshot().truncated);
    }

    #[tokio::test(start_paused = true)]
    async fn manual_spans_freeze_even_if_a_callback_finishes_later() {
        let trace = Trace::default();
        let pending = trace.span("downstream-wait");
        tokio::time::sleep(Duration::from_millis(25)).await;
        let snapshot = trace.finish();
        assert_eq!(snapshot.stages[0].duration_ms, 25.0);
        assert_eq!(snapshot.stages[0].status, "cancelled");
        pending.complete();
        assert_eq!(trace.snapshot().stages[0].status, "cancelled");
    }

    #[tokio::test]
    async fn sampler_uses_weak_references_and_closed_attributes_are_frozen() {
        let counter = Arc::new(AtomicU64::new(1));
        let weak = Arc::downgrade(&counter);
        let trace = Trace::default();
        trace.set_sampler(move || {
            weak.upgrade()
                .map(|value| {
                    BTreeMap::from([("bytes".into(), value.load(Ordering::Relaxed) as f64)])
                })
                .unwrap_or_default()
        });
        assert_eq!(Arc::strong_count(&counter), 1);
        assert_eq!(trace.snapshot().attributes["bytes"], 1.0);
        counter.store(2, Ordering::Relaxed);
        assert_eq!(trace.finish().attributes["bytes"], 2.0);
        counter.store(3, Ordering::Relaxed);
        assert_eq!(trace.finish().attributes["bytes"], 2.0);
        drop(counter);
        assert_eq!(trace.snapshot().attributes["bytes"], 2.0);
    }
}
