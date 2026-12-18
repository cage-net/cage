//! Bounded connection history handoff so relay threads never wait on storage or queue locks.
use crate::ConnectionItem;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_RECORD: usize = 64 * 1024;
const MAX_ITEMS: usize = 1024;

pub type Handler = dyn Fn(serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync;

pub struct Collector {
    pub handler: Mutex<Option<std::sync::Arc<Handler>>>,
    enabled: AtomicBool,
    generation: AtomicU64,
    queue: concurrent_queue::ConcurrentQueue<(u64, Vec<u8>)>,
    bytes: AtomicUsize,
    discard_before: AtomicU64,
    pub dropped: AtomicU64,
}

impl Default for Collector {
    fn default() -> Self {
        Self {
            handler: Mutex::new(None),
            enabled: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            queue: concurrent_queue::ConcurrentQueue::bounded(MAX_ITEMS),
            bytes: AtomicUsize::new(0),
            discard_before: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }
}

impl Collector {
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }
    pub fn enable(&self, enabled: bool) {
        if self.enabled.swap(enabled, Ordering::AcqRel) != enabled {
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn record(&self, mut item: ConnectionItem) {
        if !self.enabled() {
            return;
        }
        let generation = self.generation.load(Ordering::Acquire);
        // Retain only fields needed for diagnostics; raw errors and process authentication evidence do not enter access history.
        item.flow.application = None;
        item.flow.app_ancestors.clear();
        item.capabilities.can_close = false;
        if item.error.is_some() {
            item.error = Some("Connect failed".into());
        }
        for text in [
            &mut item.flow.target_host,
            &mut item.flow.app_name,
            &mut item.flow.app_identifier,
            &mut item.route,
            &mut item.status_text,
        ] {
            shorten(text, 512);
        }
        shorten(&mut item.flow.app_path, 2048);
        for text in [
            &mut item.flow.domain,
            &mut item.flow.query_domain,
            &mut item.flow.matched_rule,
            &mut item.flow.outbound_name,
        ]
        .into_iter()
        .flatten()
        {
            shorten(text, 1024);
        }
        if let Some(source) = &mut item.flow.source {
            shorten(&mut source.host, 512);
        }
        if let Some(inbound) = &mut item.flow.inbound {
            shorten(&mut inbound.name, 256);
        }
        if let Some(identity) = &mut item.flow.quality {
            for text in [
                &mut identity.id,
                &mut identity.revision,
                &mut identity.core_version,
                &mut identity.protocol,
            ] {
                shorten(text, 128);
            }
            shorten(&mut identity.name, 256);
        }
        if let Some(timing) = &mut item.timing {
            trim_timing(timing, 0, &mut 192);
        }
        let timing = item.timing.take();
        if serde_json::to_vec(&item).map_or(true, |v| v.len() > 8192) {
            self.drop_record();
            return;
        }
        item.timing = timing;
        let Ok(mut bytes) = serde_json::to_vec(&item) else {
            self.drop_record();
            return;
        };
        if bytes.len() > MAX_RECORD {
            // When details exceed the record limit, keep the summary and local stages instead of dropping the entire outcome.
            if let Some(timing) = &mut item.timing {
                timing.remote.clear();
                timing.stages.truncate(32);
                timing.truncated = true;
            }
            let Ok(smaller) = serde_json::to_vec(&item) else {
                self.drop_record();
                return;
            };
            bytes = smaller;
            if bytes.len() > MAX_RECORD {
                self.drop_record();
                return;
            }
        }
        if self
            .bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes.len()).filter(|n| *n <= MAX_BYTES)
            })
            .is_err()
        {
            self.drop_record();
            return;
        }
        if !self.enabled() || generation != self.generation.load(Ordering::Acquire) {
            self.bytes.fetch_sub(bytes.len(), Ordering::AcqRel);
            return;
        }
        let length = bytes.len();
        if self.queue.push((generation, bytes)).is_err() {
            self.bytes.fetch_sub(length, Ordering::AcqRel);
            self.drop_record();
        }
    }

    fn drop_record(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn drain(&self, limit: usize) -> Vec<Vec<u8>> {
        let mut items = Vec::new();
        while items.len() < limit {
            let Ok((generation, bytes)) = self.queue.pop() else {
                break;
            };
            self.bytes.fetch_sub(bytes.len(), Ordering::AcqRel);
            if generation >= self.discard_before.load(Ordering::Acquire) {
                items.push(bytes);
            }
        }
        items
    }

    /// Drops delayed in-flight records enqueued before the clear boundary so concurrent producers cannot write them back afterward.
    pub fn discard(&self) {
        self.discard_before
            .store(self.generation.load(Ordering::Acquire), Ordering::Release);
        self.drain(usize::MAX);
    }
}

fn trim_timing(timing: &mut outbound::timing::Snapshot, depth: usize, remaining: &mut usize) {
    let keep = timing.stages.len().min(*remaining);
    if timing.stages.len() > keep {
        timing.truncated = true;
        timing.stages.truncate(keep);
    }
    *remaining -= keep;
    for stage in &mut timing.stages {
        shorten(&mut stage.name, 128);
    }
    if let Some(id) = &mut timing.measurement_id {
        shorten(id, 128);
    }
    if timing.remote.len() > 2 || depth >= 2 && !timing.remote.is_empty() {
        timing.truncated = true;
    }
    timing.remote.truncate(if depth >= 2 { 0 } else { 2 });
    for remote in &mut timing.remote {
        trim_timing(remote, depth + 1, remaining);
    }
    timing.attributes = std::mem::take(&mut timing.attributes)
        .into_iter()
        .take(32)
        .map(|(mut name, value)| {
            shorten(&mut name, 128);
            (name, value)
        })
        .collect();
}

fn shorten(text: &mut String, max: usize) {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}
