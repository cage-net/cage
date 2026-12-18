//! Per-query DNS records capturing full request/response wire payloads, source category, and connection origin.
//! Installed by the host; when uninstalled or paused, no wire bytes are copied and the query path checks a single atomic flag.
use crate::{EncryptedProtocol, Outcome};
use flow::Transport;
use outbound::origin::Origin;
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const QUEUE: usize = 2048;
const QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum pending queries and wait duration per observed plaintext session before marking them unanswered.
const PENDING: usize = 32;
const PENDING_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Source {
    /// Unhijacked plaintext port-53 query observed on an outbound.
    Observed,
    /// Hijacked query handled by the DNS service.
    Hijacked,
    /// Query received by a standalone DNS listener.
    Listener,
}

/// A single exchange attempt by the DNS service against one upstream address.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attempt {
    pub resolver: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    pub outcome: String,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone)]
pub struct Record {
    /// Query start time as UTC Unix milliseconds.
    pub time: u64,
    /// Elapsed time until a response or outcome was determined; `None` if unanswered when the session ended.
    pub elapsed_ms: Option<f64>,
    pub source: Source,
    pub transport: Transport,
    pub encrypted: Option<EncryptedProtocol>,
    pub origin: Option<Arc<Origin>>,
    /// Client address when no connection origin is registered (e.g. standalone listener clients).
    pub client: Option<String>,
    /// Target server address queried; may be `None` for traditional plaintext listeners.
    pub server: Option<String>,
    /// How the DNS service answered: upstream, cache, local answer, overloaded, or unsupported.
    pub answered_by: Option<&'static str>,
    /// Resolver that answered or was most recently contacted.
    pub resolver: Option<String>,
    /// Outcome determined by the DNS service; `None` for observed plaintext queries (derived from response if present, else unanswered).
    pub outcome: Option<Outcome>,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    pub attempts: Vec<Attempt>,
}
impl Record {
    pub fn size(&self) -> usize {
        self.request.len() + self.response.as_ref().map_or(0, Vec::len)
    }
}

pub struct Recorder {
    /// Active receiver and its installation generation so stopping an older receiver does not detach a newer one.
    sender: Mutex<Option<(u64, mpsc::SyncSender<Record>)>>,
    generation: AtomicU64,
    enabled: AtomicBool,
    queued: AtomicUsize,
    dropped: AtomicU64,
}
impl Recorder {
    /// Process-wide shared recorder; plaintext observation wraps outbounds outside individual DNS services.
    pub fn global() -> &'static Self {
        static RECORDER: OnceLock<Recorder> = OnceLock::new();
        RECORDER.get_or_init(|| Self {
            sender: Mutex::new(None),
            generation: AtomicU64::new(0),
            enabled: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
        })
    }
    /// Installs a new receiver, replacing any previous one; returns its generation and starts disabled until enabled.
    pub fn install(&self) -> (u64, mpsc::Receiver<Record>) {
        let (sender, receiver) = mpsc::sync_channel(QUEUE);
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        *self.sender.lock().unwrap() = Some((generation, sender));
        self.queued.store(0, Ordering::Relaxed);
        (generation, receiver)
    }
    pub fn uninstall(&self, generation: u64) {
        let mut sender = self.sender.lock().unwrap();
        if sender
            .as_ref()
            .is_some_and(|(current, _)| *current == generation)
        {
            self.enabled.store(false, Ordering::Relaxed);
            *sender = None;
        }
    }
    /// Only the currently installed receiver generation may toggle recording.
    pub fn enable(&self, generation: u64, enabled: bool) {
        let sender = self.sender.lock().unwrap();
        if sender
            .as_ref()
            .is_some_and(|(current, _)| *current == generation)
        {
            self.enabled.store(enabled, Ordering::Relaxed);
        }
    }
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }
    /// Drops and counts the record without blocking when queue count or byte limits are reached.
    pub fn push(&self, record: Record) {
        if !self.enabled() {
            return;
        }
        let size = record.size();
        if self.queued.fetch_add(size, Ordering::Relaxed) + size > QUEUE_BYTES {
            self.queued.fetch_sub(size, Ordering::Relaxed);
            self.discard(1);
            return;
        }
        let sent = match &*self.sender.lock().unwrap() {
            Some((_, sender)) => sender.try_send(record).is_ok(),
            None => false,
        };
        if !sent {
            self.queued.fetch_sub(size, Ordering::Relaxed);
            self.discard(1);
        }
    }
    /// Releases queued byte budget after the receiver consumes a record.
    pub fn received(&self, record: &Record) {
        self.queued.fetch_sub(record.size(), Ordering::Relaxed);
    }
    pub fn discard(&self, count: u64) {
        self.dropped.fetch_add(count, Ordering::Relaxed);
    }
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Entry metadata for a query received by the DNS service.
#[derive(Clone)]
pub(crate) struct Via {
    pub source: Source,
    pub encrypted: Option<EncryptedProtocol>,
    pub origin: Option<Arc<Origin>>,
    pub client: Option<String>,
    pub server: Option<String>,
}

struct Waiting {
    id: u16,
    server: String,
    time: u64,
    start: Instant,
    request: Vec<u8>,
}

/// Plaintext observer that pairs requests and responses by transaction ID and server address, emitting unanswered records on session close.
pub(crate) struct Tracker {
    origin: Option<Arc<Origin>>,
    transport: Transport,
    waiting: Mutex<VecDeque<Waiting>>,
}
impl Tracker {
    /// Returns `None` without tracking the session when recording is disabled.
    pub fn start(transport: Transport) -> Option<Self> {
        Recorder::global().enabled().then(|| Self {
            origin: outbound::origin::current(),
            transport,
            waiting: Mutex::new(VecDeque::new()),
        })
    }
    pub fn request(&self, server: String, wire: &[u8]) {
        if wire.len() < 12 {
            return;
        }
        let mut waiting = self.waiting.lock().unwrap();
        self.expire(&mut waiting, false);
        if waiting.len() >= PENDING
            && let Some(oldest) = waiting.pop_front()
        {
            self.emit(oldest, None);
        }
        waiting.push_back(Waiting {
            id: u16::from_be_bytes([wire[0], wire[1]]),
            server,
            time: now(),
            start: Instant::now(),
            request: wire.to_vec(),
        });
    }
    pub fn response(&self, server: &str, wire: &[u8]) {
        if wire.len() < 12 {
            return;
        }
        let id = u16::from_be_bytes([wire[0], wire[1]]);
        let mut waiting = self.waiting.lock().unwrap();
        if let Some(index) = waiting
            .iter()
            .position(|query| query.id == id && query.server == server)
        {
            let query = waiting.remove(index).unwrap();
            self.emit(query, Some(wire.to_vec()));
        }
        self.expire(&mut waiting, false);
    }
    fn expire(&self, waiting: &mut VecDeque<Waiting>, all: bool) {
        while let Some(query) = waiting.front() {
            if !all && query.start.elapsed() < PENDING_TIMEOUT {
                break;
            }
            let query = waiting.pop_front().unwrap();
            self.emit(query, None);
        }
    }
    fn emit(&self, query: Waiting, response: Option<Vec<u8>>) {
        Recorder::global().push(Record {
            time: query.time,
            elapsed_ms: response
                .is_some()
                .then(|| query.start.elapsed().as_secs_f64() * 1000.0),
            source: Source::Observed,
            transport: self.transport,
            encrypted: None,
            origin: self.origin.clone(),
            client: None,
            server: Some(query.server),
            answered_by: None,
            resolver: None,
            outcome: None,
            request: query.request,
            response,
            attempts: Vec::new(),
        });
    }
}
impl Drop for Tracker {
    fn drop(&mut self) {
        let mut waiting = std::mem::take(self.waiting.get_mut().unwrap());
        self.expire(&mut waiting, true);
    }
}

/// Structured representation of a wire message; omitted when unparseable while raw wire bytes remain available.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub id: u16,
    pub response: bool,
    pub op_code: String,
    pub response_code: String,
    pub flags: Vec<String>,
    pub questions: Vec<Question>,
    pub answers: Vec<Resource>,
    pub authorities: Vec<Resource>,
    pub additionals: Vec<Resource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edns: Option<Edns>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Question {
    pub name: String,
    pub kind: String,
    pub class: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resource {
    pub name: String,
    pub kind: String,
    pub class: String,
    pub ttl: u32,
    pub data: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Edns {
    pub version: u8,
    pub max_payload: u16,
    pub dnssec_ok: bool,
    pub options: Vec<String>,
}

pub fn describe(wire: &[u8]) -> Option<Message> {
    let message = crate::wire::parse(wire).ok()?;
    let header = &message.metadata;
    let flags = [
        (header.authoritative, "AA"),
        (header.truncation, "TC"),
        (header.recursion_desired, "RD"),
        (header.recursion_available, "RA"),
        (header.authentic_data, "AD"),
        (header.checking_disabled, "CD"),
    ]
    .into_iter()
    .filter(|(set, _)| *set)
    .map(|(_, name)| name.to_owned())
    .collect();
    let resources = |records: &[hickory_proto::rr::Record]| {
        records
            .iter()
            .map(|record| Resource {
                name: record.name.to_string(),
                kind: record.record_type().to_string(),
                class: record.dns_class.to_string(),
                ttl: record.ttl,
                data: record.data.to_string(),
            })
            .collect()
    };
    Some(Message {
        id: header.id,
        response: header.message_type == hickory_proto::op::MessageType::Response,
        op_code: header.op_code.to_string(),
        response_code: header.response_code.to_string(),
        flags,
        questions: message
            .queries
            .iter()
            .map(|query| Question {
                name: query.name.to_string(),
                kind: query.query_type.to_string(),
                class: query.query_class.to_string(),
            })
            .collect(),
        answers: resources(&message.answers),
        authorities: resources(&message.authorities),
        additionals: resources(&message.additionals),
        edns: message.edns.as_ref().map(|edns| Edns {
            version: edns.version(),
            max_payload: edns.max_payload(),
            dnssec_ok: edns.flags().dnssec_ok,
            options: edns
                .options()
                .options
                .iter()
                .map(|(code, _)| format!("{code:?}"))
                .collect(),
        }),
    })
}
