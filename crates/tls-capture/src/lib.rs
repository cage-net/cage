//! Selective TLS decryption and bounded HTTP capture. Private keys and raw bodies are never logged.
mod authority;
mod http;
mod proxy;
mod representation;
#[cfg(test)]
mod tests;
mod tunnel;
#[cfg(test)]
mod tunnel_tests;
mod websocket;
#[cfg(test)]
mod websocket_tests;
#[cfg(windows)]
mod windows;

pub use authority::CertificateStatus;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::sync::{Semaphore, watch};

pub const BODY_LIMIT: usize = 64 * 1024;
const RECORD_LIMIT: usize = 128;
const SAVED_LIMIT: usize = 128;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    #[default]
    Include,
    Exclude,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    /// Exact domain or `*.example.com`; wildcard entries do not match the apex domain itself.
    pub mode: Mode,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}
impl Settings {
    fn validate(&mut self) -> Result<(), String> {
        if self.include.len() > 128 || self.exclude.len() > 128 {
            return Err("at most 128 decryption domains may be configured".into());
        }
        for domain in self.include.iter_mut().chain(self.exclude.iter_mut()) {
            *domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let host = domain.strip_prefix("*.").unwrap_or(domain);
            if host.is_empty()
                || host.len() > 253
                || host.parse::<std::net::IpAddr>().is_ok()
                || host.split('.').any(|s| {
                    s.is_empty()
                        || s.len() > 63
                        || s.starts_with('-')
                        || s.ends_with('-')
                        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err("decryption scope entries must be exact domains or *.example.com patterns".into());
            }
        }
        self.include.sort();
        self.include.dedup();
        self.exclude.sort();
        self.exclude.dedup();
        if self.enabled && matches!(self.mode, Mode::Include) && self.include.is_empty() {
            return Err("configure at least one decryption domain first".into());
        }
        Ok(())
    }
    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let domains = match self.mode {
            Mode::Include => &self.include,
            Mode::Exclude => &self.exclude,
        };
        let matched = domains
            .iter()
            .any(|domain| match domain.strip_prefix("*.") {
                Some(suffix) => host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1),
                None => host == *domain,
            });
        self.enabled
            && match self.mode {
                Mode::Include => matched,
                Mode::Exclude => !matched,
            }
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub headers: Vec<(String, String)>,
    pub trailers: Vec<(String, String)>,
    pub body_base64: String,
    pub body_bytes: u64,
    pub truncated: bool,
    pub complete: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelInfo {
    pub kind: String,
    pub target: Option<String>,
    pub state: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub finished_at: Option<i64>,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub messages: VecDeque<TunnelMessage>,
    #[serde(default)]
    pub message_count: u64,
    #[serde(default)]
    pub dropped_messages: u64,
    #[serde(default)]
    pub messages_incomplete: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelMessage {
    pub at: i64,
    pub upload: bool,
    pub kind: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub id: String,
    pub connection_id: u64,
    pub instance_id: String,
    pub started_at: i64,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub protocol: String,
    pub status: Option<u16>,
    pub request: Message,
    pub response: Message,
    pub error: Option<String>,
    pub saved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelInfo>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Request {
    Status {},
    Configure {
        settings: Settings,
        expected_version: u64,
    },
    Generate {
        expected_version: u64,
    },
    Rebuild {
        expected_version: u64,
    },
    RemoveCertificate {
        expected_version: u64,
    },
    ExportCertificate {
        der: bool,
    },
    List {},
    Read {
        id: String,
    },
    Save {
        id: String,
    },
    Delete {
        id: String,
    },
    Clear {},
    Export {
        id: String,
        format: String,
    },
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    version: u64,
    settings: Settings,
    certificate: Option<CertificateStatus>,
    body_limit: usize,
    record_limit: usize,
    active_connections: usize,
}
struct State {
    version: u64,
    settings: Settings,
    certificate: Option<CertificateStatus>,
    records: VecDeque<Record>,
    saved: Vec<Record>,
}
#[derive(Clone)]
struct ConnectionContext {
    connection_id: u64,
    port: u16,
    host: String,
}

pub struct Capture {
    authority: Mutex<Option<authority::Authority>>,
    enabled: AtomicBool,
    instance_id: String,
    directory: PathBuf,
    state: Mutex<State>,
    changed: watch::Sender<u64>,
    permits: Arc<Semaphore>,
    next: AtomicU64,
}
static GLOBAL: OnceLock<RwLock<Option<Arc<Capture>>>> = OnceLock::new();
pub fn install(capture: Arc<Capture>) {
    if let Some(previous) = GLOBAL
        .get_or_init(RwLock::default)
        .write()
        .unwrap()
        .replace(capture)
    {
        previous.stop();
    }
}

impl Capture {
    pub fn open(directory: &Path, instance_id: String) -> Result<Arc<Self>, String> {
        let directory = directory.join("tls-capture");
        authority::private_directory(&directory).map_err(|e| e.to_string())?;
        let authority = authority::Authority::load(&directory)?;
        // Toggle and both lists are persisted by the daemon; disabled by default on fresh installs.
        let mut settings: Settings = match fs::read(directory.join("settings.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Settings::default(),
            Err(e) => return Err(e.to_string()),
        };
        settings.validate()?;
        if settings.enabled && authority.is_none() {
            return Err("decryption is enabled, but the root certificate does not exist".into());
        }
        let mut saved: Vec<Record> = match fs::read(directory.join("saved.json")) {
            Ok(bytes) if bytes.len() <= 64 * 1024 * 1024 => {
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?
            }
            Ok(_) => return Err("saved decryption records exceed the storage size limit".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.to_string()),
        };
        for record in &mut saved {
            if let Some(tunnel) = record.tunnel.as_mut()
                && matches!(tunnel.state.as_str(), "opening" | "active")
            {
                tunnel.state = "interrupted".into();
                record
                    .error
                    .get_or_insert_with(|| "background service restarted; tunnel ended".into());
            }
        }
        // Existing state uses a fresh version range on each daemon startup to reject stale writes from the previous run.
        // Kept within JavaScript's safe integer range; fresh installs still start at 0.
        let version = if authority.is_some() || directory.join("settings.json").exists() {
            let digest = <sha2::Sha256 as sha2::Digest>::digest(instance_id.as_bytes());
            u64::from_be_bytes(digest[..8].try_into().unwrap()) & ((1u64 << 52) - 1)
        } else {
            0
        };
        let (changed, _) = watch::channel(version);
        let certificate = authority.as_ref().map(|authority| authority.status.clone());
        Ok(Arc::new(Self {
            authority: Mutex::new(authority),
            enabled: AtomicBool::new(settings.enabled),
            instance_id,
            directory,
            state: Mutex::new(State {
                version,
                settings,
                certificate,
                records: VecDeque::new(),
                saved,
            }),
            changed,
            permits: Arc::new(Semaphore::new(32)),
            next: AtomicU64::new(1),
        }))
    }
    pub fn stop(&self) {
        self.enabled.store(false, Ordering::Release);
        let mut state = self.state.lock().unwrap();
        state.settings.enabled = false;
        state.version += 1;
        self.changed.send_replace(state.version);
    }
    pub fn request(&self, request: Request) -> Result<serde_json::Value, String> {
        let mut state = self.state.lock().unwrap();
        match request {
            Request::Status {} => serde_json::to_value(Status {
                version: state.version,
                settings: state.settings.clone(),
                certificate: state.certificate.clone(),
                body_limit: BODY_LIMIT,
                record_limit: RECORD_LIMIT,
                active_connections: 32 - self.permits.available_permits(),
            })
            .map_err(|e| e.to_string()),
            Request::Configure {
                mut settings,
                expected_version,
            } => {
                check_version(&state, expected_version)?;
                settings.validate()?;
                if settings.enabled && state.certificate.is_none() {
                    return Err("generate and trust the root certificate first".into());
                }
                authority::write_private(
                    &self.directory.join("settings.json"),
                    &serde_json::to_vec(&settings).unwrap(),
                )
                .map_err(|e| e.to_string())?;
                self.enabled.store(settings.enabled, Ordering::Release);
                state.settings = settings;
                state.version += 1;
                self.changed.send_replace(state.version);
                Ok(serde_json::Value::Null)
            }
            Request::Generate { expected_version } | Request::Rebuild { expected_version } => {
                check_version(&state, expected_version)?;
                if state.settings.enabled || self.permits.available_permits() != 32 {
                    return Err(
                        "disable TLS decryption and wait for active connections to close before rotating the certificate"
                            .into(),
                    );
                }
                if matches!(request, Request::Generate { .. }) && state.certificate.is_some() {
                    return Err("root certificate already exists".into());
                }
                let authority = authority::Authority::generate(&self.directory)?;
                state.certificate = Some(authority.status.clone());
                *self.authority.lock().unwrap() = Some(authority);
                state.version += 1;
                Ok(serde_json::Value::Null)
            }
            Request::RemoveCertificate { expected_version } => {
                check_version(&state, expected_version)?;
                if state.settings.enabled || self.permits.available_permits() != 32 {
                    return Err(
                        "disable TLS decryption and wait for active connections to close before removing the certificate"
                            .into(),
                    );
                }
                match fs::remove_file(self.directory.join("authority.json")) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.to_string()),
                }
                state.certificate = None;
                *self.authority.lock().unwrap() = None;
                state.version += 1;
                Ok(serde_json::Value::Null)
            }
            Request::ExportCertificate { der } => {
                let authority = self.authority.lock().unwrap();
                let authority = authority
                    .as_ref()
                    .ok_or("root certificate has not been generated yet")?;
                Ok(
                    serde_json::json!({"content":if der { STANDARD.encode(&authority.der) } else {authority.pem.clone()},"base64":der}),
                )
            }
            Request::List {} => {
                let mut records: Vec<_> = state.records.iter().cloned().collect();
                for saved in &state.saved {
                    if !records.iter().any(|r| r.id == saved.id) {
                        records.push(saved.clone());
                    }
                }
                records.sort_by_key(|record| std::cmp::Reverse(record.started_at));
                // List returns summaries only; full bodies are fetched via the detail endpoint. Retain Content-Type for type filtering.
                let content_type =
                    |(name, _): &(String, String)| name.eq_ignore_ascii_case("content-type");
                for record in &mut records {
                    record.request.body_base64.clear();
                    record.response.body_base64.clear();
                    record.request.headers.retain(content_type);
                    record.response.headers.retain(content_type);
                    record.request.trailers.clear();
                    record.response.trailers.clear();
                    if let Some(tunnel) = record.tunnel.as_mut() {
                        tunnel.messages.clear();
                    }
                }
                serde_json::to_value(records).map_err(|e| e.to_string())
            }
            Request::Read { ref id } | Request::Export { ref id, .. } => {
                let record = state
                    .records
                    .iter()
                    .find(|r| &r.id == id)
                    .or_else(|| state.saved.iter().find(|r| &r.id == id))
                    .ok_or("record not found")?;
                if let Request::Export { format, .. } = &request {
                    match format.as_str() {
                        "json" => Ok(
                            serde_json::json!({"content":serde_json::to_string_pretty(record).unwrap(),"extension":"json"}),
                        ),
                        "har" => Ok(
                            serde_json::json!({"content":representation::har(record),"extension":"har"}),
                        ),
                        _ => Err("unsupported export format".into()),
                    }
                } else {
                    representation::detail(record)
                }
            }
            Request::Save { id } => {
                let mut record = state
                    .records
                    .iter()
                    .find(|r| r.id == id)
                    .cloned()
                    .ok_or("record not found")?;
                record.saved = true;
                let mut saved = state.saved.clone();
                saved.retain(|r| r.id != id);
                if saved.len() >= SAVED_LIMIT {
                    return Err("saved records limit reached; delete some records first".into());
                }
                saved.push(record);
                persist_saved(&self.directory, &saved)?;
                state.saved = saved;
                if let Some(record) = state.records.iter_mut().find(|r| r.id == id) {
                    record.saved = true;
                }
                Ok(serde_json::Value::Null)
            }
            Request::Delete { id } => {
                let mut saved = state.saved.clone();
                saved.retain(|r| r.id != id);
                persist_saved(&self.directory, &saved)?;
                state.saved = saved;
                state.records.retain(|r| r.id != id);
                Ok(serde_json::Value::Null)
            }
            Request::Clear {} => {
                persist_saved(&self.directory, &[])?;
                state.saved.clear();
                state.records.clear();
                Ok(serde_json::Value::Null)
            }
        }
    }
    fn insert(&self, record: Record) {
        let mut state = self.state.lock().unwrap();
        if state.records.len() >= RECORD_LIMIT {
            state.records.pop_front();
        }
        state.records.push_back(record);
    }
    fn update(&self, id: &str, f: impl FnOnce(&mut Record)) {
        let mut state = self.state.lock().unwrap();
        if let Some(record) = state.records.iter_mut().find(|r| r.id == id) {
            f(record);
        }
    }
}
fn persist_saved(directory: &Path, records: &[Record]) -> Result<(), String> {
    authority::write_private(
        &directory.join("saved.json"),
        &serde_json::to_vec(records).unwrap(),
    )
    .map_err(|e| e.to_string())
}
fn check_version(state: &State, expected: u64) -> Result<(), String> {
    if state.version == expected {
        Ok(())
    } else {
        Err("settings changed; refresh and try again".into())
    }
}

/// Wraps application streams only when enabled by the user; returns the stream untouched when disabled to preserve splice and other forwarding optimizations.
pub fn wrap(stream: outbound::BoxStream, connection_id: u64, port: u16) -> outbound::BoxStream {
    let capture = GLOBAL
        .get()
        .and_then(|global| global.read().unwrap().clone());
    let Some(capture) = capture else {
        return stream;
    };
    if !capture.enabled.load(Ordering::Acquire) {
        return stream;
    }
    let (settings, version) = {
        let state = capture.state.lock().unwrap();
        if !state.settings.enabled {
            return stream;
        }
        (state.settings.clone(), state.version)
    };
    if !settings.enabled {
        return stream;
    }
    proxy::wrap(capture, stream, connection_id, port, settings, version)
}
