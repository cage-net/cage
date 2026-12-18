//! Cross-platform connection lifecycle, traffic accounting, and active disconnection.
use flow::Transport;
use inspect::{DatagramInspector, Inspection, Outcome};
use observation::quality;
use outbound::ConnectionInfo;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
#[cfg(feature = "connection-history")]
type ActiveMap = std::collections::BTreeMap<u64, LiveConnection>;
#[cfg(not(feature = "connection-history"))]
type ActiveMap = HashMap<u64, LiveConnection>;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub mod fallback;
pub mod management;
pub mod relay;
pub mod usage;
pub mod traffic;
#[cfg(feature = "connection-history")]
pub mod history;
mod connection;
#[cfg(test)]
mod quality_tests;
mod tracking;
pub use connection::{ApplicationDisplay, Connection, ForwardingConnection, PreparationGuard, Preparing, SelectedOutbound};
pub use tracking::{SessionGuard, TrackedStream};
const MAX_CLOSED_HISTORY: usize = 200;
/// Maximum number of rule-hit entries to prevent unbounded growth across repeated config reloads.
const MAX_RULE_STATS: usize = 512;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Backend {
    #[default]
    Unknown,
    Tun,
    MacosFlow,
    WindowsNetfilter,
    WindowsVpn,
    MacosPacket,
    IosVpn,
    AndroidVpn,
    LinuxTransparent,
    Mixed,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub can_close: bool,
    pub traffic: bool,
    pub lifecycle: bool,
}

pub fn instance_id() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).expect("failed to generate runtime instance ID");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl ConnectionMeta {
    pub fn from_descriptor(
        flow: &flow::FlowDescriptor,
        backend: Backend,
        matched_rule: Option<&str>,
    ) -> Self {
        let app = flow.application.as_ref();
        let app_path = app.and_then(|a| a.executable.clone()).unwrap_or_default();
        Self {
            backend,
            route_trace: flow.route_trace.clone(),
            source: flow.source.clone(),
            source_mac: flow.source_mac,
            network: (flow.network.interface.is_some()
                || flow.network.interface_type.is_some()
                || flow.network.service.is_some()
                || flow.network.is_bound.is_some())
                .then(|| flow.network.clone()),
            inbound: flow.inbound.clone(),
            target_host: flow.destination.host.clone(),
            target_port: flow.destination.port,
            domain: flow.domain.clone(),
            domain_source: flow.domain_source.map(|source| {
                match source {
                    flow::DomainSource::Inbound => "inbound",
                    flow::DomainSource::System => "system",
                    flow::DomainSource::Sni => "sni",
                    flow::DomainSource::Http => "http",
                    flow::DomainSource::Dns => "dns",
                    flow::DomainSource::FakeIp => "fakeIp",
                }
                .to_owned()
            }),
            query_domain: flow.query_domain.clone(),
            tags: flow.tags.clone(),
            protocol: flow
                .protocol
                .map(|p| p.name())
                .or_else(|| is_dns(flow, matched_rule).then_some("dns"))
                .map(str::to_owned),
            app_name: app_path
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_owned(),
            app_identifier: app.and_then(|a| a.bundle_id.clone()).unwrap_or_default(),
            app_path,
            app_ancestors: app.map(|a| a.ancestors.clone()).unwrap_or_default(),
            matched_rule: matched_rule.map(str::to_owned),
            rule_id: None,
            rule_identity: None,
            outbound_name: None,
            quality: None,
            application: flow.application.clone(),
        }
    }

    fn record_rule_id(&mut self) {
        if let Some(identity) = &self.rule_identity {
            self.rule_id = Some(Arc::from(identity.id.as_str()));
        }
    }
}

/// DNS hijacks, system-resolver-forwarded queries, and port-53 flows are displayed as DNS.
fn is_dns(flow: &flow::FlowDescriptor, matched_rule: Option<&str>) -> bool {
    matched_rule == Some("DNS") || flow.query_domain.is_some() || flow.destination.port == 53
}

impl Connection<Active> {
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn request_cancel(&self) {
        self.cancel.cancel();
    }

    pub async fn cancelled(&self) {
        self.cancel.cancelled().await
    }

    pub fn mark_flow_complete(&self) {
        self.active().connection_info.lock().unwrap().mark_flow_complete();
    }

    pub fn set_connection_info(&self, info: ConnectionInfo) {
        *self.active().connection_info.lock().unwrap() = info;
    }

    pub fn upload_bytes(&self) -> u64 {
        self.active().upload_bytes.load(Ordering::Relaxed)
    }

    pub fn download_bytes(&self) -> u64 {
        self.active().download_bytes.load(Ordering::Relaxed)
    }
}
/// Ingress-agnostic connection metadata; unavailable platform metadata remains empty.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_trace: Option<Arc<flow::RouteTrace>>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tags: flow::Tags,
    /// Rule condition identity at decision time, used for connection details and topology aggregation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<Arc<str>>,
    /// For statistics collection only, avoiding duplicating full rule text and revision metadata in connection history.
    #[serde(skip)]
    pub rule_identity: Option<flow::RuleIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<outbound::QualityIdentity>,
    #[serde(default)]
    pub backend: Backend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<flow::Endpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mac: Option<flow::MacAddress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<flow::NetworkContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<flow::InboundContext>,
    pub target_host: String,
    pub target_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_source: Option<String>,
    /// Queried domain for a DNS flow; see `flow::FlowDescriptor::query_domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_domain: Option<String>,
    /// Detected application-layer protocol.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub app_name: String,
    pub app_identifier: String,
    pub app_path: String,
    /// Executable paths of ancestor processes from nearest to farthest; macOS transparent proxy only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_ancestors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<flow::ApplicationIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RouteKind {
    Pending,
    Direct,
    Proxy,
    Blocked,
    Pass,
    Unforwarded,
    #[serde(other)]
    Unknown,
}

impl RouteKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Direct => "Direct",
            Self::Proxy => "Proxy",
            Self::Blocked => "Reject",
            Self::Pass => "Pass",
            Self::Unforwarded => "Unforwarded",
            Self::Unknown => "Unknown",
        }
    }

    /// Legacy Chinese route labels preserved for historical query compatibility alongside English labels.
    pub fn legacy_label(self) -> &'static str {
        match self {
            Self::Pending => "待判定",
            Self::Direct => "直连",
            Self::Proxy => "代理",
            Self::Blocked => "阻断",
            Self::Pass => "放行",
            Self::Unforwarded => "未转发",
            Self::Unknown => "未知",
        }
    }

    pub fn from_legacy_label(label: &str) -> Self {
        match label {
            "待判定" | "Pending" | "pending" => Self::Pending,
            "直连" | "Direct" | "direct" => Self::Direct,
            "代理" | "Proxy" | "proxy" => Self::Proxy,
            "阻断" | "Reject" | "reject" | "Blocked" | "blocked" => Self::Blocked,
            "放行" | "Pass" | "pass" => Self::Pass,
            "未转发" | "Unforwarded" | "unforwarded" => Self::Unforwarded,
            _ => Self::Unknown,
        }
    }
}

/// Normalizes connection status text to a structured status code, accepting legacy or third-party Chinese strings.
pub fn status_code_for_reason(reason: &str) -> Option<&'static str> {
    match reason {
        "Preparing" | "准备中" => Some("preparing"),
        "Connecting" | "正在连接" => Some("connecting"),
        "Connected" | "已建立" => Some("connected"),
        "Closed" | "已结束" | "正常结束" => Some("closed"),
        "Disconnected" | "已断开" => Some("disconnected"),
        "Interrupted" | "记录中断" => Some("interrupted"),
        "Bypassed" | "直连放行" => Some("bypassed"),
        "Passed" | "已放行" => Some("passed"),
        "Blocked" | "已阻断" => Some("blocked"),
        "Connect failed"
        | "连接失败"
        | "Upstream connect failed"
        | "上游连接失败"
        | "Upstream session failed"
        | "上游会话失败" => Some("connectFailed"),
        "Outbound failed" | "出站失败" => Some("outboundFailed"),
        "Outbound timed out" | "出站超时" => Some("outboundTimeout"),
        "Timed out" | "连接超时" | "Transfer timed out" | "传输超时" => Some("timeout"),
        "Handshake failed" | "代理握手失败" | "握手失败" => Some("handshakeFailed"),
        "Transfer interrupted" | "传输中断" | "传输失败" => Some("transferInterrupted"),
        "Traffic detection failed" | "流量识别失败" => Some("sniffFailed"),
        "Rule evaluation failed" | "规则判断失败" => Some("ruleEvalFailed"),
        "Forward failed" | "无法建立转发" => Some("forwardFailed"),
        "Invalid target" | "目标地址无效" => Some("addressInvalid"),
        "Unsupported" | "不支持的能力" => Some("unsupported"),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionItem {
    #[serde(default)]
    pub instance_id: String,
    #[serde(default)]
    pub runtime_name: String,
    #[serde(default)]
    pub capabilities: Capabilities,
    pub id: String,
    pub transport: String,
    pub start_time: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<u64>,
    pub duration: f64,
    #[serde(flatten)]
    pub flow: ConnectionMeta,
    pub route: String,
    /// Stable route classification; legacy records carry only the display `route` string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_kind: Option<RouteKind>,
    pub status: String,
    pub status_text: String,
    /// Optional structured connection status code; clients prefer localizing this code and fall back to `status_text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<String>,
    /// Error details when the connection fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    #[serde(default)]
    pub zero_rtt: bool,
    #[serde(default)]
    pub connection_reused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<outbound::timing::Snapshot>,
}

impl ConnectionItem {
    pub fn route_kind(&self) -> RouteKind {
        self.route_kind.unwrap_or_else(|| RouteKind::from_legacy_label(&self.route))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStats {
    pub total_proxied_requests: u64,
    pub active_proxied_connections: u64,
    pub total_direct_requests: u64,
    pub total_blocked_requests: u64,
    pub total_upload_bytes: u64,
    pub total_download_bytes: u64,
    #[serde(default)]
    pub upload_speed: u64,
    #[serde(default)]
    pub download_speed: u64,
    /// Cumulative relayed traffic per outbound, sorted descending by total bytes.
    #[serde(default)]
    pub outbounds: Vec<OutboundTraffic>,
    /// Cumulative hit counts per rule, sorted descending by hits.
    #[serde(default)]
    pub rules: Vec<RuleHits>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundTraffic {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_kind: Option<RouteKind>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleHits {
    /// Matched rule line; `None` when no rule matched and the default policy applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Effective destination: outbound name, Direct, or Reject.
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_kind: Option<RouteKind>,
    pub hits: u64,
}

fn legacy_target_kind(target: &str) -> RouteKind {
    match RouteKind::from_legacy_label(target) {
        RouteKind::Direct => RouteKind::Direct,
        RouteKind::Blocked => RouteKind::Blocked,
        _ => RouteKind::Proxy,
    }
}

impl TrafficStats {
    /// Merges outbound and rule breakdowns from another runtime instance.
    pub fn merge_breakdown(&mut self, other: &TrafficStats) {
        fn canonical_builtin_name(kind: RouteKind, name: &str) -> Option<&'static str> {
            match kind {
                RouteKind::Direct if RouteKind::from_legacy_label(name) == RouteKind::Direct => {
                    Some(RouteKind::Direct.label())
                }
                RouteKind::Blocked if RouteKind::from_legacy_label(name) == RouteKind::Blocked => {
                    Some(RouteKind::Blocked.label())
                }
                _ => None,
            }
        }
        for item in &other.outbounds {
            let kind = item.route_kind.unwrap_or_else(|| legacy_target_kind(&item.name));
            let name = canonical_builtin_name(kind, &item.name).unwrap_or(&item.name);
            match self.outbounds.iter_mut().find(|own| {
                let own_kind = own.route_kind.unwrap_or_else(|| legacy_target_kind(&own.name));
                let own_name = canonical_builtin_name(own_kind, &own.name).unwrap_or(&own.name);
                own_name == name && own_kind == kind
            }) {
                Some(own) => {
                    own.upload_bytes += item.upload_bytes;
                    own.download_bytes += item.download_bytes;
                }
                None => self.outbounds.push(OutboundTraffic {
                    name: name.to_owned(),
                    route_kind: Some(kind),
                    ..item.clone()
                }),
            }
        }
        for item in &other.rules {
            let kind = item.route_kind.unwrap_or_else(|| legacy_target_kind(&item.target));
            let target = canonical_builtin_name(kind, &item.target).unwrap_or(&item.target);
            match self
                .rules
                .iter_mut()
                .find(|own| {
                    let own_kind = own.route_kind.unwrap_or_else(|| legacy_target_kind(&own.target));
                    let own_target = canonical_builtin_name(own_kind, &own.target).unwrap_or(&own.target);
                    own.rule == item.rule && own_target == target && own_kind == kind
                })
            {
                Some(own) => own.hits += item.hits,
                None => self.rules.push(RuleHits {
                    target: target.to_owned(),
                    route_kind: Some(kind),
                    ..item.clone()
                }),
            }
        }
        self.sort_breakdown();
    }

    fn sort_breakdown(&mut self) {
        self.outbounds.sort_by(|a, b| {
            (b.upload_bytes + b.download_bytes)
                .cmp(&(a.upload_bytes + a.download_bytes))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.route_kind.cmp(&b.route_kind))
        });
        self.rules
            .sort_by(|a, b| b.hits.cmp(&a.hits)
                .then_with(|| a.rule.cmp(&b.rule))
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.route_kind.cmp(&b.route_kind)));
    }
}

/// Cumulative traffic for a single outbound.
#[derive(Default)]
struct Throughput {
    upload: AtomicU64,
    download: AtomicU64,
}

/// Wraps IPv6 addresses in brackets to distinguish them from the port.
fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Keeps canonical naming for outbound keys in historical usage.
fn outbound_label<'a>(outbound: Option<&'a str>, fallback: &'a str) -> &'a str {
    match outbound.unwrap_or(fallback) {
        name if name.eq_ignore_ascii_case("DIRECT") => RouteKind::Direct.label(),
        name => name,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    #[serde(default)]
    pub instance_id: String,
    pub active: Vec<ConnectionItem>,
    pub closed: Vec<ConnectionItem>,
    pub stats: TrafficStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_history: Option<Vec<RateSample>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateSample {
    pub time: u64,
    pub upload: u64,
    pub download: u64,
}

pub struct TrafficCounters {
    pub id: u64,
    pub started_at: u64,
    pub ended_at: Option<u64>,
    pub upload: u64,
    pub download: u64,
}

/// Passive observer: detects protocol and domain from uplink bytes for display only.
enum Observer {
    Stream(Vec<u8>),
    Datagram(Box<DatagramInspector>),
}

impl Observer {
    /// Feeds uplink bytes; returns `Some` once settled (`None` inner value if unrecognized).
    fn push(&mut self, data: &[u8]) -> Option<Option<Inspection>> {
        let outcome = match self {
            Self::Stream(buffer) => {
                let room = inspect::MAX_BUFFER - buffer.len();
                buffer.extend_from_slice(&data[..data.len().min(room)]);
                match inspect::stream(buffer) {
                    Outcome::Incomplete if buffer.len() >= inspect::MAX_BUFFER => Outcome::Unknown,
                    outcome => outcome,
                }
            }
            Self::Datagram(inspector) => inspector.push(data),
        };
        match outcome {
            Outcome::Done(inspection) => Some(Some(inspection)),
            Outcome::Unknown => Some(None),
            Outcome::Incomplete => None,
        }
    }
}

/// Counters, protocol observer, and cancellation state enabled only once forwarding is registered.
pub struct Active {
    traffic: Option<traffic::Tracker>,
    rule_usage: Option<usage::Tracker>,
    usage: OnceLock<Option<usage::Tracker>>,
    quality: Option<quality::Tracker>,
    quality_identity: Option<outbound::QualityIdentity>,
    /// Attribution context for side-channel outbound activity (such as DNS queries).
    origin: Arc<outbound::origin::Origin>,
    first_upload: OnceLock<()>,
    first_download: OnceLock<()>,
    downstream_wait: Mutex<Option<outbound::timing::Span>>,
    /// Protocol and domain detected from initial uplink bytes during forwarding.
    observed: OnceLock<Inspection>,
    observing: AtomicBool,
    observer: Mutex<Option<Observer>>,
    route: RouteKind,
    status_text: Mutex<String>,
    connection_info: Mutex<ConnectionInfo>,
    upload_bytes: AtomicU64,
    download_bytes: AtomicU64,
    throughput: Arc<Throughput>,
    /// Details of the most recent failure, stashed here when failure and close happen in different places.
    error: Mutex<Option<String>>,
}

impl Connection<Active> {
    fn usage(&self, manager: &SessionManager) -> Option<&usage::Tracker> {
        let active = self.active();
        if let Some(tracker) = active.usage.get() { return tracker.as_ref(); }
        if manager.usage.enabled() {
            return active.usage.get_or_init(|| manager.usage.register_context(self.usage_context(), if active.route == RouteKind::Proxy { "proxy" } else { "direct" })).as_ref();
        }
        None
    }

    pub fn mark_connect_timeout(&self) { if let Some(quality) = &self.active().quality { quality.timeout(); } }

    /// Runs outbound establishment within connection origin and quality-reporting scopes so side-channel traffic and transport metrics are attributed to this connection.
    pub async fn with_origin<T>(&self, future: impl std::future::Future<Output = T>) -> T {
        let origin = self.active().origin.clone();
        if let Some(reporter) = self.active().quality.as_ref().map(|quality| quality.reporter()) {
            outbound::origin::scope(origin, outbound::quality::scope(reporter, future)).await
        } else {
            outbound::origin::scope(origin, future).await
        }
    }

    /// Accounts for uploaded bytes and feeds the passive protocol observer while still active.
    pub fn record_upload(&self, data: &[u8], manager: &SessionManager) {
        self.record_upload_bytes(data.len(), manager);
        if self.active().observing.load(Ordering::Relaxed) {
            self.observe(data);
        }
    }

    /// Accounts for uploaded byte counts only, for kernel-bypassed relays; must be called after observation settles.
    pub fn record_upload_bytes(&self, bytes: usize, manager: &SessionManager) {
        let active = self.active();
        if let Some(user) = &active.traffic { user.upload(bytes as u64); }
        if let Some(usage)=&active.rule_usage { usage.upload(bytes as u64); }
        if let Some(usage) = self.usage(manager) { usage.upload(bytes as u64); }
        if let Some(quality) = &active.quality { quality.upload(bytes as u64); }
        if bytes > 0 && active.first_upload.set(()).is_ok() {
            self.timing.mark("first-upload");
        }
        let b = bytes as u64;
        active.upload_bytes.fetch_add(b, Ordering::Relaxed);
        active.throughput.upload.fetch_add(b, Ordering::Relaxed);
        manager.total_upload_bytes.fetch_add(b, Ordering::Relaxed);
    }

    /// Whether passive protocol observation is still active; while true, uplink payloads must go through `record_upload`.
    pub fn is_observing(&self) -> bool {
        self.active().observing.load(Ordering::Relaxed)
    }

    fn observe(&self, data: &[u8]) {
        let active = self.active();
        let mut observer = active.observer.lock().unwrap();
        let Some(result) = observer.as_mut().and_then(|observer| observer.push(data)) else {
            return;
        };
        if let Some(inspection) = result {
            let _ = active.observed.set(inspection);
        }
        *observer = None;
        active.observing.store(false, Ordering::Relaxed);
    }

    pub fn set_error(&self, error: impl Into<String>) {
        *self.active().error.lock().unwrap() = Some(error.into());
    }

    pub fn take_error(&self) -> Option<String> {
        self.active().error.lock().unwrap().take()
    }

    pub fn record_download(&self, bytes: usize, manager: &SessionManager) {
        let active = self.active();
        if let Some(user) = &active.traffic { user.download(bytes as u64); }
        if let Some(usage)=&active.rule_usage { usage.download(bytes as u64); }
        if let Some(usage) = self.usage(manager) { usage.download(bytes as u64); }
        if let Some(quality) = &active.quality { quality.download(bytes as u64); }
        if bytes > 0 && active.first_download.set(()).is_ok() {
            if let Some(span) = active.downstream_wait.lock().unwrap().take() {
                span.complete();
            }
            self.timing.mark("first-download");
        }
        let b = bytes as u64;
        active.download_bytes.fetch_add(b, Ordering::Relaxed);
        active.throughput.download.fetch_add(b, Ordering::Relaxed);
        manager.total_download_bytes.fetch_add(b, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub struct ClosedSession {
    pub id: u64,
    pub transport: Transport,
    pub start_time_ms: u64,
    pub end_time_ms: u64,
    pub duration: f64,
    pub flow: ConnectionMeta,
    pub route: RouteKind,
    pub status_text: String,
    pub error: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connection_info: ConnectionInfo,
    pub timing: Option<outbound::timing::Snapshot>,
    pub capabilities: Capabilities,
}

#[derive(Clone)]
enum LiveConnection {
    Preparing(Arc<connection::PendingConnection>),
    Active(Arc<Connection<Active>>),
}

impl LiveConnection {
    fn cancel(&self) {
        match self {
            Self::Preparing(pending) => pending.cancel.cancel(),
            Self::Active(active) => active.request_cancel(),
        }
    }
}

pub struct SessionManager {
    pub rule_usage: Arc<usage::Collector>,
    pub usage: Arc<usage::Collector>,
    pub quality: Arc<quality::Collector>,
    #[cfg(feature = "connection-history")]
    pub history: Arc<history::Collector>,
    instance_id: String,
    active: Mutex<ActiveMap>,
    closed: Mutex<VecDeque<ClosedSession>>,
    next_id: AtomicU64,
    pub total_proxied_requests: AtomicU64,
    pub total_direct_requests: AtomicU64,
    pub total_blocked_requests: AtomicU64,
    pub total_upload_bytes: AtomicU64,
    pub total_download_bytes: AtomicU64,
    outbounds: Mutex<HashMap<(RouteKind, String), Arc<Throughput>>>,
    rules: Mutex<HashMap<(Option<String>, RouteKind, String), u64>>,
}

struct ConnectionStart {
    id: u64,
    time_ms: u64,
    instant: Instant,
}

struct ConnectionEnd {
    id: u64,
    start_time_ms: u64,
    duration: f64,
    timing: outbound::timing::Snapshot,
}

struct TerminalStatus {
    route: RouteKind,
    text: &'static str,
    error: Option<String>,
    lifecycle: bool,
}

fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "TCP",
        Transport::Udp => "UDP",
    }
}

fn connection_timing(transport: Transport) -> outbound::timing::Trace {
    // UDP can multiplex multiple targets on the same control stream.
    if transport == Transport::Udp {
        outbound::timing::Trace::default()
    } else {
        outbound::timing::current().unwrap_or_default()
    }
}

pub enum Unforwarded {
    Bypassed,
    Blocked,
    Cancelled,
    Failed { reason: &'static str, error: String },
}

impl Default for SessionManager {
    fn default() -> Self {
        Self {
            usage: Arc::new(usage::Collector::default()),
            rule_usage: Arc::new(usage::Collector::for_rules()),
            quality: Arc::new(quality::Collector::default()),
            #[cfg(feature = "connection-history")]
            history: Arc::new(history::Collector::default()),
            instance_id: instance_id(),
            active: Mutex::new(ActiveMap::new()),
            closed: Mutex::new(VecDeque::with_capacity(MAX_CLOSED_HISTORY)),
            next_id: AtomicU64::new(1),
            total_proxied_requests: AtomicU64::new(0),
            total_direct_requests: AtomicU64::new(0),
            total_blocked_requests: AtomicU64::new(0),
            total_upload_bytes: AtomicU64::new(0),
            total_download_bytes: AtomicU64::new(0),
            outbounds: Mutex::new(HashMap::new()),
            rules: Mutex::new(HashMap::new()),
        }
    }
}

impl SessionManager {
    /// Active connection count and estimated retained memory for registered state, including recent closed history.
    pub fn estimated_connection_memory(&self) -> (usize, usize) {
        let (active_count, active_bytes) = {
            let active = self.active.lock().unwrap();
            let mut sampled = 0;
            let mut bytes = 0;
            for entry in active.values().take(32) {
                bytes += match entry {
                    LiveConnection::Preparing(_) => {
                        size_of::<connection::PendingConnection>() + size_of::<Connection<Preparing>>()
                    }
                    LiveConnection::Active(_) => size_of::<Connection<Active>>(),
                };
                sampled += 1;
            }
            #[cfg(feature = "connection-history")]
            let slots = active.len();
            #[cfg(not(feature = "connection-history"))]
            let slots = active.capacity();
            (
                active.len(),
                slots * size_of::<(u64, LiveConnection)>()
                    + (bytes * active.len()).checked_div(sampled).unwrap_or(0),
            )
        };
        let closed = self.closed.lock().unwrap();
        let recent_bytes = closed.capacity() * size_of::<ClosedSession>()
            + closed
                .iter()
                .map(|item| {
                    item.status_text.capacity()
                        + item.flow.target_host.capacity()
                        + item.error.as_ref().map_or(0, String::capacity)
                })
                .sum::<usize>();
        (active_count, active_bytes + recent_bytes)
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }
    /// Process-wide connection registry: all capture paths register connections here, and control APIs and management servers read the same instance;
    /// its ID is the published runtime instance ID. Tests create separate instances for isolation.
    pub fn global() -> &'static Arc<Self> {
        static INSTANCE: OnceLock<Arc<SessionManager>> = OnceLock::new();
        INSTANCE.get_or_init(|| Arc::new(Self::default()))
    }

    fn begin(&self) -> ConnectionStart {
        ConnectionStart {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            time_ms: now_millis(),
            instant: Instant::now(),
        }
    }

    /// Compatibility entry point accepting pre-built snapshot metadata.
    pub fn create_active(
        &self,
        transport: Transport,
        mut flow: ConnectionMeta,
        outbound: &str,
        is_proxy: bool,
    ) -> Arc<Connection<Active>> {
        let quality = flow.quality.take();
        self.register_active(Connection::import(self, transport, flow), outbound, is_proxy, quality)
            .expect("directly imported connection should not be cancelled")
    }

    fn register_active(
        &self,
        mut connection: Connection<Preparing>,
        outbound: &str,
        is_proxy: bool,
        quality_identity: Option<outbound::QualityIdentity>,
    ) -> Option<Arc<Connection<Active>>> {
        if connection.cancel.is_cancelled() {
            self.record_connection(connection, Unforwarded::Cancelled);
            return None;
        }
        connection.set_outbound(outbound);
        let route = if is_proxy { RouteKind::Proxy } else { RouteKind::Direct };
        let usage_route = if is_proxy { "proxy" } else { "direct" };
        if is_proxy {
            self.total_proxied_requests.fetch_add(1, Ordering::Relaxed);
        } else {
            self.total_direct_requests.fetch_add(1, Ordering::Relaxed);
        }
        let context = connection.usage_context();
        let target = match context.outbound {
            Some(name) if is_proxy || !name.eq_ignore_ascii_case("DIRECT") => name,
            _ => route.label(),
        };
        self.count_rule(context.matched_rule, route, target);
        let throughput = self.outbounds.lock().unwrap().entry((route, target.to_owned())).or_default().clone();
        let transport = connection.transport();
        let observer = match (connection.protocol(), transport) {
            (Some(_), _) => None,
            (None, Transport::Udp) => Some(Observer::Datagram(Box::default())),
            (None, _) => Some(Observer::Stream(Vec::new())),
        };
        let traffic = connection.inbound().and_then(|inbound| inbound.user_id.as_deref())
            .map(|id| traffic::global().register(id));
        let rule_usage = self.rule_usage.register_context(connection.usage_context(), usage_route);
        let usage = OnceLock::new();
        if self.usage.enabled() {
            let _ = usage.set(self.usage.register_context(connection.usage_context(), usage_route));
        }
        let quality = quality_identity.clone().filter(|_| is_proxy)
            .and_then(|identity| self.quality.register(identity, transport_name(transport)));
        let origin = Arc::new(connection.make_origin(&self.instance_id));
        let connection = Arc::new(connection.activate(Active {
            traffic, rule_usage, usage, quality, quality_identity,
            origin,
            first_upload: OnceLock::new(),
            first_download: OnceLock::new(),
            downstream_wait: Mutex::new(None),
            observed: OnceLock::new(),
            observing: AtomicBool::new(observer.is_some()),
            observer: Mutex::new(observer),
            route,
            status_text: Mutex::new("Connecting".to_string()),
            connection_info: Mutex::new(ConnectionInfo::default()),
            upload_bytes: AtomicU64::new(0),
            download_bytes: AtomicU64::new(0),
            throughput,
            error: Mutex::new(None),
        }));
        self.active.lock().unwrap().insert(connection.id, LiveConnection::Active(connection.clone()));
        #[cfg(feature = "connection-history")]
        if self.history.enabled() {
            self.history.record(self.active_item(&connection));
        }
        Some(connection)
    }

    pub fn mark_connected(&self, id: u64) {
        if let Some(LiveConnection::Active(session)) = self.active.lock().unwrap().get(&id) {
            if let Some(usage)=&session.active().rule_usage { usage.connected(); }
            if let Some(quality) = &session.active().quality {
                let info = session.active().connection_info.lock().unwrap();
                let connected = quality.connected(info.reused(), info.node_rtt());
                drop(info);
                if connected {
                    quality.stages(&session.timing.snapshot());
                }
            }
            // Record initial downlink wait for TCP connections only; distinct from HTTP request TTFB.
            let mut waiting = session.active().downstream_wait.lock().unwrap();
            if session.transport() == Transport::Tcp
                && waiting.is_none()
                && session.active().first_download.get().is_none()
            {
                *waiting = Some(session.timing.span("downstream-wait"));
            }
            *session.active().status_text.lock().unwrap() = "Connected".to_owned();
        }
    }

    pub fn close_active(&self, id: u64, reason_text: &str) {
        self.close(id, reason_text, None, false);
    }

    fn close_abandoned(&self, id: u64) {
        self.close(id, "Closed", None, true);
    }

    pub fn close_cancelled(&self, id: u64) {
        if let Some(LiveConnection::Active(session)) = self.active.lock().unwrap().get(&id) {
            session.request_cancel();
        }
        self.close(id, "Disconnected", None, false);
    }

    /// Closes an active connection as failed while retaining error details for diagnostics.
    pub fn fail_active(&self, id: u64, reason_text: &str, error: impl Into<String>) {
        self.close(id, reason_text, Some(error.into()), false);
    }

    fn close(&self, id: u64, reason_text: &str, error: Option<String>, abandoned: bool) {
        let mut live = self.active.lock().unwrap();
        if !matches!(live.get(&id), Some(LiveConnection::Active(_))) { return; }
        let removed = live.remove(&id);
        drop(live);
        if let Some(LiveConnection::Active(session)) = removed {
            if let Some(usage)=&session.active().rule_usage { usage.close(error.is_some(),session.is_cancelled()); }
            if let Some(quality) = &session.active().quality {
                let remote = error.as_ref()
                    .and_then(|_| session.timing.snapshot().link)
                    .filter(|link| link.carrier == "cage-wire" && link.client_server == "connected" && link.request_accepted)
                    .and_then(|link| match link.target_error {
                        Some(outbound::link::Event::Failed { code, .. }) => Some(code),
                        _ => None,
                    });
                quality.close_with_remote_failure(
                    &self.quality, self.instance_id(), id, error.is_some(), session.is_cancelled(),
                    abandoned, remote.as_deref(),
                );
            }
            if let Some(error) = &error {
                tracing::error!(
                    instance_id = %self.instance_id(),
                    connection_id = id,
                    trace_id = session.timing.id(),
                    transport = transport_name(session.transport()),
                    route = session.active().route.label(),
                    reason = reason_text,
                    %error,
                    "connection failed"
                );
            }
            drop(session.active().downstream_wait.lock().unwrap().take());
            self.push_closed(ClosedSession {
                capabilities: Capabilities {
                    can_close: false,
                    traffic: true,
                    lifecycle: true,
                },
                id: session.id,
                transport: session.transport(),
                start_time_ms: session.start_time_ms,
                end_time_ms: now_millis(),
                duration: session.start_instant.elapsed().as_secs_f64(),
                flow: session.snapshot_metadata(),
                route: session.active().route,
                status_text: reason_text.to_string(),
                error,
                connection_info: session
                    .active()
                    .connection_info
                    .lock()
                    .unwrap()
                    .without_lifecycle_handles(),
                timing: Some(session.timing.finish()),
                upload_bytes: session.active().upload_bytes.load(Ordering::Relaxed),
                download_bytes: session.active().download_bytes.load(Ordering::Relaxed),
            });
        }
    }

    /// Records a bypassed connection (handled natively by the OS kernel without relaying, audit history only).
    pub fn record_bypassed(&self, transport: Transport, flow: ConnectionMeta) {
        self.record_unforwarded(transport, flow, Unforwarded::Bypassed);
    }

    /// Records a blocked connection.
    pub fn record_blocked(&self, transport: Transport, flow: ConnectionMeta) {
        self.record_unforwarded(transport, flow, Unforwarded::Blocked);
    }

    /// Increments rule hit statistics. Internal DNS hijack and controller rules are excluded.
    fn count_rule(&self, rule: Option<&str>, route: RouteKind, target: &str) {
        if matches!(rule, Some("DNS" | "CONTROLLER")) {
            return;
        }
        let key = (rule.map(str::to_owned), route, target.to_owned());
        let mut rules = self.rules.lock().unwrap();
        if let Some(hits) = rules.get_mut(&key) {
            *hits += 1;
        } else if rules.len() < MAX_RULE_STATS {
            rules.insert(key, 1);
        }
    }

    /// Records a connection that never entered the forwarding stage.
    fn record_connection(&self, connection: Connection<Preparing>, outcome: Unforwarded) -> bool {
        let removed = self.active.lock().unwrap().remove(&connection.id);
        let cancelled = matches!(removed, Some(LiveConnection::Preparing(p)) if p.cancel.is_cancelled());
        let outcome = if cancelled { Unforwarded::Cancelled } else { outcome };
        let end = ConnectionEnd {
            id: connection.id,
            start_time_ms: connection.start_time_ms,
            duration: connection.start_instant.elapsed().as_secs_f64(),
            timing: connection.timing.finish(),
        };
        let status = self.unforwarded_status(outcome, connection.usage_context());
        self.push_unforwarded(Some(end), connection.transport(), connection.base_metadata(), status);
        !cancelled
    }

    fn record_unforwarded(
        &self,
        transport: Transport,
        mut flow: ConnectionMeta,
        outcome: Unforwarded,
    ) {
        flow.record_rule_id();
        let status = self.unforwarded_status(outcome, usage::Context::from(&flow));
        self.push_unforwarded(None, transport, flow, status);
    }

    fn unforwarded_status(
        &self,
        outcome: Unforwarded,
        context: usage::Context<'_>,
    ) -> TerminalStatus {
        let (route, text, usage, error, lifecycle) = match outcome {
            Unforwarded::Bypassed => {
                self.total_direct_requests.fetch_add(1, Ordering::Relaxed);
                (RouteKind::Direct, "Bypassed", Some("observed"), None, false)
            }
            Unforwarded::Blocked => {
                self.total_blocked_requests.fetch_add(1, Ordering::Relaxed);
                (RouteKind::Blocked, "Blocked", Some("blocked"), None, true)
            }
            Unforwarded::Cancelled => (RouteKind::Unforwarded, "Disconnected", None, None, true),
            Unforwarded::Failed { reason, error } => (RouteKind::Unforwarded, reason, None, Some(error), true),
        };
        if let Some(usage) = usage {
            self.count_rule(context.matched_rule, route, route.label());
            self.usage.register_context(context, usage);
            self.rule_usage.register_context(context, usage);
        }
        TerminalStatus { route, text, error, lifecycle }
    }

    fn push_unforwarded(
        &self,
        end: Option<ConnectionEnd>,
        transport: Transport,
        flow: ConnectionMeta,
        status: TerminalStatus,
    ) {
        let now = now_millis();
        let (id, start_time_ms, duration, timing) = match end {
            Some(end) => (end.id, end.start_time_ms, end.duration, Some(end.timing)),
            None => (self.next_id.fetch_add(1, Ordering::Relaxed), now, 0.0, None),
        };
        self.push_closed(ClosedSession {
            capabilities: Capabilities {
                can_close: false,
                traffic: false,
                lifecycle: status.lifecycle,
            },
            id,
            transport,
            start_time_ms,
            end_time_ms: now,
            duration,
            flow,
            route: status.route,
            status_text: status.text.to_owned(),
            error: status.error,
            connection_info: ConnectionInfo::default(),
            timing,
            upload_bytes: 0,
            download_bytes: 0,
        });
    }

    fn push_closed(&self, session: ClosedSession) {
        #[cfg(feature = "connection-history")]
        if self.history.enabled() {
            self.history.record(self.closed_item(&session));
        }
        let mut closed = self.closed.lock().unwrap();
        closed.push_front(session);
        closed.truncate(MAX_CLOSED_HISTORY);
    }

    pub fn abort(&self, id: u64) -> bool {
        if let Some(session) = self.active.lock().unwrap().get(&id) {
            session.cancel();
            true
        } else {
            false
        }
    }

    pub fn abort_all(&self) {
        let active = self.active.lock().unwrap();
        for session in active.values() {
            session.cancel();
        }
    }

    /// Read counters without cloning connection metadata or gathering detailed statistics.
    pub fn visit_traffic_counters(&self, since: u64, mut visit: impl FnMut(TrafficCounters)) {
        let active = self.active.lock().unwrap();
        for (&id, connection) in active.iter() {
            if let LiveConnection::Active(session) = connection {
                visit(TrafficCounters {
                    id,
                    started_at: session.start_time_ms,
                    ended_at: None,
                    upload: session.upload_bytes(),
                    download: session.download_bytes(),
                });
            }
        }
        if since == 0 {
            return;
        }
        for session in self.closed.lock().unwrap().iter() {
            if session.end_time_ms > since && session.capabilities.traffic {
                visit(TrafficCounters {
                    id: session.id,
                    started_at: session.start_time_ms,
                    ended_at: Some(session.end_time_ms),
                    upload: session.upload_bytes,
                    download: session.download_bytes,
                });
            }
        }
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        let active_guard = self.active.lock().unwrap();
        let mut active_items: Vec<_> = active_guard.iter()
            .map(|(id, connection)| self.live_item(*id, connection)).collect();
        active_items.sort_by_key(|item| std::cmp::Reverse(item.start_time));

        let closed_guard = self.closed.lock().unwrap();
        let closed_items = closed_guard.iter().map(|item| self.closed_item(item)).collect();
        drop(closed_guard);
        drop(active_guard);

        ConnectionSnapshot {
            instance_id: self.instance_id.clone(),
            active: active_items,
            closed: closed_items,
            stats: self.stats(),
            rate_history: None,
        }
    }

    /// Statistics-only snapshot omitting connection lists, for callers that only display rates and totals.
    pub fn summary(&self) -> ConnectionSnapshot {
        ConnectionSnapshot {
            instance_id: self.instance_id.clone(),
            active: Vec::new(),
            closed: Vec::new(),
            stats: self.stats(),
            rate_history: None,
        }
    }

    fn stats(&self) -> TrafficStats {
        let active_proxied_connections = self
            .active
            .lock()
            .unwrap()
            .values()
            .filter(|session| matches!(session, LiveConnection::Active(c) if c.active().route == RouteKind::Proxy))
            .count() as u64;
        let mut stats = TrafficStats {
            total_proxied_requests: self.total_proxied_requests.load(Ordering::Relaxed),
            active_proxied_connections,
            total_direct_requests: self.total_direct_requests.load(Ordering::Relaxed),
            total_blocked_requests: self.total_blocked_requests.load(Ordering::Relaxed),
            total_upload_bytes: self.total_upload_bytes.load(Ordering::Relaxed),
            total_download_bytes: self.total_download_bytes.load(Ordering::Relaxed),
            upload_speed: 0,
            download_speed: 0,
            outbounds: self
                .outbounds
                .lock()
                .unwrap()
                .iter()
                .map(|((kind, name), throughput)| OutboundTraffic {
                    name: name.clone(),
                    route_kind: Some(*kind),
                    upload_bytes: throughput.upload.load(Ordering::Relaxed),
                    download_bytes: throughput.download.load(Ordering::Relaxed),
                })
                .collect(),
            rules: self
                .rules
                .lock()
                .unwrap()
                .iter()
                .map(|((rule, kind, target), hits)| RuleHits {
                    rule: rule.clone(),
                    target: target.clone(),
                    route_kind: Some(*kind),
                    hits: *hits,
                })
                .collect(),
        };
        stats.sort_breakdown();
        stats
    }

    pub fn snapshot_json(&self) -> String {
        serde_json::to_string(&self.snapshot()).unwrap_or_else(|_| "{}".to_string())
    }

    /// Copies only a bounded batch of active connections per pass to avoid holding the session table lock across all timelines.
    #[cfg(feature = "connection-history")]
    pub fn sample_history(&self, after: u64, limit: usize) -> u64 {
        let sessions: Vec<_> = self.active.lock().unwrap()
            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            .take(limit).map(|(&id, session)| (id, session.clone())).collect();
        let next = if sessions.len() == limit { sessions.last().map_or(0, |(id, _)| *id) } else { 0 };
        for (_, session) in sessions {
            if let LiveConnection::Active(session) = session {
                self.history.record(self.active_item(&session));
            }
        }
        next
    }

    fn live_item(&self, id: u64, connection: &LiveConnection) -> ConnectionItem {
        match connection {
            LiveConnection::Active(active) => self.active_item(active),
            LiveConnection::Preparing(pending) => ConnectionItem {
                instance_id: self.instance_id.clone(), runtime_name: String::new(),
                capabilities: Capabilities { can_close: true, traffic: false, lifecycle: true },
                id: id.to_string(), transport: transport_name(pending.transport).into(),
                start_time: pending.start_time, end_time: None,
                duration: pending.started.elapsed().as_secs_f64(), flow: pending.flow.clone(),
                route: RouteKind::Pending.label().into(), route_kind: Some(RouteKind::Pending),
                status: "active".into(), status_text: "Preparing".into(),
                status_code: Some("preparing".into()), error: None,
                upload_bytes: 0, download_bytes: 0, zero_rtt: false, connection_reused: false,
                timing: Some(pending.timing.snapshot()),
            },
        }
    }

    fn active_item(&self, session: &Connection) -> ConnectionItem {
        let active = session.active();
        let info = active.connection_info.lock().unwrap();
        let status_text = active.status_text.lock().unwrap().clone();
        let status_code = status_code_for_reason(&status_text).map(str::to_owned);
        ConnectionItem {
            instance_id: self.instance_id.clone(), runtime_name: String::new(),
            capabilities: Capabilities { can_close: true, traffic: true, lifecycle: true },
            id: session.id.to_string(), transport: transport_name(session.transport()).into(),
            start_time: session.start_time_ms, end_time: None,
            duration: session.start_instant.elapsed().as_secs_f64(), flow: session.snapshot_metadata(),
            route: active.route.label().into(), route_kind: Some(active.route), status: "active".into(),
            status_text, status_code, error: None,
            upload_bytes: active.upload_bytes.load(Ordering::Relaxed),
            download_bytes: active.download_bytes.load(Ordering::Relaxed),
            zero_rtt: info.zero_rtt(), connection_reused: info.reused(),
            timing: Some(session.timing.snapshot()),
        }
    }

    fn closed_item(&self, item: &ClosedSession) -> ConnectionItem {
        let status_code = status_code_for_reason(&item.status_text).map(str::to_owned);
        ConnectionItem {
            instance_id: self.instance_id.clone(), runtime_name: String::new(), capabilities: item.capabilities,
            id: item.id.to_string(), transport: transport_name(item.transport).into(), start_time: item.start_time_ms,
            end_time: item.capabilities.lifecycle.then_some(item.end_time_ms), duration: item.duration,
            flow: item.flow.clone(), route: item.route.label().into(), route_kind: Some(item.route),
            status: if item.capabilities.lifecycle { "closed" } else { "observed" }.into(),
            status_text: item.status_text.clone(), status_code, error: item.error.clone(),
            upload_bytes: item.upload_bytes, download_bytes: item.download_bytes,
            zero_rtt: item.connection_info.zero_rtt(), connection_reused: item.connection_info.reused(),
            timing: item.timing.clone(),
        }
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn snapshots_keep_the_rule_id_written_at_decision_time() {
        let manager = SessionManager::default();
        let id = "a".repeat(64);
        let flow = ConnectionMeta {
            matched_rule: Some("MATCH,DIRECT".into()),
            rule_identity: Some(flow::RuleIdentity {
                id: id.clone(),
                revision: "b".repeat(64),
                text: "MATCH,DIRECT".into(),
                target: "DIRECT".into(),
            }),
            ..ConnectionMeta::default()
        };
        let active = manager.create_active(flow::Transport::Tcp, flow.clone(), "DIRECT", false);
        let before = serde_json::to_value(manager.snapshot()).unwrap();
        assert_eq!(before["active"][0]["ruleId"], id);
        assert!(before["active"][0].get("ruleIdentity").is_none());

        manager.close_active(active.id, "Closed");
        manager.record_blocked(flow::Transport::Udp, flow);
        manager.record_bypassed(flow::Transport::Tcp, ConnectionMeta::default());
        let after = serde_json::to_value(manager.snapshot()).unwrap();
        assert!(after["closed"][0].get("ruleId").is_none());
        assert_eq!(after["closed"][1]["ruleId"], id);
        assert_eq!(after["closed"][2]["ruleId"], id);

        let restored: ConnectionSnapshot = serde_json::from_value(after).unwrap();
        assert_eq!(restored.closed[1].flow.rule_id.as_deref(), Some(id.as_str()));
        assert_eq!(restored.closed[0].flow.rule_id, None);
    }

    #[tokio::test(start_paused = true)]
    async fn udp_targets_do_not_share_or_freeze_the_inbound_timeline() {
        let manager = SessionManager::default();
        let inbound = outbound::timing::Trace::default();
        inbound.mark("inbound-handshake");
        inbound
            .scope(async {
                let first = manager.create_active(flow::Transport::Udp, ConnectionMeta::default(), "DIRECT", false);
                let second = manager.create_active(flow::Transport::Udp, ConnectionMeta::default(), "DIRECT", false);
                let tcp = manager.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
                assert_ne!(first.timing.id(), second.timing.id());
                assert_ne!(first.timing.id(), inbound.id());
                assert_ne!(second.timing.id(), inbound.id());
                assert_eq!(tcp.timing.id(), inbound.id());

                first.record_upload(b"first", &manager);
                second.record_upload(b"second", &manager);
                let pending = second.timing.span("pending-reply");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                manager.fail_active(first.id, "Transfer interrupted", "target A closed");
                let frozen = first.timing.snapshot();

                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                pending.complete();
                second.record_download(5, &manager);
                let remaining = second.timing.snapshot();
                assert_eq!(remaining.duration_ms, 30.0);
                assert_eq!(remaining.stages.len(), 3);
                assert_eq!(remaining.stages[1].duration_ms, 30.0);
                assert_eq!(remaining.stages[1].status, "completed");
                assert_eq!(remaining.stages[2].name, "first-download");
                assert_eq!(remaining.stages[2].start_ms, 30.0);
                assert_eq!(first.timing.snapshot().duration_ms, frozen.duration_ms);
                assert_eq!(frozen.stages.len(), 1);
                assert_eq!(frozen.stages[0].name, "first-upload");

                inbound.mark("association-alive");
                assert_eq!(inbound.snapshot().stages.len(), 2);
                manager.close_active(second.id, "Closed");
                let snapshot = manager.snapshot();
                assert_eq!(snapshot.closed.len(), 2);
                assert_eq!(snapshot.active.len(), 1);
            })
            .await;
    }

    #[tokio::test]
    async fn phase_history_and_first_data_survive_connection_close() {
        let manager = SessionManager::default();
        let active = manager.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "proxy", true);
        active
            .timing
            .scope(outbound::timing::measure("outbound", async {
                Ok::<_, ()>(())
            }))
            .await
            .unwrap();
        manager.mark_connected(active.id);
        active.record_upload(b"", &manager);
        active.record_download(0, &manager);
        assert_eq!(active.timing.snapshot().stages.len(), 2);
        assert_eq!(active.timing.snapshot().stages[1].status, "running");
        active.record_upload(b"request", &manager);
        active.record_upload(b"more", &manager);
        active.record_download(5, &manager);
        active.record_download(2, &manager);
        let stages = manager.snapshot().active[0]
            .timing
            .as_ref()
            .unwrap()
            .stages
            .clone();
        assert_eq!(stages.len(), 4);
        assert_eq!(stages[1].name, "downstream-wait");
        assert_eq!(stages[1].status, "completed");
        assert_eq!(stages[2].name, "first-upload");
        assert_eq!(stages[3].name, "first-download");
        manager.close_active(active.id, "Closed");
        let closed = manager.snapshot().closed[0].timing.clone().unwrap();
        assert_eq!(closed.stages.len(), 4);
        active.timing.mark("late");
        assert_eq!(
            manager.snapshot().closed[0]
                .timing
                .as_ref()
                .unwrap()
                .stages
                .len(),
            4
        );
        manager.record_bypassed(flow::Transport::Tcp, ConnectionMeta::default());
        assert!(manager.snapshot().closed[0].timing.is_none());
    }

    #[test]
    fn breaks_traffic_down_by_outbound_and_rule() {
        let manager = SessionManager::default();
        let flow = |rule: Option<&str>| ConnectionMeta {
            matched_rule: rule.map(str::to_owned),
            ..ConnectionMeta::default()
        };
        let rule = Some("DOMAIN-SUFFIX,example.com,Hong Kong");
        let proxied = manager.create_active(flow::Transport::Tcp, flow(rule), "Hong Kong", true);
        proxied.record_upload(&[0; 10], &manager);
        proxied.record_download(90, &manager);
        manager.close_active(proxied.id, "Closed");
        manager.create_active(flow::Transport::Tcp, flow(rule), "Hong Kong", true);
        // Direct outbound names normalize to "Direct".
        let direct = manager.create_active(flow::Transport::Udp, flow(None), "DIRECT", false);
        direct.record_download(5, &manager);
        manager.create_active(flow::Transport::Tcp, flow(None), "DIRECT", false);
        manager.record_blocked(flow::Transport::Tcp, flow(Some("GEOSITE,ads,REJECT")));
        manager.create_active(flow::Transport::Udp, flow(Some("DNS")), "DIRECT", false);

        let stats = manager.snapshot().stats;
        let outbound = |kind, name: &str, upload, download| OutboundTraffic {
            name: name.into(),
            route_kind: Some(kind),
            upload_bytes: upload,
            download_bytes: download,
        };
        assert_eq!(
            stats.outbounds,
            [outbound(RouteKind::Proxy, "Hong Kong", 10, 90), outbound(RouteKind::Direct, "Direct", 0, 5)]
        );
        let hits = |rule: Option<&str>, kind, target: &str, hits| RuleHits {
            rule: rule.map(str::to_owned),
            target: target.into(),
            route_kind: Some(kind),
            hits,
        };
        assert_eq!(
            stats.rules,
            [
                hits(None, RouteKind::Direct, "Direct", 2),
                hits(rule, RouteKind::Proxy, "Hong Kong", 2),
                hits(Some("GEOSITE,ads,REJECT"), RouteKind::Blocked, "Reject", 1)
            ]
        );

        let mut merged = TrafficStats::default();
        merged.merge_breakdown(&stats);
        merged.merge_breakdown(&TrafficStats {
            outbounds: vec![OutboundTraffic { route_kind: None, ..outbound(RouteKind::Direct, "直连", 0, 200) }],
            rules: vec![hits(Some("GEOSITE,ads,REJECT"), RouteKind::Blocked, "阻断", 3)],
            ..TrafficStats::default()
        });
        assert_eq!(
            merged.outbounds,
            [outbound(RouteKind::Direct, "Direct", 0, 205), outbound(RouteKind::Proxy, "Hong Kong", 10, 90)]
        );
        assert_eq!(merged.rules[0], hits(Some("GEOSITE,ads,REJECT"), RouteKind::Blocked, "Reject", 4));
    }

    #[test]
    fn keeps_proxy_names_separate_from_builtin_route_labels() {
        let manager = SessionManager::default();
        let direct = manager.create_active(Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
        direct.record_download(10, &manager);
        let proxy = manager.create_active(Transport::Tcp, ConnectionMeta::default(), "Direct", true);
        proxy.record_download(20, &manager);
        manager.create_active(Transport::Tcp, ConnectionMeta::default(), "Reject", true);
        manager.record_blocked(Transport::Tcp, ConnectionMeta::default());

        let stats = manager.snapshot().stats;
        let mut merged = TrafficStats::default();
        merged.merge_breakdown(&stats);
        merged.merge_breakdown(&stats);
        assert_eq!(
            merged.outbounds.iter().filter(|item| item.name == "Direct")
                .map(|item| (item.route_kind, item.download_bytes)).collect::<Vec<_>>(),
            [(Some(RouteKind::Proxy), 40), (Some(RouteKind::Direct), 20)],
        );
        assert_eq!(
            merged.rules.iter().filter(|item| item.target == "Reject")
                .map(|item| (item.route_kind, item.hits)).collect::<Vec<_>>(),
            [(Some(RouteKind::Proxy), 2), (Some(RouteKind::Blocked), 2)],
        );
    }

    #[test]
    fn observes_protocol_and_domain_from_upload_until_settled() {
        let manager = SessionManager::default();
        let open =
            |transport| manager.create_active(transport, ConnectionMeta::default(), "DIRECT", false);
        let http = open(Transport::Tcp);
        http.record_upload(b"GET / HTTP/1.1\r\n", &manager);
        assert_eq!(http.snapshot_metadata().protocol, None);
        http.record_upload(b"Host: example.com\r\n", &manager);
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.active[0].flow.protocol.as_deref(), Some("http"));
        assert_eq!(snapshot.active[0].flow.domain.as_deref(), Some("example.com"));
        assert_eq!(snapshot.active[0].flow.domain_source.as_deref(), Some("http"));
        assert!(!http.is_observing());
        manager.close_active(http.id, "Closed");
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.closed[0].flow.protocol.as_deref(), Some("http"));
        assert_eq!(snapshot.closed[0].flow.domain.as_deref(), Some("example.com"));
        assert_eq!(snapshot.closed[0].flow.domain_source.as_deref(), Some("http"));

        let known = manager.create_active(
            Transport::Tcp,
            ConnectionMeta {
                domain: Some("known.example".into()),
                domain_source: Some("dns".into()),
                ..Default::default()
            },
            "DIRECT",
            false,
        );
        known.record_upload(b"GET / HTTP/1.1\r\nHost: other.example\r\n", &manager);
        let metadata = known.snapshot_metadata();
        assert_eq!(metadata.protocol.as_deref(), Some("http"));
        assert_eq!(metadata.domain.as_deref(), Some("known.example"));
        assert_eq!(metadata.domain_source.as_deref(), Some("dns"));

        let datagram = open(Transport::Udp);
        datagram.record_upload(b"not quic", &manager);
        assert_eq!(datagram.snapshot_metadata().protocol, None);
        assert!(!datagram.is_observing());

        for (message, protocol) in [
            (&b"\x05\x01\x00"[..], "socks5"),
            (&b"\x04\x01\x01\xbb\x7f\x00\x00\x01\x00"[..], "socks4"),
            (
                &b"CONNECT target.example:443 HTTP/1.1\r\n\r\n"[..],
                "http-connect",
            ),
        ] {
            let session = open(Transport::Tcp);
            session.record_upload(&message[..2], &manager);
            assert_eq!(session.snapshot_metadata().protocol, None);
            session.record_upload(&message[2..], &manager);
            assert_eq!(session.snapshot_metadata().protocol.as_deref(), Some(protocol));
            assert!(!session.active().observing.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn failures_keep_error_details_and_dns_flows_are_labelled() {
        let manager = SessionManager::default();
        let failed = manager.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
        let normal = manager.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
        manager.fail_active(
            failed.id,
            "Outbound failed",
            "TCP outbound setup failed for 192.0.2.1:443: connection refused",
        );
        manager.close_active(normal.id, "Closed");
        let json: serde_json::Value = serde_json::from_str(&manager.snapshot_json()).unwrap();
        assert_eq!(json["closed"][1]["statusText"], "Outbound failed");
        assert_eq!(
            json["closed"][1]["error"],
            "TCP outbound setup failed for 192.0.2.1:443: connection refused"
        );
        assert!(json["closed"][0].get("error").is_none());

        let flow = |port, protocol| flow::FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 1,
            transport: flow::Transport::Udp,
            source: None,
            destination: flow::Endpoint {
                host: "192.0.2.53".into(),
                port,
            },
            domain: None,
            domain_source: None,
            query_domain: None,
            tags: Default::default(),
            protocol,
            application: None,
            network: flow::NetworkContext {
                interface: None,
                interface_type: None,
                service: None,
                is_bound: None,
            },
            inbound: None,
        };
        let metadata = |flow, rule| ConnectionMeta::from_descriptor(&flow, Backend::Unknown, rule);
        assert_eq!(
            metadata(flow(53, None), None).protocol.as_deref(),
            Some("dns")
        );
        assert_eq!(
            metadata(flow(5353, None), Some("DNS")).protocol.as_deref(),
            Some("dns")
        );
        assert_eq!(metadata(flow(443, None), None).protocol, None);
        let quic = flow(443, Some(flow::AppProtocol::Quic));
        assert_eq!(
            metadata(quic, Some("DNS")).protocol.as_deref(),
            Some("quic")
        );
    }

    #[test]
    fn connection_properties_update_and_survive_close() {
        let manager = SessionManager::default();
        let session = manager.create_active(
            flow::Transport::Tcp,
            ConnectionMeta {
                target_host: "example.com".into(),
                target_port: 443,
                app_name: "Test".into(),
                app_identifier: "test".into(),
                matched_rule: Some("DOMAIN,example.com,PROXY".into()),
                tags: [("browser".into(), flow::TagValue::Bool(true))].into(),
                ..ConnectionMeta::default()
            },
            "PROXY",
            true,
        );
        let accepted = Arc::new(AtomicBool::new(false));
        let info = ConnectionInfo::new(true, accepted.clone());
        info.mark_early_data_sent();
        *session.active().connection_info.lock().unwrap() = info;
        let before = manager.snapshot();
        assert!(before.active[0].connection_reused);
        assert!(!before.active[0].zero_rtt);
        assert_eq!(
            before.active[0].flow.matched_rule.as_deref(),
            Some("DOMAIN,example.com,PROXY")
        );
        manager.close_active(session.id, "Disconnected");
        accepted.store(true, Ordering::Release);
        let after = manager.snapshot();
        assert!(after.closed[0].zero_rtt);
        assert!(after.closed[0].connection_reused);
        let json: serde_json::Value = serde_json::from_str(&manager.snapshot_json()).unwrap();
        assert_eq!(json["closed"][0]["zeroRtt"], true);
        assert_eq!(json["closed"][0]["connectionReused"], true);
        assert_eq!(json["closed"][0]["matchedRule"], "DOMAIN,example.com,PROXY");
        assert_eq!(json["closed"][0]["tags"]["browser"], true);
    }
}
