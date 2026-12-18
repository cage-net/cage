//! Control-plane sync, user sync, inbound hard restarts, and local recovery for managed nodes.
use super::*;
use inbound::{DynamicUserRegistry, UserEntry};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, OpenOptions},
    future::Future,
    io::Write,
    path::Path,
};

#[path = "agent_ws.rs"]
mod agent_ws;
use agent_ws::AgentSocket;

pub const PROTOCOL_VERSION: u32 = 1;
const STATE_VERSION: u32 = 1;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const POLL_TIMEOUT: Duration = Duration::from_secs(15);
const WS_PROBE_INTERVAL: Duration = Duration::from_secs(300);
const WS_RECONNECT_INTERVAL: Duration = Duration::from_secs(30);
const WS_STATUS_INTERVAL: Duration = Duration::from_secs(60);
const MAX_CONFIG_ERROR_CHARS: usize = 512;
const MAX_NODE_ID_BYTES: usize = 128;

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserRateLimit {
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "is_zero"
    )]
    upload: u64,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "is_zero"
    )]
    download: u64,
}

impl From<UserRateLimit> for outbound::rate_limit::RateLimit {
    fn from(limit: UserRateLimit) -> Self {
        Self {
            upload: limit.upload,
            download: limit.download,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    id: String,
    uuid: String,
    password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_psk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rate_limit: Option<UserRateLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_connections: Option<u32>,
}
impl User {
    fn entry(&self) -> Result<UserEntry, String> {
        Ok(UserEntry {
            user_id: self.id.clone().into(),
            uuid: outbound::parse_uuid(&self.uuid).map_err(|_| "Invalid control user UUID")?,
            password: self.password.clone().into(),
            previous_password: self.previous_psk.as_deref().map(Arc::from),
            vless_vision: self.flow.as_deref() == Some(vless::VISION),
            rate_limit: self.rate_limit.map(Into::into),
            max_connections: self.max_connections,
        })
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Totals {
    rx_bytes: u64,
    tx_bytes: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Usage {
    user_id: String,
    rx_bytes: u64,
    tx_bytes: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    batch_id: String,
    window_start: u64,
    window_end: u64,
    usage: Vec<Usage>,
}

struct SourceWindow {
    id: String,
    sampled_at: tokio::time::Instant,
    window_secs: u64,
    regions: Vec<node_telemetry::RegionTraffic>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigError {
    config_rev: u64,
    message: String,
    #[serde(default)]
    occurred_at: u64,
}

impl ConfigError {
    fn new(config_rev: u64, raw: &str) -> Self {
        let cleaned: String = raw
            .chars()
            .map(|ch| if ch.is_control() { ' ' } else { ch })
            .collect();
        let trimmed = cleaned.trim();
        let message = if trimmed.chars().count() > MAX_CONFIG_ERROR_CHARS {
            let prefix: String = trimmed.chars().take(MAX_CONFIG_ERROR_CHARS - 3).collect();
            format!("{prefix}...")
        } else {
            trimmed.to_owned()
        };
        Self {
            config_rev,
            message,
            occurred_at: now(),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct State {
    version: u32,
    #[serde(default)]
    control_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_id: Option<String>,
    #[serde(default)]
    config_rev: u64,
    #[serde(default)]
    users_rev: u64,
    #[serde(default)]
    config: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config_error: Option<ConfigError>,
    #[serde(default)]
    users: Vec<User>,
    #[serde(default)]
    accounted: BTreeMap<String, Totals>,
    #[serde(default)]
    pending: Option<Report>,
    #[serde(default)]
    window_start: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SourceTrafficPayload<'a> {
    window_id: &'a str,
    age_secs: u64,
    window_secs: u64,
    regions: &'a [node_telemetry::RegionTraffic],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PollRequest<'a> {
    protocol_version: u32,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<&'a str>,
    config_rev: u64,
    users_rev: u64,
    ack_config_rev: u64,
    ack_users_rev: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_error: Option<&'a ConfigError>,
    metrics: node_telemetry::Metrics,
    traffic_reports: Vec<&'a Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_traffic: Option<SourceTrafficPayload<'a>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum ProtocolVersionField {
    #[default]
    V1,
    Unsupported(String),
}

fn deserialize_protocol_version<'de, D>(deserializer: D) -> Result<ProtocolVersionField, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    if value.as_u64() == Some(u64::from(PROTOCOL_VERSION)) {
        Ok(ProtocolVersionField::V1)
    } else {
        let label = match &value {
            serde_json::Value::Number(num) => num.to_string(),
            serde_json::Value::Null => "null".into(),
            serde_json::Value::Bool(_) => "boolean".into(),
            serde_json::Value::String(_) => "string".into(),
            serde_json::Value::Array(_) => "array".into(),
            serde_json::Value::Object(_) => "object".into(),
        };
        Ok(ProtocolVersionField::Unsupported(label))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PollVersionProbe {
    #[serde(default, deserialize_with = "deserialize_protocol_version")]
    protocol_version: ProtocolVersionField,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Poll {
    #[serde(default, deserialize_with = "deserialize_protocol_version")]
    protocol_version: ProtocolVersionField,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    traffic_acks: Vec<Ack>,
    #[serde(default)]
    config_sync: Option<ConfigSync>,
    #[serde(default)]
    users_update: Option<UsersUpdate>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ack {
    batch_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigSync {
    config_rev: u64,
    config: serde_json::Value,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum UsersUpdate {
    Sync {
        #[serde(rename = "usersRev")]
        revision: u64,
        #[serde(default, deserialize_with = "null_as_default")]
        users: Vec<User>,
    },
    Patch {
        #[serde(rename = "fromRev")]
        from: u64,
        #[serde(rename = "toRev")]
        to: u64,
        #[serde(default, deserialize_with = "null_as_default")]
        upsert: Vec<User>,
        #[serde(default, deserialize_with = "null_as_default")]
        revoke: Vec<String>,
    },
    #[serde(other)]
    Unknown,
}

fn unsupported_protocol_error(version: &str) -> String {
    format!(
        "Unsupported control plane protocol version: {version} (only protocolVersion: {PROTOCOL_VERSION} is supported)"
    )
}

fn decode_poll_response(bytes: &[u8]) -> Result<Poll, String> {
    match serde_json::from_slice::<Poll>(bytes) {
        Ok(poll) => {
            if let ProtocolVersionField::Unsupported(version) = &poll.protocol_version {
                return Err(unsupported_protocol_error(version));
            }
            if let Some(node_id) = &poll.node_id
                && (node_id.trim().is_empty()
                    || node_id.len() > MAX_NODE_ID_BYTES
                    || node_id.bytes().any(|byte| byte.is_ascii_control()))
            {
                return Err("Invalid node ID in control plane response".into());
            }
            Ok(poll)
        }
        Err(_) => {
            if let Ok(probe) = serde_json::from_slice::<PollVersionProbe>(bytes)
                && let ProtocolVersionField::Unsupported(version) = &probe.protocol_version
            {
                return Err(unsupported_protocol_error(version));
            }
            Err("Invalid control plane response format".into())
        }
    }
}

fn parse_control_url(control_url: &str) -> Result<reqwest::Url, String> {
    if control_url.is_empty()
        || control_url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err("Invalid control plane URL".into());
    }
    let url = reqwest::Url::parse(control_url).map_err(|_| "Invalid control plane URL")?;
    if url.scheme() != "https"
        && !(url.scheme() == "http"
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
    {
        return Err("Control plane must use HTTPS (HTTP is allowed for local development)".into());
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err("Control plane URL must be a bare origin without credentials".into());
    }
    Ok(url)
}

fn validate_token(token: &str) -> Result<(), String> {
    if token.is_empty() || !token.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err("Invalid node token".into());
    }
    Ok(())
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn save(path: &Path, state: &State) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| e.to_string())?;
    file.write_all(&serde_json::to_vec(state).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    fs::rename(tmp, path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    fs::File::open(path.parent().unwrap())
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(())
}
struct Running {
    config: InboundConfig,
    task: tokio::task::JoinHandle<io::Result<()>>,
    cable_admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
    wire: Option<Arc<cage_wire::server::Handler>>,
}
struct RunningIngress {
    key: serde_json::Value,
    addresses: Vec<SocketAddr>,
    dns_exit: outbound::Exit,
    task: tokio::task::JoinHandle<io::Result<()>>,
    admissions: HashMap<String, Option<Arc<cage_cable::server::ConnectionAdmission>>>,
    wire_handlers: HashMap<String, Arc<cage_wire::server::Handler>>,
}
struct RunningDns {
    key: serde_json::Value,
    addresses: Vec<SocketAddr>,
    exit: outbound::Exit,
    task: tokio::task::JoinHandle<io::Result<()>>,
}

struct ListenerPlan {
    desired: BTreeMap<String, InboundConfig>,
    removed: Vec<String>,
    referenced: HashSet<String>,
    addresses: Arc<Vec<SocketAddr>>,
    ingress_addresses: Vec<SocketAddr>,
    ingress_key: serde_json::Value,
    rebuild_ingress: bool,
    dns_addresses: Vec<SocketAddr>,
    dns_key: serde_json::Value,
    dns_exit: outbound::Exit,
    rebuild_dns: bool,
}

async fn bind_listener<T, F>(
    retry_retired_port: bool,
    mut bind: impl FnMut() -> F,
) -> Result<T, String>
where
    F: Future<Output = Result<T, String>>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let result = bind().await;
        if !retry_retired_port
            || !result
                .as_ref()
                .is_err_and(|error| error.contains("Address already in use"))
            || tokio::time::Instant::now() >= deadline
        {
            return result;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct Node {
    registry: DynamicUserRegistry,
    running: BTreeMap<String, Running>,
    ingress: Option<RunningIngress>,
    dns: Option<RunningDns>,
    live: Option<LiveEngine>,
    telemetry: Arc<node_telemetry::Telemetry>,
    flows: Arc<super::flow_admission::FlowAdmission>,
    files: certificates::Resolvers,
    #[cfg(feature = "acme")]
    acme: Option<acme::ManagerHandle>,
    #[cfg(feature = "acme")]
    acme_key: serde_json::Value,
    #[cfg(feature = "acme")]
    resolvers: HashMap<String, Arc<tls::DynamicCertResolver>>,
}
#[cfg(feature = "acme")]
fn acme_configuration_key(config: &ProxyConfig) -> serde_json::Value {
    let orders: BTreeMap<_, _> = config
        .server_certificates()
        .filter_map(|(id, source)| Some((id, source.acme.as_ref()?)))
        .collect();
    if orders.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::json!({"global":config.acme,"orders":orders})
    }
}
impl Node {
    fn new() -> Self {
        Self {
            registry: DynamicUserRegistry::default(),
            running: BTreeMap::new(),
            ingress: None,
            dns: None,
            live: None,
            telemetry: Arc::new(node_telemetry::Telemetry::new()),
            flows: Arc::new(super::flow_admission::FlowAdmission::new(None)),
            files: HashMap::new(),
            #[cfg(feature = "acme")]
            acme: None,
            #[cfg(feature = "acme")]
            acme_key: serde_json::Value::Null,
            #[cfg(feature = "acme")]
            resolvers: HashMap::new(),
        }
    }
    async fn configure(&mut self, value: &serde_json::Value, revision: u64) -> Result<(), String> {
        let config: ProxyConfig =
            serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        let mut config = config.effective()?.into_owned();
        certificates::apply_service_ids(&config.certs, &mut config.inbounds);
        let mut routing = config.clone();
        routing.inbounds.clear();
        routing.ingress.clear();
        engine::providers::prepare_geo(&routing, None).await?;
        let prepared = Arc::new(Engine::new(&routing)?);
        let mut validation = config.clone();
        for inbound in &mut validation.inbounds {
            if !inbound.users.is_empty() {
                return Err("Managed topology must not include user credentials".into());
            }
            inbound.users = vec![serde_json::from_value(serde_json::json!({
                "uuid": if matches!(inbound.kind, InboundKind::Trojan | InboundKind::Hysteria2 | InboundKind::AnyTls) { "" } else { "11111111-1111-1111-1111-111111111111" },
                "password": match inbound.kind { InboundKind::Vless => None, InboundKind::CageCable | InboundKind::CageWire => Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), _ => Some("topology-validation") }
            })).map_err(|e| e.to_string())?];
        }
        validation.validate()?;
        let desired: BTreeMap<_, _> = config
            .inbounds
            .iter()
            .map(|inbound| (inbound.name.clone(), inbound.clone()))
            .collect();
        if desired.len() != config.inbounds.len() {
            return Err("Control configuration contains duplicate inbound names".into());
        }
        for inbound in desired.values() {
            if matches!(
                inbound.kind,
                InboundKind::Mixed | InboundKind::Transparent | InboundKind::Tun
            ) {
                return Err("Managed mode only supports authenticated protocol inbounds".into());
            }
        }
        let dns_exit = if config.dns.is_some() {
            config.dns_exit()?
        } else {
            outbound::Exit::default()
        };
        let files = certificates::load_files(&config, &self.files)?;
        #[allow(unused_mut)]
        let mut previous_resolvers = self.files.clone();
        #[allow(unused_mut)]
        let mut resolvers = files.clone();
        #[cfg(feature = "acme")]
        {
            previous_resolvers.extend(self.resolvers.clone());
            let key = acme_configuration_key(&config);
            if key != self.acme_key {
                let next = super::build_acme_manager(&config)?;
                if let Some(old) = self.acme.take() {
                    old.shutdown().await;
                }
                self.acme_key = serde_json::Value::Null;
                self.resolvers = match next {
                    Some((manager, resolvers)) => {
                        self.acme = Some(manager.start(true).await?);
                        resolvers
                    }
                    None => HashMap::new(),
                };
                self.acme_key = key;
            }
            resolvers.extend(self.resolvers.clone());
        }
        let plan = self.plan_listeners(&config, desired, dns_exit, &previous_resolvers, &resolvers);
        self.apply_listener_plan(&config, prepared, revision, &resolvers, plan)
            .await?;
        self.files = files;
        Ok(())
    }

    fn plan_listeners(
        &self,
        config: &ProxyConfig,
        desired: BTreeMap<String, InboundConfig>,
        dns_exit: outbound::Exit,
        previous_resolvers: &certificates::Resolvers,
        resolvers: &certificates::Resolvers,
    ) -> ListenerPlan {
        let referenced: HashSet<String> = config
            .ingress
            .iter()
            .flat_map(|entry| &entry.routes)
            .filter_map(|route| route.inbound.as_deref())
            .map(str::to_lowercase)
            .collect();
        let ingress_addresses: Vec<_> = config
            .ingress
            .iter()
            .flat_map(|i| i.listen.iter().copied())
            .collect();
        let ingress_addresses_changed = self
            .ingress
            .as_ref()
            .map_or(&[][..], |old| old.addresses.as_slice())
            != ingress_addresses.as_slice();
        let addresses = Arc::new(
            config
                .inbounds
                .iter()
                .flat_map(|i| i.listen.iter().copied())
                .chain(ingress_addresses.iter().copied())
                .collect::<Vec<_>>(),
        );
        let ingress_transmit = config.tweak.quic_transmit();
        let dns_addresses: Vec<_> = config
            .dns
            .iter()
            .flat_map(|dns| dns.listen.iter().map(|listener| *listener.address()))
            .collect();
        let encrypted_dns = || config.dns.iter().flat_map(dns::Config::encrypted_listeners);
        let dns_key = serde_json::json!({
            "listen": config.dns.as_ref().map(|dns| &dns.listen),
            "quicTransmit": encrypted_dns().any(|listener| listener.kind == dns::EncryptedProtocol::Doq)
                .then_some((ingress_transmit.segments, ingress_transmit.datagrams)),
        });
        let ingress_key = serde_json::json!({
            "quicTransmit": config.ingress.iter().any(|entry| entry.h3).then_some((ingress_transmit.segments, ingress_transmit.datagrams)),
            "entries": config.ingress,
            "targets": config.inbounds.iter().filter(|i| referenced.contains(&i.name.to_lowercase())).collect::<Vec<_>>(),
            "addresses": addresses.as_ref(),
        });
        let removed: Vec<_> = self
            .running
            .iter()
            .filter(|(name, old)| {
                ingress_addresses_changed
                    || desired.get(*name).is_none_or(|new| {
                        serde_json::to_value(new).ok() != serde_json::to_value(&old.config).ok()
                            || certificates::changed(
                                certificates::for_inbound(previous_resolvers, &old.config),
                                certificates::for_inbound(resolvers, new),
                            )
                    })
                    || old.task.is_finished()
            })
            .map(|(name, _)| name.clone())
            .collect();
        let rebuild_ingress = self.ingress.as_ref().is_none_or(|old| {
            old.key != ingress_key
                || old.task.is_finished()
                || old.dns_exit != dns_exit
                    && config
                        .ingress
                        .iter()
                        .any(|entry| entry.routes.iter().any(|route| route.doh.is_some()))
                || config.ingress.iter().any(|entry| {
                    certificates::changed(
                        certificates::for_ingress(previous_resolvers, entry),
                        certificates::for_ingress(resolvers, entry),
                    )
                })
        }) || config.ingress.is_empty();
        let rebuild_dns = self.dns.as_ref().is_none_or(|old| {
            old.key != dns_key
                || old.exit != dns_exit
                || old.task.is_finished()
                || encrypted_dns().any(|listener| {
                    let id = format!("certs:{}", listener.tls.cert_ref);
                    certificates::changed(previous_resolvers.get(&id), resolvers.get(&id))
                })
        });
        ListenerPlan {
            desired,
            removed,
            referenced,
            addresses,
            ingress_addresses,
            ingress_key,
            rebuild_ingress,
            dns_addresses,
            dns_key,
            dns_exit,
            rebuild_dns,
        }
    }

    async fn retire_listeners(&mut self, plan: &ListenerPlan) -> HashSet<u16> {
        let mut retired_ports = HashSet::new();
        // Drain handlers that are being completely retired. A handler still
        // shared with an unchanged listener is not globally drained.
        let mut retiring = Vec::new();
        for handler in plan
            .removed
            .iter()
            .filter_map(|name| self.running.get(name)?.wire.as_ref())
        {
            let retained = !plan.rebuild_ingress
                && self.ingress.as_ref().is_some_and(|old| {
                    old.wire_handlers
                        .values()
                        .any(|other| Arc::ptr_eq(other, handler))
                });
            if !retained {
                retiring.push(handler.clone());
            }
        }
        if plan.rebuild_ingress
            && let Some(old) = &self.ingress
        {
            for handler in old.wire_handlers.values() {
                let retained = self.running.iter().any(|(name, run)| {
                    !plan.removed.contains(name)
                        && run
                            .wire
                            .as_ref()
                            .is_some_and(|other| Arc::ptr_eq(other, handler))
                });
                if !retained {
                    retiring.push(handler.clone());
                }
            }
        }
        super::drain_wire_handlers(retiring).await;
        if plan.rebuild_dns
            && let Some(old) = self.dns.take()
        {
            retired_ports.extend(old.addresses.iter().map(SocketAddr::port));
            old.task.abort();
            let _ = old.task.await;
        }
        if plan.rebuild_ingress
            && let Some(old) = self.ingress.take()
        {
            retired_ports.extend(old.addresses.iter().map(SocketAddr::port));
            old.task.abort();
            let _ = old.task.await;
        }
        for name in &plan.removed {
            let old = self.running.remove(name).unwrap();
            retired_ports.extend(old.config.listen.iter().map(|address| address.port()));
            old.task.abort();
            let _ = old.task.await;
        }
        retired_ports
    }

    async fn apply_listener_plan(
        &mut self,
        config: &ProxyConfig,
        prepared: Arc<Engine>,
        revision: u64,
        resolvers: &certificates::Resolvers,
        plan: ListenerPlan,
    ) -> Result<(), String> {
        let retired_ports = self.retire_listeners(&plan).await;
        let ListenerPlan {
            desired,
            referenced,
            addresses,
            ingress_addresses,
            ingress_key,
            rebuild_ingress,
            dns_addresses,
            dns_key,
            dns_exit,
            rebuild_dns,
            ..
        } = plan;
        let ingress_transmit = config.tweak.quic_transmit();
        let live = self
            .live
            .clone()
            .unwrap_or_else(|| LiveEngine::prepare(prepared.clone(), revision));
        let mut admissions = HashMap::new();
        for inbound in desired.values() {
            let admission = self
                .running
                .get(&inbound.name)
                .and_then(|running| running.cable_admission.clone())
                .or_else(|| {
                    self.ingress.as_ref().and_then(|running| {
                        running.admissions.get(&inbound.name).cloned().flatten()
                    })
                })
                .or_else(|| super::protocol_listener::cable_admission(inbound));
            admissions.insert(inbound.name.clone(), admission);
        }
        let mut wire_handlers = HashMap::new();
        for inbound in desired
            .values()
            .filter(|inbound| inbound.kind == InboundKind::CageWire)
        {
            let existing = self
                .running
                .get(&inbound.name)
                .and_then(|old| old.wire.clone())
                .or_else(|| {
                    self.ingress
                        .as_ref()
                        .and_then(|old| old.wire_handlers.get(&inbound.name).cloned())
                });
            let handler = match existing {
                Some(handler) => handler,
                None => Arc::new(super::protocol_listener::wire_handler(
                    inbound,
                    self.registry.clone(),
                    Some(self.flows.clone()),
                )?),
            };
            wire_handlers.insert(inbound.name.clone(), handler);
        }
        let mut added = Vec::new();
        for (name, inbound) in desired {
            if self.running.contains_key(&name) || inbound.listen.is_empty() {
                continue;
            }
            // Bind each listen address separately; one task owns the entire inbound so hard restarts shut all of them down together.
            let mut listeners = Vec::new();
            let cable_admission = admissions.get(&name).cloned().flatten();
            let wire = wire_handlers.get(&name).cloned();
            for address in &inbound.listen {
                let single = inbound.at(*address);
                let listener = bind_listener(retired_ports.contains(&address.port()), || {
                    super::protocol_listener::bind_with_user_registry_and_wire(
                        &single,
                        ingress_transmit,
                        certificates::for_inbound(resolvers, &inbound).cloned(),
                        Some(self.registry.clone()),
                        cable_admission.clone(),
                        wire.clone(),
                    )
                })
                .await?;
                listeners.push(listener);
            }
            added.push((name, inbound, listeners, cable_admission, wire));
        }
        let mut ingress_listeners = Vec::new();
        let mut ingress_acceptors = Vec::new();
        if rebuild_ingress && !config.ingress.is_empty() {
            let mut targets = HashMap::new();
            for inbound in &config.inbounds {
                if !referenced.contains(&inbound.name.to_lowercase()) {
                    continue;
                }
                let (tx, rx) = tokio::sync::mpsc::channel(128);
                let target = super::ingress::InboundTarget::build_with_wire(
                    inbound,
                    self.registry.clone(),
                    tx,
                    admissions.get(&inbound.name).cloned().flatten(),
                    wire_handlers.get(&inbound.name).cloned(),
                )?;
                targets.insert(inbound.name.to_lowercase(), Arc::new(target));
                ingress_acceptors.push((inbound.clone(), rx));
            }
            for entry in &config.ingress {
                let retry_port = entry
                    .listen
                    .iter()
                    .any(|address| retired_ports.contains(&address.port()));
                let bound = bind_listener(retry_port, || {
                    super::ingress::Listener::bind_all(
                        entry,
                        &config.inbounds,
                        &targets,
                        certificates::for_ingress(resolvers, entry).cloned(),
                        ingress_transmit,
                        (&live, dns_exit),
                    )
                })
                .await?;
                ingress_listeners.extend(bound);
            }
        }
        let dns_listeners = if rebuild_dns && !dns_addresses.is_empty() {
            let retry_port = dns_addresses
                .iter()
                .any(|address| retired_ports.contains(&address.port()));
            bind_listener(retry_port, || {
                super::dns_server::Listeners::bind(
                    config.dns.as_ref(),
                    true,
                    resolvers,
                    ingress_transmit,
                    &live,
                    dns_exit,
                )
            })
            .await?
        } else {
            None
        };
        self.flows.set_limit(config.max_inbound_flows);
        live.publish(prepared, revision);
        self.live = Some(live.clone());
        for (name, inbound, listeners, cable_admission, wire) in added {
            let owned = inbound.clone();
            let flow_live = live.clone();
            let all_addresses = addresses.clone();
            let telemetry = self.telemetry.clone();
            let flows = self.flows.clone();
            let task = tokio::spawn(async move {
                let mut workers = tokio::task::JoinSet::new();
                for listener in listeners {
                    workers.spawn(super::serve_protocol(
                        listener,
                        owned.clone(),
                        flow_live.clone(),
                        all_addresses.clone(),
                        Some(telemetry.clone()),
                        flows.clone(),
                    ));
                }
                match workers.join_next().await {
                    Some(Ok(result)) => result,
                    Some(Err(error)) => Err(io::Error::other(error)),
                    None => Ok(()),
                }
            });
            self.running.insert(
                name,
                Running {
                    config: inbound,
                    task,
                    cable_admission,
                    wire,
                },
            );
        }
        if !ingress_listeners.is_empty() {
            let live = live.clone();
            let telemetry = self.telemetry.clone();
            let flows = self.flows.clone();
            let task = tokio::spawn(async move {
                let mut workers = tokio::task::JoinSet::new();
                for (inbound, rx) in ingress_acceptors {
                    workers.spawn(super::serve_accepted_channel(
                        rx,
                        inbound,
                        live.clone(),
                        addresses.clone(),
                        Some(telemetry.clone()),
                        flows.clone(),
                    ));
                }
                for listener in ingress_listeners {
                    workers.spawn(listener.serve());
                }
                match workers.join_next().await {
                    Some(Ok(result)) => result,
                    Some(Err(error)) => Err(io::Error::other(error)),
                    None => Ok(()),
                }
            });
            admissions.retain(|name, _| referenced.contains(&name.to_lowercase()));
            wire_handlers.retain(|name, _| referenced.contains(&name.to_lowercase()));
            self.ingress = Some(RunningIngress {
                key: ingress_key,
                addresses: ingress_addresses,
                dns_exit,
                task,
                admissions,
                wire_handlers,
            });
        }
        if let Some(listeners) = dns_listeners {
            self.dns = Some(RunningDns {
                key: dns_key,
                addresses: dns_addresses,
                exit: dns_exit,
                task: tokio::spawn(listeners.serve(live, dns_exit)),
            });
        }
        Ok(())
    }

    async fn apply_config_sync(
        &mut self,
        sync: ConfigSync,
        state: &mut State,
    ) -> Result<bool, String> {
        match self.configure(&sync.config, sync.config_rev).await {
            Ok(()) => {
                state.config = Some(sync.config);
                state.config_rev = sync.config_rev;
                state.config_error = None;
                Ok(true)
            }
            Err(error) => {
                tracing::warn!(%error, config_rev = sync.config_rev, "Failed to apply control configuration; rolling back to previous revision");
                state.config_error = Some(ConfigError::new(sync.config_rev, &error));
                if let Some(previous) = &state.config
                    && let Err(rollback_error) = self.configure(previous, state.config_rev).await
                {
                    return Err(format!(
                        "Failed to apply control configuration ({error}), and rollback to previous revision also failed: {rollback_error}"
                    ));
                }
                Ok(false)
            }
        }
    }

    async fn stop(&mut self) {
        let mut handlers = self
            .running
            .values()
            .filter_map(|old| old.wire.clone())
            .collect::<Vec<_>>();
        if let Some(old) = &self.ingress {
            handlers.extend(old.wire_handlers.values().cloned());
        }
        super::drain_wire_handlers(handlers).await;
        if let Some(old) = self.dns.take() {
            old.task.abort();
            let _ = old.task.await;
        }
        if let Some(old) = self.ingress.take() {
            old.task.abort();
            let _ = old.task.await;
        }
        for (_, old) in std::mem::take(&mut self.running) {
            old.task.abort();
            let _ = old.task.await;
        }
        #[cfg(feature = "acme")]
        if let Some(acme) = self.acme.take() {
            acme.shutdown().await;
        }
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        if let Some(old) = &self.dns {
            old.task.abort();
        }
        if let Some(old) = &self.ingress {
            old.task.abort();
        }
        for old in self.running.values() {
            old.task.abort();
        }
    }
}
fn replace_users(
    registry: &DynamicUserRegistry,
    revision: u64,
    users: &[User],
) -> Result<(), String> {
    if revision == 0 {
        return Ok(());
    }
    registry
        .sync(
            revision,
            users.iter().map(User::entry).collect::<Result<_, _>>()?,
        )
        .map_err(|e| e.to_string())
}
/// Captures deltas from the raw cumulative ledger; persists batch and cursor together so lost ACKs resend the same batch.
fn capture(state: &mut State, directory: &Path) -> Result<(), String> {
    if state.pending.is_some() {
        return Ok(());
    }
    let rows = session::traffic::read(directory, None).map_err(|e| e.to_string())?;
    let mut usage = Vec::new();
    for row in rows {
        let previous = state.accounted.entry(row.user_id.clone()).or_default();
        if row.rx_bytes < previous.rx_bytes || row.tx_bytes < previous.tx_bytes {
            return Err("Local traffic ledger is behind the reporting cursor; reporting halted to prevent double billing".into());
        }
        let rx = row.rx_bytes - previous.rx_bytes;
        let tx = row.tx_bytes - previous.tx_bytes;
        if rx != 0 || tx != 0 {
            usage.push(Usage {
                user_id: row.user_id,
                rx_bytes: rx,
                tx_bytes: tx,
            });
        }
        *previous = Totals {
            rx_bytes: row.rx_bytes,
            tx_bytes: row.tx_bytes,
        };
    }
    if !usage.is_empty() {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|e| e.to_string())?;
        let window_end = now();
        state.pending = Some(Report {
            batch_id: random.iter().map(|byte| format!("{byte:02x}")).collect(),
            window_start: state.window_start,
            window_end,
            usage,
        });
        state.window_start = window_end;
    }
    Ok(())
}

fn load_or_init_state(state_path: &Path, control_origin: &str) -> Result<(State, bool), String> {
    let fresh = !state_path.try_exists().map_err(|e| e.to_string())?;
    let mut state: State = match fs::read(state_path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("Invalid control cache: {e}"))?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => State {
            version: STATE_VERSION,
            control_url: control_origin.to_owned(),
            window_start: now(),
            ..Default::default()
        },
        Err(error) => return Err(error.to_string()),
    };
    if state.version != STATE_VERSION || state.control_url != control_origin {
        return Err("Control cache version or control plane URL mismatch; use a separate data directory".into());
    }
    if state
        .config_error
        .as_ref()
        .is_some_and(|err| err.config_rev <= state.config_rev)
    {
        state.config_error = None;
    }
    Ok((state, fresh))
}

fn build_poll_request<'a>(
    state: &'a State,
    pull_users: bool,
    metrics: node_telemetry::Metrics,
    source_traffic: Option<&'a SourceWindow>,
) -> PollRequest<'a> {
    PollRequest {
        protocol_version: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION"),
        node_id: state.node_id.as_deref(),
        config_rev: state.config_rev,
        users_rev: if pull_users { 0 } else { state.users_rev },
        ack_config_rev: state.config_rev,
        ack_users_rev: state.users_rev,
        config_error: state.config_error.as_ref(),
        metrics,
        traffic_reports: state.pending.iter().collect(),
        source_traffic: source_traffic.map(|window| SourceTrafficPayload {
            window_id: &window.id,
            age_secs: window.sampled_at.elapsed().as_secs(),
            window_secs: window.window_secs,
            regions: &window.regions,
        }),
    }
}

async fn send_poll(
    client: &reqwest::Client,
    endpoint: &reqwest::Url,
    token: &str,
    payload: &PollRequest<'_>,
) -> Result<Poll, String> {
    let response = client
        .post(endpoint.clone())
        .bearer_auth(token)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(payload)
        .send()
        .await
        .map_err(|e| {
            format!(
                "Control plane connection failed: {}",
                if e.is_timeout() {
                    "request timed out"
                } else {
                    "network unreachable"
                }
            )
        })?;
    if !response.status().is_success() {
        return Err(format!("Control plane returned HTTP {}", response.status()));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err("Control plane response is too large".into());
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Failed to read control plane response".to_owned())?
    {
        if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err("Control plane response is too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    decode_poll_response(&bytes)
}

pub async fn run(
    control_url: &str,
    token: &str,
    directory: &Path,
    interval: Duration,
    report_interval: Duration,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_inner(
        control_url,
        token,
        directory,
        interval,
        report_interval,
        stop,
        true,
    )
    .await
}

async fn run_inner(
    control_url: &str,
    token: &str,
    directory: &Path,
    interval: Duration,
    report_interval: Duration,
    stop: Arc<AtomicBool>,
    start_ledger: bool,
) -> Result<(), String> {
    let url = parse_control_url(control_url)?;
    validate_token(token)?;
    engine::set_data_dir(Some(directory.to_owned()));
    geo::set_data_directory(directory.join("geo"));
    #[cfg(feature = "acme")]
    acme::set_data_dir(Some(directory.to_owned()));
    let endpoint = url.join("api/v1/agent/poll").map_err(|e| e.to_string())?;
    let ws_endpoint = url.join("api/v1/agent/ws").map_err(|e| e.to_string())?;
    let control = directory.join("control");
    fs::create_dir_all(&control).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&control, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let state_path = control.join("state.json");
    let (mut state, fresh) = load_or_init_state(&state_path, url.as_str())?;
    let ledger = if start_ledger {
        Some(session::traffic::LocalLedger::start(directory, 1.0).map_err(|e| e.to_string())?)
    } else {
        None
    };
    if fresh && (start_ledger || directory.join("user-traffic.json").exists()) {
        // Baseline from the existing local ledger on first takeover so historical standalone usage is not re-reported.
        for row in session::traffic::read(directory, None).map_err(|e| e.to_string())? {
            state.accounted.insert(
                row.user_id,
                Totals {
                    rx_bytes: row.rx_bytes,
                    tx_bytes: row.tx_bytes,
                },
            );
        }
    }
    let mut node = Node::new();
    replace_users(&node.registry, state.users_rev, &state.users)?;
    if let Some(config) = &state.config {
        node.configure(config, state.config_rev).await?;
    }
    tls::install_default_crypto_provider();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(POLL_TIMEOUT)
        .user_agent(format!("Cage-Agent/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let elapsed = Duration::from_secs(now().saturating_sub(state.window_start));
    let mut next_report = tokio::time::Instant::now() + report_interval.saturating_sub(elapsed);
    let mut source_window_start = tokio::time::Instant::now();
    let mut source_traffic = None;
    let mut pull_users = false;
    let mut failed_config_rev: Option<u64> = None;
    let mut ws: Option<AgentSocket> = None;
    let mut next_ws_attempt = tokio::time::Instant::now();
    while !stop.load(Ordering::Acquire) {
        if node
            .running
            .values()
            .any(|running| running.task.is_finished())
            || node
                .dns
                .as_ref()
                .is_some_and(|running| running.task.is_finished())
            || node
                .ingress
                .as_ref()
                .is_some_and(|running| running.task.is_finished())
        {
            if let Some(config) = &state.config {
                node.configure(config, state.config_rev).await?;
            }
        }
        if ws.is_none() && tokio::time::Instant::now() >= next_ws_attempt {
            let connecting = AgentSocket::connect(&client, &ws_endpoint, token);
            match tokio::select! { _ = super::wait_stop(&stop) => break, result = connecting => result }
            {
                Ok(socket) => {
                    tracing::info!("Connected to control plane WebSocket");
                    ws = Some(socket);
                }
                Err(error) => {
                    tracing::debug!(%error, "Falling back to HTTPS polling for control plane");
                    next_ws_attempt = tokio::time::Instant::now() + WS_PROBE_INTERVAL;
                }
            }
        }
        let mut queued = state.clone();
        if queued.pending.is_none()
            && tokio::time::Instant::now() >= next_report
            && (start_ledger || directory.join("user-traffic.json").exists())
        {
            capture(&mut queued, directory)?;
            next_report = tokio::time::Instant::now() + report_interval;
        }
        save(&state_path, &queued)?;
        state = queued;
        let sampled_at = tokio::time::Instant::now();
        let window = sampled_at.duration_since(source_window_start);
        if window >= report_interval {
            source_traffic = node
                .telemetry
                .take_source_traffic()
                .map(|regions| SourceWindow {
                    id: session::instance_id(),
                    sampled_at,
                    window_secs: window.as_secs(),
                    regions,
                });
            source_window_start = sampled_at;
        }
        let payload = build_poll_request(
            &state,
            pull_users,
            node.telemetry.metrics(),
            source_traffic.as_ref(),
        );
        // Both transports carry the same request and response. On a lost WS
        // response, replay the already persisted batch via HTTP.
        let ws_response = if let Some(socket) = ws.as_mut() {
            let exchange = socket.exchange(&payload);
            match tokio::select! { _ = super::wait_stop(&stop) => break, result = exchange => result }
            {
                Ok(response) => Some(response),
                Err(error) => {
                    tracing::warn!(%error, "Control plane WebSocket sync failed; falling back to HTTPS polling");
                    ws = None;
                    next_ws_attempt = tokio::time::Instant::now() + WS_RECONNECT_INTERVAL;
                    None
                }
            }
        } else {
            None
        };
        let response = if let Some(response) = ws_response {
            Ok(response)
        } else {
            let poll = send_poll(&client, &endpoint, token, &payload);
            tokio::select! { _ = super::wait_stop(&stop) => break, response = poll => response }
        };
        let mut sync_immediately = false;
        let was_pull_users = pull_users;
        match response {
            Err(error) => tracing::warn!(%error, "Control plane poll failed; continuing with local state"),
            Ok(response) => {
                let mut next = state.clone();
                if let Some(node_id) = response.node_id {
                    if let Some(existing) = &next.node_id {
                        if existing != &node_id {
                            node.stop().await;
                            return Err(
                                "Node ID returned by control plane does not match local control cache; use a separate data directory"
                                    .into(),
                            );
                        }
                    } else {
                        next.node_id = Some(node_id);
                    }
                }
                if next.pending.as_ref().is_some_and(|pending| {
                    response
                        .traffic_acks
                        .iter()
                        .any(|ack| ack.batch_id == pending.batch_id)
                }) {
                    next.pending = None;
                }
                let mut users_changed = false;
                match response.users_update {
                    Some(UsersUpdate::Sync { revision, users }) if revision > next.users_rev => {
                        next.users_rev = revision;
                        next.users = users;
                        users_changed = true;
                        pull_users = false;
                    }
                    Some(UsersUpdate::Sync { revision, .. })
                        if pull_users && revision == next.users_rev =>
                    {
                        pull_users = false;
                    }
                    Some(UsersUpdate::Patch {
                        from,
                        to,
                        upsert,
                        revoke,
                    }) if from == next.users_rev && to > from => {
                        let mut ids = std::collections::HashSet::new();
                        let valid = revoke.iter().all(|id| ids.insert(id.as_str()))
                            && upsert.iter().all(|user| ids.insert(user.id.as_str()));
                        if !valid {
                            pull_users = true;
                            tracing::warn!("Control user patch has duplicates or conflicts; requesting full sync on next round");
                        } else {
                            let mut users: BTreeMap<_, _> =
                                next.users.into_iter().map(|u| (u.id.clone(), u)).collect();
                            for id in revoke {
                                users.remove(&id);
                            }
                            for user in upsert {
                                users.insert(user.id.clone(), user);
                            }
                            next.users = users.into_values().collect();
                            next.users_rev = to;
                            users_changed = true;
                        }
                    }
                    Some(UsersUpdate::Patch { from, to, .. })
                        if to > next.users_rev || from > next.users_rev =>
                    {
                        pull_users = true
                    }
                    Some(UsersUpdate::Unknown) => {
                        pull_users = true;
                        tracing::warn!("Received unknown control user update kind; requesting full sync on next round");
                    }
                    _ => {}
                }
                if users_changed {
                    // Validate in an isolated registry first, and publish to live traffic only after persistence succeeds.
                    let checked = next
                        .users
                        .iter()
                        .map(User::entry)
                        .collect::<Result<Vec<_>, _>>()
                        .and_then(|entries| {
                            DynamicUserRegistry::validate(entries).map_err(|e| e.to_string())
                        });
                    if let Err(error) = checked {
                        tracing::warn!(%error, "Control user table validation failed");
                        pull_users = true;
                        next.users = state.users.clone();
                        next.users_rev = state.users_rev;
                        users_changed = false;
                    }
                }
                if let Some(sync) = response
                    .config_sync
                    .filter(|sync| sync.config_rev > next.config_rev)
                {
                    let target_rev = sync.config_rev;
                    if failed_config_rev == Some(target_rev) {
                        tracing::debug!(
                            config_rev = target_rev,
                            "Skipping control configuration revision that already failed in this run"
                        );
                    } else {
                        match node.apply_config_sync(sync, &mut next).await {
                            Ok(true) => failed_config_rev = None,
                            Ok(false) => failed_config_rev = Some(target_rev),
                            Err(error) => {
                                let _ = save(&state_path, &next);
                                node.stop().await;
                                return Err(error);
                            }
                        }
                    }
                }
                if let Err(error) = save(&state_path, &next) {
                    node.stop().await;
                    return Err(format!("Failed to save control state; node stopped: {error}"));
                }
                if users_changed {
                    replace_users(&node.registry, next.users_rev, &next.users)?;
                }
                sync_immediately = next.config_rev != state.config_rev
                    || next.users_rev != state.users_rev
                    || next.config_error != state.config_error
                    || (pull_users && !was_pull_users);
                state = next;
            }
        }
        if let Some(socket) = ws.as_mut() {
            if sync_immediately {
                continue;
            }
            let now = tokio::time::Instant::now();
            let mut deadline =
                (now + WS_STATUS_INTERVAL).min(source_window_start + report_interval);
            if state.pending.is_some() || pull_users {
                deadline = deadline.min(now + interval);
            } else if start_ledger || directory.join("user-traffic.json").exists() {
                deadline = deadline.min(next_report);
            }
            match tokio::select! { _ = super::wait_stop(&stop) => break, result = socket.wait(deadline) => result }
            {
                Ok(()) => {}
                Err(error) => {
                    tracing::warn!(%error, "Control plane WebSocket disconnected; falling back to HTTPS polling");
                    ws = None;
                    next_ws_attempt = tokio::time::Instant::now() + WS_RECONNECT_INTERVAL;
                }
            }
        } else {
            tokio::select! { _=super::wait_stop(&stop)=>break, _=tokio::time::sleep(interval)=>{} }
        }
    }
    node.stop().await;
    if let Some(ledger) = ledger {
        ledger.finish().map_err(|e| e.to_string())?;
    }
    if start_ledger || directory.join("user-traffic.json").exists() {
        capture(&mut state, directory)?;
    }
    save(&state_path, &state)?;
    Ok(())
}

#[cfg(test)]
#[path = "agent_tests.rs"]
mod agent_tests;

#[cfg(test)]
#[path = "dns_server_tests.rs"]
mod dns_server_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "acme")]
    #[test]
    fn ingress_acme_changes_are_part_of_controlled_certificate_key() {
        let mut value = serde_json::json!({"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"acme","hosts":["first.example.test"]}},"fallback":"http://127.0.0.1:8080","routes":[]}]});
        let key = |value: &serde_json::Value| {
            acme_configuration_key(&serde_json::from_value(value.clone()).unwrap())
        };
        let first = key(&value);
        assert!(!first.is_null());
        value["ingress"][0]["tls"]["cert"]["hosts"][0] = "second.example.test".into();
        assert_ne!(key(&value), first);
        value["ingress"] = serde_json::json!([]);
        assert!(key(&value).is_null());
    }

    #[test]
    fn pending_batch_and_cursor_recover_without_recounting() {
        let root =
            std::env::temp_dir().join(format!("cage-agent-state-{}", session::instance_id()));
        fs::create_dir_all(&root).unwrap();
        let write_traffic = |rx, tx| {
            fs::write(root.join("user-traffic.json"), serde_json::to_vec(&serde_json::json!({"version":1,"users":[{
                "userId":"a","rxBytes":rx,"txBytes":tx,"weightedMicros":0,"settledBytes":0,"multiplierMicros":1000000
            }]})).unwrap()).unwrap();
        };
        write_traffic(10, 20);
        let mut state = State {
            version: STATE_VERSION,
            control_url: "https://mast.example.com/".into(),
            ..Default::default()
        };
        capture(&mut state, &root).unwrap();
        let first = state.pending.as_ref().unwrap().batch_id.clone();
        assert_eq!(state.pending.as_ref().unwrap().usage[0].rx_bytes, 10);
        save(&root.join("state.json"), &state).unwrap();
        let mut restored: State =
            serde_json::from_slice(&fs::read(root.join("state.json")).unwrap()).unwrap();
        write_traffic(15, 27);
        capture(&mut restored, &root).unwrap();
        assert_eq!(restored.pending.as_ref().unwrap().batch_id, first);
        restored.pending = None;
        capture(&mut restored, &root).unwrap();
        assert_ne!(restored.pending.as_ref().unwrap().batch_id, first);
        assert_eq!(
            (
                restored.pending.as_ref().unwrap().usage[0].rx_bytes,
                restored.pending.as_ref().unwrap().usage[0].tx_bytes
            ),
            (5, 7)
        );
        restored.pending = None;
        write_traffic(9, 20);
        assert!(capture(&mut restored, &root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod restart_tests {
    use super::*;

    #[tokio::test]
    async fn failed_listener_bind_restores_previous_config() {
        let available = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let previous_address = available.local_addr().unwrap();
        drop(available);
        let config = |address: SocketAddr| serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"vless","type":"vless","listen":address,"users":[]}]});
        let previous = config(previous_address);
        let mut state = State {
            config: Some(previous.clone()),
            config_rev: 1,
            ..State::default()
        };
        let mut node = Node::new();
        node.configure(&previous, 1).await.unwrap();
        let previous_task = node.running["vless"].task.id();

        let applied = node
            .apply_config_sync(
                ConfigSync {
                    config: config(occupied.local_addr().unwrap()),
                    config_rev: 2,
                },
                &mut state,
            )
            .await
            .unwrap();

        assert!(!applied);
        assert_eq!(state.config, Some(previous));
        assert_eq!(state.config_rev, 1);
        let config_error = state.config_error.as_ref().expect("failed config rev must be recorded");
        assert_eq!(config_error.config_rev, 2);
        assert!(!config_error.message.is_empty());
        assert_eq!(node.live.as_ref().unwrap().snapshot().revision, 1);
        assert_ne!(node.running["vless"].task.id(), previous_task);
        assert!(TcpStream::connect(previous_address).await.is_ok());
        node.stop().await;
    }

    #[tokio::test]
    async fn managed_ingress_reuses_registry_and_rebinds_on_config_change() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let root = std::env::temp_dir().join(format!("cage-agent-ingress-{}", session::instance_id()));
            fs::create_dir_all(&root).unwrap();
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            fs::write(root.join("cert.pem"), cert.cert.pem()).unwrap();
            fs::write(root.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = socket.local_addr().unwrap();
            drop(socket);
            let mut config = serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"vless","type":"vless","users":[]}],"certs":{"shared":{"type":"file","certificate":root.join("cert.pem"),"privateKey":root.join("key.pem")}},"ingress":[{"name":"edge","listen":address,"tls":{"cert":"shared"},"routes":[{"sni":"localhost","type":"connection","target":{"type":"inbound","name":"vless"}}],"h3":{"enabled":true}}]});
            let mut node = Node::new();
            node.registry.sync(1, vec![UserEntry {
                user_id: "managed-ingress".into(), uuid: [1; 16], password: "unused".into(),
                previous_password: None, vless_vision: false, rate_limit: None, max_connections: None,
            }]).unwrap();
            node.configure(&config, 1).await.unwrap();
            assert!(std::net::UdpSocket::bind(address).is_err());
            assert!(node.running.is_empty());
            let task_id = node.ingress.as_ref().unwrap().task.id();
            node.configure(&config, 2).await.unwrap();
            assert_eq!(node.ingress.as_ref().unwrap().task.id(), task_id);

            let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = echo.local_addr().unwrap();
            let worker = tokio::spawn(async move {
                let (mut stream, _) = echo.accept().await.unwrap();
                let (mut read, mut write) = tokio::io::split(&mut stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
            let client: ProxyConfig = serde_json::from_value(serde_json::json!({"proxies":[{"name":"remote","type":"vless","server":"127.0.0.1","port":address.port(),"uuid":"01010101-0101-0101-0101-010101010101","tls":{"sni":"localhost","skipCertVerify":true}}]})).unwrap();
            let proxy = Engine::new(&client).unwrap().proxy(0).unwrap();
            let mut stream = proxy.connect_tcp(&Target {
                host: target.ip().to_string(), port: target.port(),
            }, outbound::Exit::default()).await.unwrap();
            stream.write_all(b"hi").await.unwrap();
            let mut data = [0; 2];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hi");

            let replacement = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            fs::write(root.join("cert.pem"), replacement.cert.pem()).unwrap();
            fs::write(root.join("key.pem"), replacement.signing_key.serialize_pem()).unwrap();
            node.configure(&config, 3).await.unwrap();
            assert_ne!(node.ingress.as_ref().unwrap().task.id(), task_id);
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(2), stream.read(&mut data)).await.unwrap(),
                Ok(0) | Err(_)
            ));
            assert!(TcpStream::connect(address).await.is_ok());
            config["ingress"] = serde_json::json!([]);
            config["inbounds"] = serde_json::json!([]);
            node.configure(&config, 4).await.unwrap();
            assert!(node.ingress.is_none());
            node.stop().await;
            let udp = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Ok(socket) = std::net::UdpSocket::bind(address) { break socket; }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }).await.unwrap();
            drop(udp);
            worker.abort();
            fs::remove_dir_all(root).unwrap();
        }).await.unwrap();
    }

    #[tokio::test]
    async fn hard_restart_rebinds_quic_port_with_existing_connections() {
        let root = std::env::temp_dir().join(format!("cage-agent-quic-{}", session::instance_id()));
        fs::create_dir_all(&root).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        fs::write(root.join("cert.pem"), cert.cert.pem()).unwrap();
        fs::write(root.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        drop(socket);
        let mut config = serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"quic","type":"tuic","listen":address,"tls":{"cert":{"type":"file","certificate":root.join("cert.pem"),"privateKey":root.join("key.pem")}},"users":[]}]});
        let mut node = Node::new();
        node.registry
            .sync(
                1,
                vec![UserEntry {
                    user_id: "quic-restart".into(),
                    uuid: [1; 16],
                    password: "secret".into(),
                    previous_password: None,
                    vless_vision: false,
                    rate_limit: None,
                    max_connections: None,
                }],
            )
            .unwrap();
        node.configure(&config, 1).await.unwrap();
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let (mut read, mut write) = tokio::io::split(&mut stream);
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
        let client:ProxyConfig=serde_json::from_value(serde_json::json!({"proxies":[{"name":"quic","type":"tuic","server":"127.0.0.1","port":address.port(),"uuid":"01010101-0101-0101-0101-010101010101","password":"secret","tls":{"skipCertVerify":true}}]})).unwrap();
        let proxy = Engine::new(&client).unwrap().proxy(0).unwrap();
        let mut stream = proxy
            .connect_tcp(
                &Target {
                    host: target.ip().to_string(),
                    port: target.port(),
                },
                outbound::Exit::default(),
            )
            .await
            .unwrap();
        stream.write_all(b"hi").await.unwrap();
        let mut data = [0; 2];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hi");
        config["inbounds"][0]["congestion"] = "bbr-quiche".into();
        node.configure(&config, 2).await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), stream.read(&mut data))
                .await
                .unwrap(),
            Ok(0) | Err(_)
        ));
        node.stop().await;
        worker.abort();
        fs::remove_dir_all(root).unwrap();
    }
}
