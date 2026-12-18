//! ACME automatic certificate manager.
mod client;
mod dns01;
mod dns_persist;
mod http01;
mod schedule;
mod solver;
mod store;

#[cfg(test)]
mod tests;

pub use client::{
    AcmeClient, ClientOptions, EabCredentials, GOOGLE_DIRECTORY, LETSENCRYPT_DIRECTORY,
    LETSENCRYPT_STAGING_DIRECTORY, ZEROSSL_DIRECTORY, resolve_directory_url,
};
pub use http01::{Http01Backend, Http01Mode, Http01Solver};
pub use dns01::Dns01Config;
pub use solver::ChallengeKind;
pub use store::{default_storage_dir, resolve_storage_dir, set_data_dir};

use outbound::Exit;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use time::OffsetDateTime;
use tls::DynamicCertResolver;
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, watch},
    task::JoinSet,
};

use crate::solver::ChallengeSolver;
use crate::store::StoredCertificateMeta;

static NEXT_MANAGER_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_MANAGER: Mutex<Option<(u64, Weak<ManagerInner>)>> = Mutex::new(None);

/// Certificate subject identifier: domain name or public IPv4/IPv6 address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostId {
    Dns(String),
    Ip(IpAddr),
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(domain) => f.write_str(domain),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

impl HostId {
    pub fn is_wildcard(&self) -> bool {
        matches!(self, Self::Dns(domain) if domain.starts_with("*."))
    }

    /// Parses and validates a host identifier; supports domain names (including leading `*.` for DNS-01) and public IPs (bare or `[::]` bracketed).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("ACME hostname or IP must not be empty".into());
        }
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .filter(|inner| inner.parse::<IpAddr>().is_ok())
            .unwrap_or(trimmed);

        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            if !is_public_ip(ip) {
                return Err(format!("IP certificates only support public IPv4/IPv6 addresses; '{ip}' is not allowed"));
            }
            return Ok(Self::Ip(ip));
        }

        let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
        validate_dns_name(&normalized)?;
        Ok(Self::Dns(normalized))
    }
}

/// Validates a DNS domain name format (supports leading wildcard `*.example.com`).
pub fn validate_dns_name(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(format!("invalid length for ACME domain '{domain}'"));
    }
    if domain.contains([':', '/', '\\', '@', ' ']) {
        return Err(format!("invalid format for ACME domain '{domain}'"));
    }
    let body = domain.strip_prefix("*.").unwrap_or(domain);
    if body.contains('*') || !body.contains('.') {
        return Err(format!("ACME domain '{domain}' must be a valid fully qualified domain name"));
    }
    for label in body.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("ACME domain '{domain}' contains an invalid label"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("labels in ACME domain '{domain}' must not start or end with a hyphen"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("ACME domain '{domain}' contains illegal characters"));
        }
    }
    Ok(())
}

/// Checks whether an IP is a public unicast address eligible for a public ACME CA certificate (documentation prefixes are allowed here and distinguished separately outside static validation).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
            {
                return false;
            }
            let octets = v4.octets();
            // 0.0.0.0/8 ("this network") and 100.64.0.0/10 (carrier-grade NAT).
            if octets[0] == 0 || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg = v6.segments();
            // Reject fe80::/10 link-local, fc00::/7 unique local, and ::ffff:0:0/96 IPv4-mapped addresses.
            if (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xfe00) == 0xfc00 {
                return false;
            }
            if seg[..5] == [0, 0, 0, 0, 0] && seg[5] == 0xffff {
                return false;
            }
            true
        }
    }
}

/// Parses and deduplicates a host list in canonical order.
pub fn normalize_hosts(raw: &[String]) -> Result<Vec<HostId>, String> {
    if raw.is_empty() {
        return Err("ACME certificate requires at least one domain name or public IP".into());
    }
    let mut unique = BTreeSet::new();
    for item in raw {
        unique.insert(HostId::parse(item)?);
    }
    Ok(unique.into_iter().collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeSpec {
    Http01 {
        listen: Vec<SocketAddr>,
        mode: Http01Mode,
        redirect_to_https: bool,
        webroot: Option<PathBuf>,
    },
    Dns01 {
        provider_ref: Option<String>,
    },
    DnsPersist01,
}

impl ChallengeSpec {
    pub fn kind(&self) -> ChallengeKind {
        match self {
            Self::Http01 { .. } => ChallengeKind::Http01,
            Self::Dns01 { .. } => ChallengeKind::Dns01,
            Self::DnsPersist01 => ChallengeKind::DnsPersist01,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OrderSpec {
    /// Associated inbound name or config label, used for diagnostic output and resolver lookup.
    pub id: String,
    pub account_ref: Option<String>,
    pub directory_url: String,
    pub email: Option<String>,
    pub eab: Option<EabCredentials>,
    pub profile: Option<String>,
    pub hosts: Vec<HostId>,
    pub challenge: ChallengeSpec,
    pub renew_before_days: Option<u32>,
    pub exit: Exit,
}

#[derive(Clone)]
pub struct ManagerConfig {
    pub storage_dir: PathBuf,
    pub orders: Vec<OrderSpec>,
    pub dns01: Option<Dns01Config>,
    #[cfg(test)]
    pub(crate) test_transport: Option<(Arc<dyn outbound::Outbound>, Arc<rustls::ClientConfig>)>,
}

impl ManagerConfig {
    pub fn new(storage_dir: PathBuf, orders: Vec<OrderSpec>) -> Self {
        Self {
            storage_dir,
            orders,
            dns01: None,
            #[cfg(test)]
            test_transport: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateStatus {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbounds: Vec<String>,
    pub directory: String,
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub challenge: String,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub renewing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcmeStatus {
    pub configured: bool,
    pub certs: Vec<CertificateStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http01_listen: Vec<SocketAddr>,
}

struct SlotState {
    not_before: Option<i64>,
    not_after: Option<i64>,
    profile: Option<String>,
    last_error: Option<String>,
    renewing: bool,
}

struct ManagedSlot {
    cert_id: String,
    inbounds: Vec<String>,
    directory_url: String,
    profile: Option<String>,
    hosts: Vec<HostId>,
    challenge_kind: ChallengeKind,
    renew_before_days: Option<u32>,
    storage_root: PathBuf,
    resolver: Arc<DynamicCertResolver>,
    solver: Option<Arc<dyn ChallengeSolver>>,
    client: AcmeClient,
    issue_lock: AsyncMutex<()>,
    wake: Notify,
    state: RwLock<SlotState>,
}

impl ManagedSlot {
    fn has_valid_cert(&self) -> bool {
        self.state.read().unwrap().not_after.is_some()
    }

    fn load_cached(&self) {
        match store::load_certificate(&self.storage_root, &self.cert_id) {
            Ok(Some(loaded)) => {
                match schedule::inspect_and_verify(
                    &loaded.certificate_pem,
                    &loaded.private_key_pem,
                    &self.hosts,
                ) {
                    Ok(info) => match self
                        .resolver
                        .update_pem(&loaded.certificate_pem, &loaded.private_key_pem)
                    {
                        Ok(()) => {
                            let mut state = self.state.write().unwrap();
                            state.not_before = Some(info.not_before);
                            state.not_after = Some(info.not_after);
                            state.profile = loaded.meta.and_then(|meta| meta.profile);
                            state.last_error = None;
                            tracing::info!(
                                hosts = %format_hosts(&self.hosts),
                                not_after = info.not_after,
                                "loaded cached ACME certificate"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(hosts = %format_hosts(&self.hosts), error = %error, "failed to parse cached ACME certificate");
                        }
                    },
                    Err(error) => {
                        tracing::info!(hosts = %format_hosts(&self.hosts), reason = %error, "cached ACME certificate is unusable; will reissue");
                    }
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(hosts = %format_hosts(&self.hosts), error = %error, "failed to read cached ACME certificate");
            }
        }
    }

    async fn renew_once(&self) -> Result<(), String> {
        let _guard = self.issue_lock.lock().await;
        {
            let mut state = self.state.write().unwrap();
            state.renewing = true;
        }
        let result = self
            .client
            .issue(&self.storage_root, &self.hosts, self.solver.as_deref())
            .await;

        match result {
            Ok(issued) => {
                let material = tls::CertificateMaterial::from_pem(
                    &issued.certificate_pem,
                    &issued.private_key_pem,
                )?;
                let meta = StoredCertificateMeta {
                    directory: self.directory_url.clone(),
                    hosts: self.hosts.iter().map(ToString::to_string).collect(),
                    profile: issued.effective_profile.clone(),
                    fingerprint: issued.info.fingerprint.clone(),
                    not_before: issued.info.not_before,
                    not_after: issued.info.not_after,
                    issued_at: OffsetDateTime::now_utc().unix_timestamp(),
                };
                store::save_certificate(
                    &self.storage_root,
                    &self.cert_id,
                    &issued.certificate_pem,
                    &issued.private_key_pem,
                    &meta,
                )?;
                self.resolver.update_material(material);
                let mut state = self.state.write().unwrap();
                state.not_before = Some(issued.info.not_before);
                state.not_after = Some(issued.info.not_after);
                state.profile = issued.effective_profile;
                state.last_error = None;
                state.renewing = false;
                tracing::info!(
                    hosts = %format_hosts(&self.hosts),
                    not_after = issued.info.not_after,
                    "ACME certificate issued/renewed successfully"
                );
                Ok(())
            }
            Err(error) => {
                let mut state = self.state.write().unwrap();
                state.last_error = Some(error.clone());
                state.renewing = false;
                Err(error)
            }
        }
    }

    fn status(&self) -> CertificateStatus {
        let state = self.state.read().unwrap();
        let renew_at = match (state.not_before, state.not_after) {
            (Some(nb), Some(na)) => Some(schedule::renew_at_unix(nb, na, self.renew_before_days)),
            _ => None,
        };
        CertificateStatus {
            id: self.inbounds.iter().map(|name| certificate_label(name)).collect::<Vec<_>>().join(", "),
            inbounds: self.inbounds.iter().map(|name| certificate_label(name).to_owned()).collect(),
            directory: self.directory_url.clone(),
            hosts: self.hosts.iter().map(ToString::to_string).collect(),
            profile: state.profile.clone().or_else(|| self.profile.clone()),
            challenge: self.challenge_kind.as_acme_type().to_owned(),
            ready: self.resolver.is_ready(),
            not_before: state.not_before,
            not_after: state.not_after,
            renew_at,
            last_error: state.last_error.clone(),
            renewing: state.renewing,
        }
    }
}

struct ManagerInner {
    runtime: OnceLock<tokio::runtime::Handle>,
    slots: Vec<Arc<ManagedSlot>>,
    http_solvers: Vec<Arc<Http01Solver>>,
    dns_cleanup: Arc<dns01::Cleanup>,
}

impl ManagerInner {
    fn status(&self) -> AcmeStatus {
        let certs = self.slots.iter().map(|slot| slot.status()).collect();
        let mut http01_listen = Vec::new();
        for solver in &self.http_solvers {
            http01_listen.extend(solver.local_addrs());
        }
        AcmeStatus {
            configured: !self.slots.is_empty(),
            certs,
            http01_listen,
        }
    }

    async fn renew_matching(&self, target_id: Option<&str>) -> Result<AcmeStatus, String> {
        let target = target_id.map(str::trim);
        let named = target.map(|name| format!("certs:{name}"));
        let exact = target.into_iter().chain(named.as_deref()).find(|candidate| {
            self.slots.iter().any(|slot| slot.inbounds.iter().any(|id| id.as_str() == *candidate))
        });
        let mut matched = false;
        let mut first_err: Option<String> = None;
        for slot in &self.slots {
            if let Some(target) = target {
                let matches = match exact {
                    Some(id) => slot.inbounds.iter().any(|name| name == id),
                    None => slot.inbounds.iter().any(|name| certificate_label(name) == target)
                        || slot.hosts.iter().any(|host| host.to_string() == target),
                };
                if !matches {
                    continue;
                }
            }
            matched = true;
            if let Err(error) = slot.renew_once().await {
                if first_err.is_none() {
                    first_err = Some(error);
                }
            }
        }
        if !matched {
            if let Some(target) = target_id {
                return Err(format!("no ACME certificate found matching '{target}'"));
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(self.status())
    }
}

#[derive(Hash, PartialEq, Eq)]
enum SolverGroupKey {
    HttpServer {
        listen: Vec<SocketAddr>,
        mode: Http01Mode,
        redirect_to_https: bool,
    },
    Webroot(PathBuf),
}

pub struct Manager {
    inner: Arc<ManagerInner>,
    inbound_resolvers: HashMap<String, Arc<DynamicCertResolver>>,
}

impl Manager {
    /// Builds the manager, deduplicating certificate slots by subject/account and sharing HTTP-01 coordinators with matching settings.
    pub fn new(mut config: ManagerConfig) -> Result<Self, String> {
        let dns = config.dns01.take().map(|mut settings| {
            settings.zones = settings.zones.into_iter().map(|(name, provider)| (
                name.trim().trim_end_matches('.').to_ascii_lowercase(), provider
            )).collect();
            Arc::new(settings)
        });
        let dns_cleanup = Arc::new(dns01::Cleanup::default());
        // Collect the allowlist of HTTPS redirect hosts for each HTTP-01 server instance first.
        let mut allowed_hosts_by_key: HashMap<SolverGroupKey, HashSet<String>> = HashMap::new();
        for order in &config.orders {
            let ChallengeSpec::Http01 {
                listen,
                mode,
                redirect_to_https,
                webroot,
            } = &order.challenge else {
                continue;
            };
            if let Some(host) = order.hosts.iter().find(|host| host.is_wildcard()) {
                return Err(format!(
                    "wildcard domain '{host}' in certificate '{}' requires DNS-01",
                    order.id
                ));
            }
            if let Some(path) = webroot {
                allowed_hosts_by_key
                    .entry(SolverGroupKey::Webroot(path.clone()))
                    .or_default();
                continue;
            }
            let mut normalized_listen = listen.clone();
            normalized_listen.sort();
            normalized_listen.dedup();
            let key = SolverGroupKey::HttpServer {
                listen: normalized_listen,
                mode: *mode,
                redirect_to_https: *redirect_to_https,
            };
            let entry = allowed_hosts_by_key.entry(key).or_default();
            for host in &order.hosts {
                entry.insert(host.to_string());
            }
        }

        let mut solver_map: HashMap<SolverGroupKey, Arc<Http01Solver>> = HashMap::new();
        let mut http_solvers = Vec::new();
        for (key, allowed_hosts) in allowed_hosts_by_key {
            let backend = match &key {
                SolverGroupKey::HttpServer {
                    listen,
                    mode,
                    redirect_to_https,
                } => Http01Backend::Server {
                    listen: listen.clone(),
                    mode: *mode,
                    redirect_to_https: *redirect_to_https,
                },
                SolverGroupKey::Webroot(path) => Http01Backend::Webroot { path: path.clone() },
            };
            let solver = Arc::new(Http01Solver::new(backend, allowed_hosts));
            http_solvers.push(solver.clone());
            solver_map.insert(key, solver);
        }

        let mut slot_index_by_cert_id: HashMap<String, usize> = HashMap::new();
        let mut slots: Vec<Arc<ManagedSlot>> = Vec::new();
        let mut slot_inbounds: Vec<Vec<String>> = Vec::new();
        let mut slot_renew_days: Vec<Option<u32>> = Vec::new();
        let mut dns_provider_refs: Vec<Option<String>> = Vec::new();
        let mut inbound_resolvers = HashMap::new();

        for order in config.orders {
            if order.hosts.is_empty() {
                return Err(format!("ACME domain or IP list is empty for inbound '{}'", order.id));
            }
            let mut hosts = order.hosts.clone();
            hosts.sort();
            hosts.dedup();

            let directory_url = resolve_directory_url(&order.directory_url);
            let email = order
                .email
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let profile = order
                .profile
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let cert_id = compute_cert_id(
                order.account_ref.as_deref(),
                &directory_url,
                email.as_deref(),
                order.eab.as_ref().map(|e| e.kid.as_str()),
                profile.as_deref(),
                order.challenge.kind(),
                &hosts,
            );

            let provider_ref = match &order.challenge {
                ChallengeSpec::Dns01 { provider_ref } => provider_ref.as_ref(),
                ChallengeSpec::Http01 { .. } | ChallengeSpec::DnsPersist01 => None,
            };
            if let Some(&idx) = slot_index_by_cert_id.get(&cert_id) {
                if dns_provider_refs[idx].as_ref() != provider_ref {
                    return Err(format!("DNS provider for certificate '{}' conflicts with another certificate sharing the same issuance config", order.id));
                }
                if !slot_inbounds[idx].contains(&order.id) {
                    slot_inbounds[idx].push(order.id.clone());
                }
                if slot_renew_days[idx].is_none() {
                    slot_renew_days[idx] = order.renew_before_days;
                }
                inbound_resolvers.insert(order.id, slots[idx].resolver.clone());
                continue;
            }

            let solver: Option<Arc<dyn ChallengeSolver>> = match &order.challenge {
                ChallengeSpec::Http01 { listen, mode, redirect_to_https, webroot } => {
                    let key = if let Some(path) = webroot {
                        SolverGroupKey::Webroot(path.clone())
                    } else {
                        let mut listen = listen.clone();
                        listen.sort();
                        listen.dedup();
                        SolverGroupKey::HttpServer {
                            listen,
                            mode: *mode,
                            redirect_to_https: *redirect_to_https,
                        }
                    };
                    Some(solver_map.get(&key).cloned().ok_or("missing HTTP-01 solver")?)
                }
                ChallengeSpec::Dns01 { provider_ref } => {
                    if hosts.iter().any(|host| matches!(host, HostId::Ip(_))) {
                        return Err(format!("DNS-01 validation for certificate '{}' requires domain names", order.id));
                    }
                    let settings = dns.as_ref().ok_or("DNS-01 is missing provider configuration")?;
                    Some(Arc::new(dns01::Solver::new(
                        settings.clone(),
                        provider_ref.clone(),
                        dns_cleanup.clone(),
                    )?))
                }
                ChallengeSpec::DnsPersist01 => {
                    dns_persist::account_key(&directory_url, order.account_ref.as_deref())?;
                    dns_persist::validation_names(&hosts)?;
                    None
                }
            };

            let client_options = ClientOptions {
                account_ref: order.account_ref.clone(),
                directory_url: directory_url.clone(),
                email,
                eab: order.eab.clone(),
                profile: profile.clone(),
                challenge_kind: order.challenge.kind(),
                exit: order.exit.clone(),
            };
            #[cfg(test)]
            let client = if let Some((outbound, tls)) = &config.test_transport {
                AcmeClient::with_transport(client_options, outbound.clone(), tls.clone())
            } else {
                AcmeClient::new(client_options)?
            };
            #[cfg(not(test))]
            let client = AcmeClient::new(client_options)?;

            let resolver = Arc::new(DynamicCertResolver::new());
            inbound_resolvers.insert(order.id.clone(), resolver.clone());
            let idx = slots.len();
            slot_index_by_cert_id.insert(cert_id.clone(), idx);
            slot_inbounds.push(vec![order.id.clone()]);
            slot_renew_days.push(order.renew_before_days);
            dns_provider_refs.push(provider_ref.cloned());

            slots.push(Arc::new(ManagedSlot {
                cert_id,
                inbounds: Vec::new(),
                directory_url,
                profile,
                hosts,
                challenge_kind: order.challenge.kind(),
                renew_before_days: order.renew_before_days,
                storage_root: config.storage_dir.clone(),
                resolver,
                solver,
                client,
                issue_lock: AsyncMutex::new(()),
                wake: Notify::new(),
                state: RwLock::new(SlotState {
                    not_before: None,
                    not_after: None,
                    profile: None,
                    last_error: None,
                    renewing: false,
                }),
            }));
        }

        // Populate each slot with its aggregated inbound names and renewal lead days.
        let slots = slots
            .into_iter()
            .zip(slot_inbounds)
            .zip(slot_renew_days)
            .map(|((slot_arc, inbounds), renew_days)| {
                let mut slot = Arc::try_unwrap(slot_arc)
                    .unwrap_or_else(|_| unreachable!("no extra references should exist during slot construction"));
                slot.inbounds = inbounds;
                slot.renew_before_days = renew_days;
                Arc::new(slot)
            })
            .collect();

        Ok(Self {
            inner: Arc::new(ManagerInner {
                runtime: OnceLock::new(),
                slots,
                http_solvers,
                dns_cleanup,
            }),
            inbound_resolvers,
        })
    }

    /// Returns the dynamic certificate resolver for the specified inbound name, for TLS/QUIC listener setup.
    pub fn resolver_for(&self, inbound_name: &str) -> Option<Arc<DynamicCertResolver>> {
        self.inbound_resolvers.get(inbound_name).cloned()
    }

    pub fn status(&self) -> AcmeStatus {
        self.inner.status()
    }

    /// Loads disk cache, starts persistent HTTP-01 listeners (if configured), and performs initial issuance and background renewal scheduling as needed.
    /// - `blocking_initial = true` (e.g., foreground `serve`): waits for initial issuance to complete before returning when no valid cache exists.
    /// - `blocking_initial = false` (e.g., `daemon`): returns immediately and issues asynchronously in the background.
    pub async fn start(self, blocking_initial: bool) -> Result<ManagerHandle, String> {
        let _ = self.inner.runtime.set(tokio::runtime::Handle::current());
        for slot in &self.inner.slots {
            slot.load_cached();
        }
        for solver in &self.inner.http_solvers {
            if let Err(error) = solver.start_if_persistent().await {
                for started in &self.inner.http_solvers {
                    started.shutdown().await;
                }
                return Err(error);
            }
        }

        if blocking_initial {
            for slot in &self.inner.slots {
                if !slot.has_valid_cert() {
                    if let Err(error) = slot.renew_once().await {
                        for solver in &self.inner.http_solvers {
                            solver.shutdown().await;
                        }
                        return Err(format!(
                            "initial ACME issuance failed ({}): {error}",
                            format_hosts(&slot.hosts)
                        ));
                    }
                }
            }
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for slot in &self.inner.slots {
            let slot = slot.clone();
            let stop = stop_rx.clone();
            tasks.spawn(run_slot_loop(slot, stop));
        }

        let manager_id = NEXT_MANAGER_ID.fetch_add(1, Ordering::Relaxed);
        *ACTIVE_MANAGER.lock().unwrap() = Some((manager_id, Arc::downgrade(&self.inner)));

        Ok(ManagerHandle {
            id: manager_id,
            inner: self.inner,
            stop_tx,
            tasks: AsyncMutex::new(tasks),
        })
    }
}

pub struct ManagerHandle {
    id: u64,
    inner: Arc<ManagerInner>,
    stop_tx: watch::Sender<bool>,
    tasks: AsyncMutex<JoinSet<()>>,
}

impl ManagerHandle {
    pub fn status(&self) -> AcmeStatus {
        self.inner.status()
    }

    pub async fn renew_now(&self, target_id: Option<&str>) -> Result<AcmeStatus, String> {
        self.inner.renew_matching(target_id).await
    }

    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        self.inner.dns_cleanup.finish().await;
        for solver in &self.inner.http_solvers {
            solver.shutdown().await;
        }
        let mut guard = ACTIVE_MANAGER.lock().unwrap();
        if let Some((active_id, _)) = guard.as_ref()
            && *active_id == self.id
        {
            *guard = None;
        }
    }
}

impl Drop for ManagerHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Ok(mut guard) = ACTIVE_MANAGER.lock()
            && let Some((active_id, _)) = guard.as_ref()
            && *active_id == self.id
        {
            *guard = None;
        }
    }
}

/// Reads the status of the currently running ACME manager (returns unconfigured status when ACME is not enabled).
pub fn global_status() -> AcmeStatus {
    let weak = ACTIVE_MANAGER
        .lock()
        .unwrap()
        .as_ref()
        .map(|(_, w)| w.clone());
    if let Some(inner) = weak.and_then(|w| w.upgrade()) {
        inner.status()
    } else {
        AcmeStatus {
            configured: false,
            certs: Vec::new(),
            http01_listen: Vec::new(),
        }
    }
}

/// Manually triggers immediate renewal on the currently running ACME manager.
pub async fn trigger_global_renew(target_id: Option<&str>) -> Result<AcmeStatus, String> {
    let weak = ACTIVE_MANAGER
        .lock()
        .unwrap()
        .as_ref()
        .map(|(_, w)| w.clone());
    let inner = weak
        .and_then(|w| w.upgrade())
        .filter(|inner| !inner.slots.is_empty())
        .ok_or_else(|| "ACME automatic certificates are not enabled in the current running configuration".to_owned())?;
    inner.renew_matching(target_id).await
}

/// Triggers immediate renewal on the currently running ACME manager from a synchronous/blocking thread (dispatched to the background service runtime).
pub fn trigger_global_renew_blocking(target_id: Option<&str>) -> Result<AcmeStatus, String> {
    let weak = ACTIVE_MANAGER
        .lock()
        .unwrap()
        .as_ref()
        .map(|(_, w)| w.clone());
    let inner = weak
        .and_then(|w| w.upgrade())
        .filter(|inner| !inner.slots.is_empty())
        .ok_or_else(|| "ACME automatic certificates are not enabled in the current running configuration".to_owned())?;
    let runtime = inner
        .runtime
        .get()
        .ok_or_else(|| "ACME background service has not finished starting".to_owned())?
        .clone();
    let target = target_id.map(str::to_owned);
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    runtime.spawn(async move {
        let _ = tx.send(inner.renew_matching(target.as_deref()).await);
    });
    rx.recv_timeout(Duration::from_secs(120))
        .map_err(|_| "manual ACME renewal timed out or background service has stopped".to_owned())?
}

async fn run_slot_loop(slot: Arc<ManagedSlot>, mut stop: watch::Receiver<bool>) {
    let mut consecutive_failures = 0u32;
    loop {
        if *stop.borrow() {
            break;
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let delay = {
            let state = slot.state.read().unwrap();
            match (state.not_before, state.not_after) {
                (Some(nb), Some(na)) => {
                    if schedule::should_renew(nb, na, now, slot.renew_before_days) {
                        schedule::failure_backoff(consecutive_failures)
                    } else {
                        let renew_at = schedule::renew_at_unix(nb, na, slot.renew_before_days);
                        Duration::from_secs((renew_at - now) as u64)
                    }
                }
                _ => schedule::failure_backoff(consecutive_failures),
            }
        };

        let should_run = tokio::select! {
            _ = stop.changed() => false,
            _ = slot.wake.notified() => true,
            _ = tokio::time::sleep(delay) => true,
        };
        if !should_run || *stop.borrow() {
            break;
        }

        match slot.renew_once().await {
            Ok(()) => {
                consecutive_failures = 0;
            }
            Err(error) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                tracing::warn!(
                    hosts = %format_hosts(&slot.hosts),
                    failures = consecutive_failures,
                    error = %error,
                    "ACME certificate issuance/renewal failed; will retry after backoff"
                );
            }
        }
    }
}

fn compute_cert_id(
    account_ref: Option<&str>,
    directory_url: &str,
    email: Option<&str>,
    eab_kid: Option<&str>,
    profile: Option<&str>,
    challenge_kind: ChallengeKind,
    hosts: &[HostId],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(directory_url.as_bytes());
    hasher.update(b"\0");
    if let Some(email) = email.filter(|_| challenge_kind != ChallengeKind::DnsPersist01) {
        hasher.update(email.to_ascii_lowercase().as_bytes());
    }
    hasher.update(b"\0");
    if let Some(kid) = eab_kid.filter(|_| challenge_kind != ChallengeKind::DnsPersist01) {
        hasher.update(kid.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(profile) = profile {
        hasher.update(profile.as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(challenge_kind.as_acme_type().as_bytes());
    for host in hosts {
        hasher.update(b"\0");
        hasher.update(host.to_string().as_bytes());
    }
    if let Some(name) = account_ref {
        hasher.update(b"\0account\0");
        hasher.update(name.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

fn certificate_label(id: &str) -> &str {
    id.strip_prefix("certs:").or_else(|| id.strip_prefix("inbound:")).unwrap_or(id)
}

fn format_hosts(hosts: &[HostId]) -> String {
    hosts
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}
