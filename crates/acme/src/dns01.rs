use crate::solver::{BoxFuture, ChallengeGuard, ChallengeKind, ChallengeSolver, PendingChallenge};
use crate::{HostId, is_public_ip, validate_dns_name};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use config_model::{DnsProviderConfig, DnsProviderKind};
use dns::{Config, Protocol, QueryContext, Service, Upstream};
use dns_provider::{Cloudflare, DigitalOcean, DnsProvider, Record, RecordData};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{Name, RData, RecordType},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::task::JoinHandle;

async fn open_provider(config: &DnsProviderConfig) -> Result<Arc<dyn DnsProvider>, String> {
    let token = tokio::fs::read_to_string(&config.api_token_file)
        .await
        .map_err(|error| format!("failed to read DNS token file: {error}"))?;
    let token = token.trim();
    if token.is_empty() || !token.bytes().all(|byte| (33..=126).contains(&byte)) {
        return Err("invalid DNS token file content".into());
    }
    match config.kind {
        DnsProviderKind::Cloudflare => Cloudflare::new(token.to_owned())
            .map(|provider| Arc::new(provider) as Arc<dyn DnsProvider>),
        DnsProviderKind::DigitalOcean => DigitalOcean::new(token.to_owned())
            .map(|provider| Arc::new(provider) as Arc<dyn DnsProvider>),
    }
    .map_err(|error| error.to_string())
}

#[derive(Clone, Debug)]
pub struct Dns01Config {
    pub providers: BTreeMap<String, DnsProviderConfig>,
    pub zones: BTreeMap<String, String>,
}

pub(crate) struct Solver {
    settings: Arc<Dns01Config>,
    provider_ref: Option<String>,
    recursive: Arc<Service>,
    cleanup: Arc<Cleanup>,
}

impl Solver {
    pub(crate) fn new(
        settings: Arc<Dns01Config>,
        provider_ref: Option<String>,
        cleanup: Arc<Cleanup>,
    ) -> Result<Self, String> {
        let recursive = service(vec![Upstream {
            name: "cloudflare".into(),
            kind: Protocol::Doh,
            url: Some("https://cloudflare-dns.com/dns-query".into()),
            bootstrap: vec![IpAddr::from([1, 1, 1, 1]), IpAddr::from([1, 0, 0, 1])],
            ..nameserver(IpAddr::from([1, 1, 1, 1]))
        }])?;
        Ok(Self {
            settings,
            provider_ref,
            recursive,
            cleanup,
        })
    }

    fn provider(&self, zone: &str) -> Result<(&str, &DnsProviderConfig), String> {
        let name = self
            .provider_ref
            .as_deref()
            .or_else(|| self.settings.zones.get(zone).map(String::as_str))
            .or_else(|| {
                (self.settings.providers.len() == 1)
                    .then(|| self.settings.providers.keys().next().map(String::as_str))
                    .flatten()
            })
            .ok_or_else(|| format!("no DNS provider specified for zone '{zone}'"))?;
        let provider = self
            .settings
            .providers
            .get(name)
            .ok_or_else(|| format!("DNS provider '{name}' does not exist"))?;
        Ok((name, provider))
    }

    async fn publish(&self, pending: &[PendingChallenge], guard: &mut Guard) -> Result<(), String> {
        let mut zones = HashMap::new();
        let mut providers = HashMap::new();
        let mut checks = Vec::new();
        for challenge in pending {
            let HostId::Dns(host) = &challenge.host else {
                return Err("DNS-01 requires domain names".into());
            };
            let host = host.strip_prefix("*.").unwrap_or(host);
            validate_dns_name(host)?;
            let owner = Name::from_ascii(format!("_acme-challenge.{host}."))
                .map_err(|error| error.to_string())?;
            let target = self.follow_cname(owner.clone()).await?;
            let zone = self.zone_of(&target).await?;
            if !zones.contains_key(&zone) {
                zones.insert(zone.clone(), self.authorities(&zone).await?);
            }
            let zone_label = zone.to_ascii().trim_end_matches('.').to_ascii_lowercase();
            let (provider_name, config) = self.provider(&zone_label)?;
            if !providers.contains_key(provider_name) {
                let provider = open_provider(config)
                    .await
                    .map_err(|error| format!("DNS provider '{provider_name}': {error}"))?;
                providers.insert(provider_name, provider);
            }
            let provider = &providers[provider_name];
            let value =
                URL_SAFE_NO_PAD.encode(Sha256::digest(challenge.key_authorization.as_bytes()));
            let record = Record {
                name: target.to_ascii(),
                ttl: 60,
                data: RecordData::Txt(value.clone()),
            };
            let id = provider
                .create(&zone_label, &record)
                .await
                .map_err(|error| {
                    format!("DNS provider '{provider_name}' failed to write '{target}': {error}")
                })?;
            guard.records.push(Published {
                provider: provider.clone(),
                zone: zone_label,
                id,
            });
            checks.push((owner, target, zone, value));
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        tokio::time::timeout_at(deadline, async {
            loop {
                let mut ready = true;
                for (owner, target, zone, value) in &checks {
                    if !self.propagated(owner, target, value, &zones[zone]).await {
                        ready = false;
                        break;
                    }
                }
                if ready {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        })
        .await
        .map_err(|_| "timed out waiting for DNS-01 validation record propagation".to_owned())
    }

    async fn follow_cname(&self, mut name: Name) -> Result<Name, String> {
        let mut visited = HashSet::new();
        for _ in 0..16 {
            if !visited.insert(name.clone()) {
                return Err(format!("CNAME delegation loop detected for '{name}'"));
            }
            let answer = query(&self.recursive, &name, RecordType::CNAME, true).await?;
            match answer.answers.iter().find_map(|record| match &record.data {
                RData::CNAME(target) if record.name == name => Some(target.0.clone()),
                _ => None,
            }) {
                Some(target) => name = target,
                None => return Ok(name),
            }
        }
        Err(format!("CNAME delegation chain too long for '{name}'"))
    }

    async fn zone_of(&self, name: &Name) -> Result<Name, String> {
        let mut parent = name.clone();
        while !parent.is_root() {
            let message = query(&self.recursive, &parent, RecordType::SOA, true).await?;
            if let Some(record) = message
                .answers
                .iter()
                .chain(&message.authorities)
                .filter(|record| {
                    matches!(record.data, RData::SOA(_))
                        && record.name.zone_of(&parent)
                        && !record.name.is_root()
                })
                .max_by_key(|record| record.name.num_labels())
            {
                return Ok(record.name.clone());
            }
            parent = parent.base_name();
        }
        Err(format!("unable to determine authoritative DNS zone for '{name}'"))
    }

    async fn authorities(&self, zone: &Name) -> Result<Vec<Arc<Service>>, String> {
        let response = query(&self.recursive, zone, RecordType::NS, true).await?;
        let mut servers = Vec::new();
        for target in response
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::NS(target) if &record.name == zone => Some(&target.0),
                _ => None,
            })
        {
            let (v4, v6) = tokio::join!(
                query(&self.recursive, target, RecordType::A, true),
                query(&self.recursive, target, RecordType::AAAA, true),
            );
            let addresses: BTreeSet<_> = v4
                .into_iter()
                .chain(v6)
                .flat_map(|message| message.answers)
                .filter_map(|record| match record.data {
                    RData::A(address) => Some(IpAddr::V4(address.0)),
                    RData::AAAA(address) => Some(IpAddr::V6(address.0)),
                    _ => None,
                })
                .filter(|address| is_public_ip(*address))
                .collect();
            if !addresses.is_empty() {
                servers.push(service(addresses.into_iter().map(nameserver).collect())?);
            }
        }
        Ok(servers)
    }

    async fn propagated(
        &self,
        owner: &Name,
        target: &Name,
        value: &str,
        servers: &[Arc<Service>],
    ) -> bool {
        let mut received = false;
        for server in servers {
            if let Ok(message) = query(server, target, RecordType::TXT, false).await
                && message.metadata.authoritative
            {
                if !has_txt(&message, target, value) {
                    return false;
                }
                received = true;
            }
        }
        received
            || query(&self.recursive, owner, RecordType::TXT, true)
                .await
                .is_ok_and(|message| has_txt(&message, target, value))
    }
}

fn nameserver(address: IpAddr) -> Upstream {
    Upstream {
        name: address.to_string(),
        kind: Protocol::Udp,
        server: Some(address.to_string()),
        port: None,
        url: None,
        server_name: None,
        bootstrap: Vec::new(),
        outbound: None,
        zero_rtt: None,
    }
}

fn service(upstream: Vec<Upstream>) -> Result<Arc<Service>, String> {
    Service::with_local(
        Config {
            upstream,
            routing: None,
            listen: Vec::new(),
            hijack: Vec::new(),
            timeout_ms: 2500,
            max_inflight: 32,
            cache_capacity: Some(0),
            fake_ip: None,
        },
        None,
        Some(0),
        |_| Ok(Arc::new(outbound::Direct)),
    )
}

async fn query(
    service: &Service,
    name: &Name,
    kind: RecordType,
    recursive: bool,
) -> Result<Message, String> {
    let bytes = dns::lookup::request(&name.to_ascii(), Some(&kind.to_string()))?;
    let mut request = Message::from_vec(&bytes).map_err(|error| error.to_string())?;
    request.metadata.recursion_desired = recursive;
    let bytes = request.to_vec().map_err(|error| error.to_string())?;
    let context = QueryContext {
        transport: flow::Transport::Tcp,
        ..Default::default()
    };
    let response = service
        .exchange_diagnostic(context, &bytes)
        .await
        .map_err(|error| format!("failed to query {kind} for '{name}': {error}"))?;
    let response = Message::from_vec(&response).map_err(|error| error.to_string())?;
    if response.metadata.truncation
        || !matches!(
            response.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        )
    {
        return Err(format!(
            "failed to query {kind} for '{name}': {}",
            response.metadata.response_code
        ));
    }
    Ok(response)
}

fn has_txt(message: &Message, target: &Name, value: &str) -> bool {
    message.answers.iter().any(|record| {
        &record.name == target
            && match &record.data {
                RData::TXT(data) => data
                    .txt_data
                    .iter()
                    .flat_map(|chunk| chunk.iter().copied())
                    .eq(value.bytes()),
                _ => false,
            }
    })
}

impl ChallengeSolver for Solver {
    fn supports(&self, kind: ChallengeKind) -> bool {
        kind == ChallengeKind::Dns01
    }

    fn prepare<'a>(
        &'a self,
        challenges: &'a [PendingChallenge],
    ) -> BoxFuture<'a, Result<Box<dyn ChallengeGuard>, String>> {
        Box::pin(async {
            let mut guard = Box::new(Guard {
                records: Vec::new(),
                cleanup: self.cleanup.clone(),
            });
            if let Err(error) = self.publish(challenges, &mut guard).await {
                guard.cleanup().await;
                return Err(error);
            }
            Ok(guard as Box<dyn ChallengeGuard>)
        })
    }
}

struct Published {
    provider: Arc<dyn DnsProvider>,
    zone: String,
    id: String,
}

struct Guard {
    records: Vec<Published>,
    cleanup: Arc<Cleanup>,
}

async fn remove(records: &mut Vec<Published>) {
    while let Some(record) = records.last() {
        if let Err(error) = record.provider.delete(&record.zone, &record.id).await {
            tracing::warn!(zone = %record.zone, %error, "failed to clean up DNS-01 validation record");
        }
        records.pop();
    }
}

impl ChallengeGuard for Guard {
    fn cleanup(mut self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move { remove(&mut self.records).await })
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if !self.records.is_empty()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let mut records = std::mem::take(&mut self.records);
            let task = runtime.spawn(async move { remove(&mut records).await });
            let mut tasks = self.cleanup.tasks.lock().unwrap();
            tasks.retain(|handle| !handle.is_finished());
            tasks.push(task);
        }
    }
}

#[derive(Default)]
pub(crate) struct Cleanup {
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Cleanup {
    pub(crate) async fn finish(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        for task in tasks {
            let _ = task.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::OpCode,
        rr::{Record as DnsRecord, rdata},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn resolves_delegated_zone_and_checks_fresh_txt_values() {
        let owner = Name::from_ascii("_acme-challenge.edge.example.com.").unwrap();
        let target = Name::from_ascii("verify.example.net.").unwrap();
        let zone = Name::from_ascii("example.net.").unwrap();
        let visible = Arc::new(AtomicBool::new(false));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let worker = tokio::spawn({
            let (owner, target, zone, visible) =
                (owner.clone(), target.clone(), zone.clone(), visible.clone());
            async move {
                let mut buffer = [0; 1024];
                loop {
                    let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                    let query = Message::from_vec(&buffer[..len]).unwrap();
                    let question = &query.queries[0];
                    let mut answer = Message::response(query.id, OpCode::Query);
                    answer.metadata.authoritative = true;
                    answer.queries = query.queries.clone();
                    match question.query_type() {
                        RecordType::CNAME if question.name() == &owner => {
                            answer.add_answer(DnsRecord::from_rdata(
                                owner.clone(),
                                120,
                                RData::CNAME(rdata::CNAME(target.clone())),
                            ));
                        }
                        RecordType::SOA => {
                            answer.add_authority(DnsRecord::from_rdata(
                                zone.clone(),
                                120,
                                RData::SOA(rdata::SOA::new(
                                    zone.clone(),
                                    zone.clone(),
                                    1,
                                    60,
                                    60,
                                    120,
                                    120,
                                )),
                            ));
                        }
                        RecordType::TXT => {
                            answer.add_answer(DnsRecord::from_rdata(
                                target.clone(),
                                120,
                                RData::TXT(rdata::TXT::new(vec!["other-challenge".into()])),
                            ));
                            if visible.load(Ordering::Acquire) {
                                answer.add_answer(DnsRecord::from_rdata(
                                    target.clone(),
                                    120,
                                    RData::TXT(rdata::TXT::new(vec![
                                        "txt-".into(),
                                        "value".into(),
                                    ])),
                                ));
                            }
                        }
                        _ => {}
                    }
                    socket
                        .send_to(&answer.to_vec().unwrap(), peer)
                        .await
                        .unwrap();
                }
            }
        });
        let recursive = service(vec![Upstream {
            port: Some(port),
            ..nameserver(IpAddr::from([127, 0, 0, 1]))
        }])
        .unwrap();
        let solver = Solver {
            provider_ref: None,
            recursive: recursive.clone(),
            cleanup: Arc::new(Cleanup::default()),
            settings: Arc::new(Dns01Config {
                providers: [
                    (
                        "cf".into(),
                        DnsProviderConfig {
                            kind: DnsProviderKind::Cloudflare,
                            api_token_file: "cf".into(),
                        },
                    ),
                    (
                        "do".into(),
                        DnsProviderConfig {
                            kind: DnsProviderKind::DigitalOcean,
                            api_token_file: "do".into(),
                        },
                    ),
                ]
                .into(),
                zones: [
                    ("example.com".into(), "cf".into()),
                    ("example.net".into(), "do".into()),
                ]
                .into(),
            }),
        };
        assert_eq!(solver.follow_cname(owner.clone()).await.unwrap(), target);
        assert_eq!(solver.zone_of(&target).await.unwrap(), zone);
        assert_eq!(solver.provider("example.net").unwrap().0, "do");
        let authorities = [recursive];
        assert!(
            !solver
                .propagated(&owner, &target, "txt-value", &authorities)
                .await
        );
        visible.store(true, Ordering::Release);
        assert!(
            solver
                .propagated(&owner, &target, "txt-value", &authorities)
                .await
        );
        worker.abort();
    }
}
