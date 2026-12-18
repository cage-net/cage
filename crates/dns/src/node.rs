//! DNS lookups for connecting to a configured server.
use crate::{Config, Protocol, QueryContext, Service, Upstream, lookup, wire};
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use outbound::{Exit, Outbound};
use rand::seq::IndexedRandom;
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

const MAX_ALIASES: usize = 8;

#[derive(Clone)]
pub struct NodeResolver {
    service: Arc<Service>,
    require_dnssec: bool,
}

impl std::fmt::Debug for NodeResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeResolver")
            .field("require_dnssec", &self.require_dnssec)
            .finish_non_exhaustive()
    }
}

impl NodeResolver {
    /// Uses a configured, authenticated upstream. In strict mode it must validate DNSSEC.
    pub fn new(
        config: &Config,
        upstream: &Upstream,
        outbound: Arc<dyn Outbound>,
        require_dnssec: bool,
    ) -> Result<Self, String> {
        if !matches!(upstream.kind, Protocol::Doh | Protocol::Dot | Protocol::Doq) {
            return Err("node resolution requires an encrypted DNS upstream".into());
        }
        // Use one authenticated backend. Application routing and Fake IP must not
        // redirect or synthesize these bootstrap answers.
        Service::with_local(
            Config {
                upstream: vec![upstream.clone()],
                routing: None,
                listen: Vec::new(),
                hijack: Vec::new(),
                timeout_ms: config.timeout_ms,
                max_inflight: config.max_inflight,
                cache_capacity: config.cache_capacity,
                fake_ip: None,
            },
            None,
            config.cache_capacity,
            |_| Ok(outbound.clone()),
        )
        .map(|service| Self {
            service,
            require_dnssec,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(service: Arc<Service>, require_dnssec: bool) -> Self {
        Self {
            service,
            require_dnssec,
        }
    }

    pub async fn resolve(&self, host: &str, port: u16, exit: Exit) -> io::Result<Vec<SocketAddr>> {
        let host = tls::normalize_server_name(host);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let mut name = Name::from_utf8(host)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid node domain name"))?;
        name.set_fqdn(true);
        let (v4, v6) = tokio::join!(
            self.addresses(&name, RecordType::A, exit),
            self.addresses(&name, RecordType::AAAA, exit),
        );
        let mut seen = HashSet::new();
        let addresses: Vec<_> = v4
            .iter()
            .chain(v6.iter())
            .flatten()
            .copied()
            .filter(|ip| seen.insert(*ip))
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        if addresses.is_empty() {
            return Err(v4
                .err()
                .or_else(|| v6.err())
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no usable addresses for node domain")));
        }
        Ok(addresses)
    }

    pub(crate) async fn addresses(
        &self,
        owner: &Name,
        kind: RecordType,
        exit: Exit,
    ) -> io::Result<Vec<IpAddr>> {
        let (_, records) = self.records(owner, kind, exit).await?;
        Ok(records
            .into_iter()
            .filter_map(|data| match data {
                RData::A(address) => Some(IpAddr::V4(address.0)),
                RData::AAAA(address) => Some(IpAddr::V6(address.0)),
                _ => None,
            })
            .collect())
    }

    pub(crate) async fn records(
        &self,
        name: &Name,
        kind: RecordType,
        exit: Exit,
    ) -> io::Result<(Name, Vec<RData>)> {
        let mut owner = name.clone();
        let mut seen = HashSet::new();
        for _ in 0..=MAX_ALIASES {
            if !seen.insert(owner.clone()) {
                break;
            }
            let request = lookup::request_record(owner.clone(), kind, self.require_dnssec)
                .map_err(io::Error::other)?;
            let response = self
                .service
                .exchange_diagnostic(
                    QueryContext {
                        transport: flow::Transport::Tcp,
                        exit,
                    },
                    &request,
                )
                .await?;
            let message = wire::parse(&response)?;
            if message.message_type != MessageType::Response
                || message.metadata.truncation
                || message.metadata.response_code != ResponseCode::NoError
            {
                return Err(io::Error::other(format!(
                    "DNS query failed: {}",
                    message.metadata.response_code
                )));
            }
            if self.require_dnssec && !message.metadata.authentic_data {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("DNSSEC did not validate {kind} record for {owner}"),
                ));
            }
            let (last, answer) = resolve_answer(&message, &owner, kind)?;
            match answer {
                Answer::Records(records) => return Ok((last, records)),
                Answer::Alias(next) => owner = next,
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS CNAME chain too long or contains a loop",
        ))
    }
}

enum Answer {
    Records(Vec<RData>),
    Alias(Name),
}

fn resolve_answer(
    message: &Message,
    query_owner: &Name,
    kind: RecordType,
) -> io::Result<(Name, Answer)> {
    let mut owner = query_owner.clone();
    let mut seen = HashSet::new();
    for _ in 0..=MAX_ALIASES {
        if !seen.insert(owner.clone()) {
            break;
        }
        let mut aliases = Vec::new();
        let mut available = Vec::new();
        for record in message
            .answers
            .iter()
            .filter(|record| record.name == owner && record.dns_class == DNSClass::IN)
        {
            match &record.data {
                RData::CNAME(name) => aliases.push(name.0.clone()),
                RData::HTTPS(record) if kind == RecordType::HTTPS && record.svc_priority == 0 => {
                    aliases.push(record.target_name.clone());
                }
                data if data.record_type() == kind => available.push(data.clone()),
                _ => {}
            }
        }
        if aliases.iter().any(Name::is_root) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no usable HTTPS service for domain",
            ));
        }
        if let Some(next) = aliases.choose(&mut rand::rng()) {
            owner = next.clone();
            continue;
        }
        let answer = if available.is_empty() && &owner != query_owner {
            Answer::Alias(owner.clone())
        } else {
            Answer::Records(available)
        };
        return Ok((owner, answer));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "DNS CNAME chain too long or contains a loop",
    ))
}
