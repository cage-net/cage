//! HTTPS service bindings used to bootstrap ECH over an authenticated DNS channel.
use crate::{Config, NodeResolver, Protocol, Upstream};
use hickory_proto::rr::{
    Name, RData, RecordType,
    rdata::svcb::{SVCB, SvcParamKey, SvcParamValue},
};
use outbound::{Exit, Outbound};
use rand::seq::SliceRandom;
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Clone, Copy)]
pub enum HttpsTransport {
    Tcp,
    Http1,
    H3,
}

pub struct EchEndpoint {
    pub addresses: Vec<SocketAddr>,
    pub config_list: Vec<u8>,
}

#[derive(Clone)]
pub struct EchResolver(NodeResolver);

impl std::fmt::Debug for EchResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchResolver").finish_non_exhaustive()
    }
}

impl EchResolver {
    pub fn new(
        config: &Config,
        upstream: &Upstream,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Self, String> {
        if !matches!(upstream.kind, Protocol::Doh | Protocol::Dot | Protocol::Doq) {
            return Err("ECH requires an encrypted DNS upstream".into());
        }
        NodeResolver::new(config, upstream, outbound, false).map(Self)
    }

    pub fn with_resolver(resolver: NodeResolver) -> Self {
        Self(resolver)
    }

    /// Resolve service bindings in priority order, retaining each key's endpoint.
    pub async fn discover(
        &self,
        domain: &str,
        port: u16,
        transport: HttpsTransport,
        exit: Exit,
    ) -> io::Result<Vec<EchEndpoint>> {
        let mut authority = Name::from_utf8(domain)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ECH service domain"))?;
        authority.set_fqdn(true);
        let scope = if port == 443 {
            authority.clone()
        } else {
            Name::from_ascii(format!("_{port}._https.{authority}")).map_err(io::Error::other)?
        };
        let (owner, records) = self.0.records(&scope, RecordType::HTTPS, exit).await?;
        let mut bindings: Vec<_> = records
            .iter()
            .filter_map(|record| {
                let RData::HTTPS(record) = record else {
                    return None;
                };
                let default_target = if owner == scope { &authority } else { &owner };
                Binding::parse(record, default_target, port, transport)
            })
            .collect();
        bindings.shuffle(&mut rand::rng());
        bindings.sort_by_key(|binding| binding.priority);

        let mut endpoints = Vec::new();
        for binding in bindings {
            let (v4, v6) = tokio::join!(
                self.0.addresses(&binding.host, RecordType::A, exit),
                self.0.addresses(&binding.host, RecordType::AAAA, exit),
            );
            let mut addresses: Vec<_> = v4
                .unwrap_or_default()
                .into_iter()
                .chain(v6.unwrap_or_default())
                .collect();
            if addresses.is_empty() {
                addresses = binding.hints;
            }
            let mut seen = HashSet::new();
            addresses.retain(|address| seen.insert(*address));
            if !addresses.is_empty() {
                endpoints.push(EchEndpoint {
                    addresses: addresses
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, binding.port))
                        .collect(),
                    config_list: binding.config_list.to_vec(),
                });
            }
        }
        if endpoints.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no usable ECH endpoint in HTTPS records",
            ));
        }
        Ok(endpoints)
    }
}

struct Binding<'a> {
    priority: u16,
    host: Name,
    port: u16,
    hints: Vec<IpAddr>,
    config_list: &'a [u8],
}

impl<'a> Binding<'a> {
    fn parse(
        record: &'a SVCB,
        default_target: &Name,
        mut port: u16,
        transport: HttpsTransport,
    ) -> Option<Self> {
        let mut hints = Vec::new();
        let mut config_list = None;
        let mut alpn = None;
        let mut defaults = true;
        for (_, value) in &record.svc_params {
            match value {
                SvcParamValue::Mandatory(keys)
                    if keys.0.iter().any(|key| {
                        !matches!(
                            key,
                            SvcParamKey::EchConfigList
                                | SvcParamKey::Port
                                | SvcParamKey::Alpn
                                | SvcParamKey::NoDefaultAlpn
                                | SvcParamKey::Ipv4Hint
                                | SvcParamKey::Ipv6Hint
                        ) || !record.svc_params.iter().any(|(present, _)| present == key)
                    }) =>
                {
                    return None;
                }
                SvcParamValue::Alpn(protocols) => alpn = Some(&protocols.0),
                SvcParamValue::NoDefaultAlpn => defaults = false,
                SvcParamValue::Port(value) => port = *value,
                SvcParamValue::Ipv4Hint(values) => {
                    hints.extend(values.0.iter().map(|ip| IpAddr::V4(ip.0)))
                }
                SvcParamValue::Ipv6Hint(values) => {
                    hints.extend(values.0.iter().map(|ip| IpAddr::V6(ip.0)))
                }
                SvcParamValue::EchConfigList(value) => config_list = Some(value.0.as_slice()),
                _ => {}
            }
        }
        let has =
            |alpn_id: &str| alpn.is_some_and(|protocols| protocols.iter().any(|p| p == alpn_id));
        let supported = match transport {
            HttpsTransport::Tcp => defaults || has("http/1.1") || has("h2"),
            HttpsTransport::Http1 => defaults || has("http/1.1"),
            HttpsTransport::H3 => has("h3"),
        };
        if !supported || port == 0 {
            return None;
        }
        let host = if record.target_name.is_root() {
            default_target.clone()
        } else {
            record.target_name.clone()
        };
        Some(Self {
            priority: record.svc_priority,
            host,
            port,
            hints,
            config_list: config_list?,
        })
    }
}
