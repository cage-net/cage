use crate::routing::Routing;
use flow::Transport;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub upstream: Vec<Upstream>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<Routing>,
    #[serde(default, deserialize_with = "listen")]
    pub listen: Vec<Listener>,
    #[serde(default)]
    pub hijack: Vec<Hijack>,
    #[serde(default = "timeout")]
    pub timeout_ms: u64,
    #[serde(default = "capacity")]
    pub max_inflight: usize,
    /// Maximum number of cached responses; defaults to built-in capacity, 0 disables caching. Only set on the shared DNS service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_capacity: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip: Option<crate::fake::Settings>,
}
fn timeout() -> u64 {
    5000
}
fn capacity() -> usize {
    256
}
fn listen<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Listener>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Addresses {
        One(Listener),
        Many(Vec<Listener>),
    }
    Ok(match Addresses::deserialize(d)? {
        Addresses::One(a) => vec![a],
        Addresses::Many(a) => a,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Listener {
    Address(SocketAddr),
    Encrypted(EncryptedListener),
}

impl Listener {
    pub fn address(&self) -> &SocketAddr {
        match self {
            Self::Address(address) => address,
            Self::Encrypted(listener) => &listener.address,
        }
    }

    pub fn transports(&self) -> &'static [Transport] {
        match self {
            Self::Address(_) => &[Transport::Tcp, Transport::Udp],
            Self::Encrypted(listener) if listener.kind == EncryptedProtocol::Doq => &[Transport::Udp],
            Self::Encrypted(_) => &[Transport::Tcp],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncryptedListener {
    #[serde(rename = "type")]
    pub kind: EncryptedProtocol,
    pub address: SocketAddr,
    pub tls: ListenerTls,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_public: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenerTls {
    pub cert_ref: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EncryptedProtocol {
    Dot,
    Doh,
    Doq,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenerAccess {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_public: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hijack {
    #[serde(rename = "udp:53")]
    Udp53,
    #[serde(rename = "tcp:53")]
    Tcp53,
}
impl Config {
    pub fn plain_listeners(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.listen.iter().filter_map(|listener| match listener {
            Listener::Address(address) => Some(*address),
            Listener::Encrypted(_) => None,
        })
    }

    pub fn encrypted_listeners(&self) -> impl Iterator<Item = &EncryptedListener> {
        self.listen.iter().filter_map(|listener| match listener {
            Listener::Address(_) => None,
            Listener::Encrypted(listener) => Some(listener),
        })
    }

    /// Sockets created by system resolver APIs cannot carry proxy egress marks; local capture must bypass by user.
    pub fn validate_system_capture(
        &self,
        local: bool,
        uid: u32,
        bypass_uids: &[u32],
    ) -> Result<(), String> {
        if local
            && !self.hijack.is_empty()
            && self
                .upstream
                .iter()
                .any(|upstream| upstream.kind == Protocol::System)
            && !bypass_uids.contains(&uid)
        {
            return Err(
                "system DNS upstream requires adding the service user to bypassUids to avoid re-capturing local queries".into(),
            );
        }
        Ok(())
    }
    /// Hostnames of network-based upstreams.
    pub(crate) fn upstream_hosts(&self) -> Vec<String> {
        self.upstream
            .iter()
            .filter(|upstream| upstream.kind != Protocol::System)
            .filter_map(|upstream| upstream.host().ok())
            .chain(
                self.upstream
                    .iter()
                    .filter_map(|upstream| upstream.server_name.clone()),
            )
            .filter(|host| host.parse::<IpAddr>().is_err())
            .collect()
    }
    pub fn hijacks(&self, transport: Transport, port: u16) -> bool {
        port == 53
            && self.hijack.contains(&match transport {
                Transport::Udp => Hijack::Udp53,
                Transport::Tcp => Hijack::Tcp53,
            })
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.upstream.is_empty() {
            return Err("DNS requires at least one upstream".into());
        }
        if !(1..=300_000).contains(&self.timeout_ms)
            || self.max_inflight == 0
            || self.max_inflight > 65536
        {
            return Err("invalid DNS query timeout or max inflight limit".into());
        }
        if self.cache_capacity.is_some_and(|value| value > 1_000_000) {
            return Err("DNS cache capacity must be between 0 and 1000000".into());
        }
        let mut names = HashSet::new();
        for u in &self.upstream {
            if u.zero_rtt == Some(true) && u.kind != Protocol::Doq {
                return Err("DNS zeroRtt is only supported for DoQ upstreams".into());
            }
            if u.name.trim().is_empty() || !names.insert(u.name.to_lowercase()) {
                return Err("DNS upstream name is empty or duplicated".into());
            }
            if u.kind == Protocol::System {
                if u.server.is_some()
                    || u.port.is_some()
                    || u.url.is_some()
                    || u.server_name.is_some()
                    || !u.bootstrap.is_empty()
                    || u.outbound.is_some()
                {
                    return Err("system DNS upstream accepts only name and type".into());
                }
                continue;
            }
            if u.port() == 0 || u.outbound().trim().is_empty() {
                return Err("invalid DNS upstream port or outbound".into());
            }
            let host = u.host()?;
            if host.parse::<IpAddr>().is_err() && u.bootstrap.is_empty() {
                return Err(format!("DNS upstream '{}' requires bootstrap addresses", u.name));
            }
            if host.trim().is_empty() || host.contains(char::is_whitespace) {
                return Err("invalid DNS upstream address".into());
            }
            if matches!(u.kind, Protocol::Dot | Protocol::Doq | Protocol::Doh) {
                rustls_name(u.server_name.as_deref().unwrap_or(&host))?;
            }
            if u.kind != Protocol::Doh && u.url.is_some()
                || u.kind == Protocol::Doh && (u.server.is_some() || u.port.is_some())
            {
                return Err("DoH upstreams use url; other DNS upstreams use server and port".into());
            }
        }
        if let Some(routing) = &self.routing {
            routing.validate(&names)?;
        }
        let mut addresses = HashSet::new();
        for listener in &self.listen {
            let address = *listener.address();
            if address.port() == 0 || listener.transports().iter().any(|transport| {
                !addresses.insert((address, *transport == Transport::Udp))
            }) {
                return Err("invalid or duplicate DNS listen address".into());
            }
            if let Listener::Encrypted(listener) = listener
            {
                if address.port() == 53 && listener.kind != EncryptedProtocol::Doh {
                    return Err("DoT and DoQ listeners cannot use port 53".into());
                }
                if let Some(path) = &listener.path
                    && (listener.kind != EncryptedProtocol::Doh
                        || !path.starts_with('/')
                        || path.contains(['?', '#'])
                        || path.parse::<http::uri::PathAndQuery>().is_err())
                {
                    return Err("invalid DNS listener path; path is only valid for DoH".into());
                }
            }
        }
        if self.hijack.len() > 2 || self.hijack.len() == 2 && self.hijack[0] == self.hijack[1] {
            return Err("duplicate DNS hijack entry".into());
        }
        if let Some(fake) = &self.fake_ip {
            let occupied: Vec<IpAddr> = self
                .listen
                .iter()
                .map(|listener| listener.address().ip())
                .chain(self.upstream.iter().flat_map(|upstream| {
                    upstream
                        .host()
                        .ok()
                        .and_then(|host| host.parse().ok())
                        .into_iter()
                        .chain(upstream.bootstrap.iter().copied())
                }))
                .collect();
            fake.validate(&occupied)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Upstream {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_rtt: Option<bool>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    System,
    Udp,
    Tcp,
    Dot,
    Doq,
    Doh,
}
impl Upstream {
    pub(crate) fn zero_rtt(&self) -> bool {
        self.kind == Protocol::Doq && self.zero_rtt.unwrap_or(true)
    }
    pub fn outbound(&self) -> &str {
        self.outbound.as_deref().unwrap_or("DIRECT")
    }
    pub(crate) fn doh_url(&self) -> Result<url::Url, String> {
        let url = url::Url::parse(self.url.as_deref().ok_or("DoH upstream requires url")?)
            .map_err(|e| e.to_string())?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err("DoH URL must be an HTTPS URL without credentials or fragment".into());
        }
        Ok(url)
    }
    pub(crate) fn host(&self) -> Result<String, String> {
        if self.kind == Protocol::Doh {
            let url = self.doh_url()?;
            Ok(match url.host().ok_or("invalid DoH URL")? {
                url::Host::Domain(s) => s.to_owned(),
                url::Host::Ipv4(a) => a.to_string(),
                url::Host::Ipv6(a) => a.to_string(),
            })
        } else {
            self.server.clone().ok_or("DNS upstream requires server".into())
        }
    }
    pub(crate) fn port(&self) -> u16 {
        self.port.unwrap_or(match self.kind {
            Protocol::System => 0,
            Protocol::Udp | Protocol::Tcp => 53,
            Protocol::Dot | Protocol::Doq => 853,
            Protocol::Doh => self.doh_url().ok().and_then(|u| u.port()).unwrap_or(443),
        })
    }
}
pub(crate) fn rustls_name(
    name: &str,
) -> Result<tokio_rustls::rustls::pki_types::ServerName<'static>, String> {
    tokio_rustls::rustls::pki_types::ServerName::try_from(name.to_owned())
        .map_err(|_| "invalid DNS TLS server name".into())
}
