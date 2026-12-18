//! Optional target fallback and bounded replay buffer, used only by inbounds that explicitly enable this policy.
use outbound::Target;
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Fallback candidate when the primary target fails.
pub enum Alternate {
    None,
    /// Fixed target: when a domain is sent to a proxy, falls back to the original IP dialed by the application.
    Target(Target),
    /// Local IPv4 lookup for the domain: used when dialing a direct IPv6 target fails.
    Ipv4Lookup(String),
}

impl Alternate {
    pub fn available(&self) -> bool {
        !matches!(self, Alternate::None)
    }

    pub async fn resolve(&self, primary: &Target) -> Option<Target> {
        match self {
            Alternate::None => None,
            Alternate::Target(target) => Some(target.clone()),
            Alternate::Ipv4Lookup(domain) => ipv4_lookup(domain, primary.port).await,
        }
    }
}

/// Resolves an IPv4 address for `domain`, skipping 198.18.0.0/15 which is typically reserved for local proxy fake IPs.
async fn ipv4_lookup(domain: &str, port: u16) -> Option<Target> {
    let addresses = tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((domain, port)))
        .await
        .ok()?
        .ok()?;
    addresses
        .filter_map(|address| match address.ip() {
            IpAddr::V4(ip) if !is_virtual(ip) => Some(ip),
            _ => None,
        })
        .next()
        .map(|ip| Target {
            host: ip.to_string(),
            port,
        })
}

/// Returns a proxy-resolvable domain name: ASCII hostnames only with trailing dot stripped; rejects IP literals.
pub fn proxy_domain(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.');
    let valid = !name.is_empty()
        && name.len() <= 253
        && name
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && name.parse::<IpAddr>().is_err();
    valid.then(|| name.to_string())
}

fn is_virtual(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 198 && octets[1] & 0xfe == 18
}

/// Replay buffer preserving legacy fallback behavior. Absence of downlink data does not guarantee the peer did not process the request; callers must opt in explicitly.
pub struct ReplayBuffer {
    enabled: bool,
    data: Vec<u8>,
}
impl ReplayBuffer {
    pub const LIMIT: usize = 64 * 1024;
    pub fn new(enabled: bool, initial: &[u8]) -> Self {
        let enabled = enabled && initial.len() <= Self::LIMIT;
        Self {
            enabled,
            data: if enabled {
                initial.to_vec()
            } else {
                Vec::new()
            },
        }
    }
    pub fn enabled(&self) -> bool {
        self.enabled
    }
    pub fn record(&mut self, data: &[u8]) {
        if !self.enabled {
            return;
        }
        if data.len() <= Self::LIMIT - self.data.len() {
            self.data.extend_from_slice(data);
        } else {
            self.disable();
        }
    }
    pub fn disable(&mut self) {
        self.enabled = false;
        self.data = Vec::new();
    }
    pub fn take_for_retry(&mut self) -> Vec<u8> {
        self.enabled = false;
        std::mem::take(&mut self.data)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_is_bounded_and_retired_after_retry_or_response() {
        let mut cache = ReplayBuffer::new(true, b"initial");
        cache.record(b"more");
        assert_eq!(cache.take_for_retry(), b"initialmore");
        cache.record(b"late");
        assert!(!cache.enabled());
        assert!(cache.take_for_retry().is_empty());
        let mut cache = ReplayBuffer::new(true, b"request");
        cache.disable();
        assert!(!cache.enabled());
        assert!(cache.take_for_retry().is_empty());
        let mut cache = ReplayBuffer::new(true, &vec![0; ReplayBuffer::LIMIT]);
        cache.record(b"x");
        assert!(!cache.enabled());
        assert!(cache.take_for_retry().is_empty());
        assert!(!ReplayBuffer::new(true, &vec![0; ReplayBuffer::LIMIT + 1]).enabled());
        assert!(!ReplayBuffer::new(false, b"request").enabled());
    }
}
