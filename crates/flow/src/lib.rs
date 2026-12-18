use serde::{Deserialize, Serialize};

mod mac;
pub use mac::MacAddress;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TagValue {
    Bool(bool),
    String(String),
}

pub type Tags = std::collections::BTreeMap<String, TagValue>;

/// Immutable record of a connection routing decision; contains no server addresses, credentials, or packet data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteTrace {
    pub tag_rules: Vec<std::sync::Arc<TagAssignment>>,
    pub policy: Option<RoutePolicy>,
    /// Final exit first, followed by the dialer dependencies actually used.
    pub outbounds: std::sync::Arc<[RouteHop]>,
    pub complete: bool,
}

impl RouteTrace {
    /// `PASS` falls back to `DIRECT` on captured inbounds; adjusts only the effective exit while preserving the matched rule and group selection.
    pub fn resolve_pass_fallback(trace: &mut Option<std::sync::Arc<Self>>, actual: &str) {
        use std::sync::{Arc, LazyLock};
        static DIRECT: LazyLock<Arc<[RouteHop]>> = LazyLock::new(|| Arc::from([RouteHop {
            name: "DIRECT".into(), protocol: "direct".into(),
        }]));
        if actual == "DIRECT"
            && let Some(trace) = trace
            && matches!(&*trace.outbounds, [hop] if hop.name.as_ref() == "PASS" && hop.protocol.as_ref() == "direct")
        {
            Arc::make_mut(trace).outbounds = DIRECT.clone();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagAssignment {
    pub rule: std::sync::Arc<str>,
    pub key: std::sync::Arc<str>,
    pub value: TagValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePolicy {
    pub name: std::sync::Arc<str>,
    pub kind: std::sync::Arc<str>,
    pub selected: Option<std::sync::Arc<str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHop {
    pub name: std::sync::Arc<str>,
    pub protocol: std::sync::Arc<str>,
}

/// User tag key; the `cage` namespace is reserved by the system.
pub fn valid_tag_key(key: &str) -> bool {
    let mut parts = key.split(':');
    let valid_part = |part: &str| {
        part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    };
    let first = parts.next().unwrap_or_default();
    valid_part(first)
        && match parts.next() {
            None => true,
            Some(second) => first != "cage" && valid_part(second) && parts.next().is_none(),
        }
}

/// Content identity of an evaluated rule; rule index and connection target do not affect identity, while `revision` covers expanded conditions and target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleIdentity {
    pub id: String,
    pub revision: String,
    pub text: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
}

/// Source of `FlowDescriptor::domain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DomainSource {
    /// Hostname provided by the OS along with the connection.
    System,
    /// SNI extracted from TLS ClientHello or QUIC Initial.
    Sni,
    /// `Host` header of a plaintext HTTP request.
    Http,
    /// Correlated from a DNS response (the IP maps to a single domain, or all candidate domains yield the same decision).
    Dns,
    /// Target hostname from an explicit proxy request.
    Inbound,
    /// Target is a Fake IP virtual address, recovered from the queried domain at allocation time.
    #[serde(rename = "fakeIp")]
    FakeIp,
}

/// Application-layer protocol identified from the initial bytes of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppProtocol {
    Tls,
    Quic,
    Http,
    Ssh,
    Socks4,
    Socks5,
    #[serde(rename = "http-connect")]
    HttpConnect,
}

impl AppProtocol {
    pub const ALL: [Self; 7] = [
        Self::Tls,
        Self::Quic,
        Self::Http,
        Self::Ssh,
        Self::Socks4,
        Self::Socks5,
        Self::HttpConnect,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Quic => "quic",
            Self::Http => "http",
            Self::Ssh => "ssh",
            Self::Socks4 => "socks4",
            Self::Socks5 => "socks5",
            Self::HttpConnect => "http-connect",
        }
    }

    /// Transport layer carrying this protocol.
    pub fn transport(self) -> Transport {
        match self {
            Self::Quic => Transport::Udp,
            Self::Tls
            | Self::Http
            | Self::Ssh
            | Self::Socks4
            | Self::Socks5
            | Self::HttpConnect => Transport::Tcp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InboundProtocol {
    AnyTls,
    Hysteria2,
    Trojan,
    #[serde(rename = "cage-cable")]
    CageCable,
    #[serde(rename = "cage-wire")]
    CageWire,
    Tuic,
    Vless,
    Socks5,
    Http,
    Transparent,
    Tun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundContext {
    #[serde(default, rename = "userId", skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    pub name: String,
    pub proto: InboundProtocol,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationIdentity {
    pub bundle_id: Option<String>,
    pub executable: Option<String>,
    pub signing_id: Option<String>,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    /// Executable paths of ancestor processes, nearest first; empty when not collected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<String>,
    /// Bundle ID of the owning application. Embedded helpers, extensions, and delegated system services are attributed to that app; empty if unidentified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_bundle_id: Option<String>,
}

/// Network interface type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterfaceType {
    Wifi,
    Wired,
    Cellular,
    /// Virtual interfaces such as TUN.
    Virtual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkContext {
    /// Original egress interface name of the application connection, e.g. `en0`; empty if unknown.
    pub interface: Option<String>,
    #[serde(default)]
    pub interface_type: Option<InterfaceType>,
    /// Network service name for the egress interface, e.g. `Wi-Fi`; empty if unknown.
    #[serde(default)]
    pub service: Option<String>,
    pub is_bound: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowDescriptor {
    /// Source MAC address identified on the ingress link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mac: Option<MacAddress>,
    #[serde(skip)]
    pub route_trace: Option<std::sync::Arc<RouteTrace>>,
    /// Connection tags from the most recent evaluation; each match starts with empty tags and tags are not external input.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tags: Tags,
    pub id: u64,
    pub transport: Transport,
    pub source: Option<Endpoint>,
    pub destination: Endpoint,
    pub domain: Option<String>,
    /// Empty when no domain is available.
    #[serde(default)]
    pub domain_source: Option<DomainSource>,
    /// Queried domain for a DNS query forwarded by the system resolver on behalf of an app; not the connection target and does not participate in routing rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_domain: Option<String>,
    /// Empty when unidentified.
    #[serde(default)]
    pub protocol: Option<AppProtocol>,
    pub application: Option<ApplicationIdentity>,
    pub network: NetworkContext,
    #[serde(default)]
    pub inbound: Option<InboundContext>,
}
