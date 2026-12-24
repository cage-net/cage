use crate::Bandwidth;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct ProxyNode {
    /// Stable identifier for usage statistics; migrated and persisted by the backend if omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Shared upload/download rate limit for the node; accepts numeric bytes/sec or bitrates with units.
    #[serde(default, rename = "rateLimit", skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<NodeRateLimit>,
    /// Nominal bandwidth; omitted or 0 means unknown. Used only by auto-select groups and does not throttle traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<Bandwidth>,
    /// Traffic multiplier; defaults to 1, and 0 denotes free traffic. Metadata only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplier: Option<f64>,
    /// Unique name used by rules to reference this proxy.
    pub name: String,
    /// Upstream proxy or endpoint used to dial this proxy server; omitted or `DIRECT` means direct connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer: Option<String>,
    #[serde(
        default,
        rename = "fingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_fingerprint: Option<String>,
    #[serde(
        default,
        rename = "quicVersion",
        skip_serializing_if = "Option::is_none"
    )]
    pub quic_version: Option<QuicVersion>,
    /// Optional TLS certificate verification name; defaults to SNI or server address.
    #[serde(
        default,
        rename = "tlsVerifyName",
        skip_serializing_if = "Option::is_none"
    )]
    pub tls_verify_name: Option<String>,
    /// Node-level ECH (Encrypted Client Hello) configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<ProxyEch>,
    /// Explicit ALPN list for protocols with carrier-specific defaults.
    #[serde(default, rename = "tlsAlpn", skip_serializing_if = "Option::is_none")]
    pub tls_alpn: Option<Vec<String>>,
    /// DNS resolution policy for the proxy server address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<ProxyDns>,
    /// Tags (may have multiple) used for categorization and proxy group member filtering.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Country or region code used for display and proxy group member filtering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Target IP address families reachable through this proxy server.
    #[serde(
        default,
        rename = "targetFamily",
        skip_serializing_if = "Option::is_none"
    )]
    pub target_family: Option<TargetFamily>,
    #[serde(flatten)]
    pub kind: ProxyKind,
}

impl Serialize for ProxyNode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Normalized<'a>(#[serde(with = "ProxyNode")] &'a ProxyNode);
        let value = serde_json::to_value(Normalized(self)).map_err(serde::ser::Error::custom)?;
        crate::v1::convert::encode_proxy(value)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ProxyNode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let document = crate::v1::ProxyNode::deserialize(deserializer)?;
        let value = crate::v1::convert::decode_proxy(document);
        Self::deserialize(value).map_err(serde::de::Error::custom)
    }
}

/// DNS validation settings for resolving the proxy server address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyDns {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// When enabled, accepts only records marked as DNSSEC-validated by the upstream.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dnssec: bool,
}

/// Node-level ECH (Encrypted Client Hello) configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyEch {
    /// Whether ECH is enabled; defaults to true. Setting false keeps the configuration while disabling ECH.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Base64-encoded manual ECHConfigList; mutually exclusive with `dns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_list: Option<String>,
    /// Encrypted DNS upstream name used for HTTPS RR discovery and bootstrap resolution; mutually exclusive with `configList`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
}

impl ProxyEch {
    /// Returns the manual ECHConfigList when enabled.
    pub fn active_config_list(&self) -> Option<&str> {
        self.enabled
            .then_some(self.config_list.as_deref())
            .flatten()
    }

    /// Returns the encrypted DNS upstream name when enabled.
    pub fn active_dns(&self) -> Option<&str> {
        self.enabled.then_some(self.dns.as_deref()).flatten()
    }
}

/// Target IP address families reachable from the proxy exit; independent of the address family used to reach the proxy server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetFamily {
    #[default]
    Dual,
    Ipv4,
    Ipv6,
}

impl TargetFamily {
    pub fn allows_ipv4(self) -> bool {
        self != TargetFamily::Ipv6
    }

    pub fn allows_ipv6(self) -> bool {
        self != TargetFamily::Ipv4
    }

    pub fn allows(self, address: std::net::IpAddr) -> bool {
        match address {
            std::net::IpAddr::V4(_) => self.allows_ipv4(),
            std::net::IpAddr::V6(address) => match address.to_ipv4_mapped() {
                Some(_) => self.allows_ipv4(),
                None => self.allows_ipv6(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionController {
    #[default]
    Cubic,
    Bbr,
    /// BBR ported from Google quiche (the implementation used by sing-box).
    BbrQuiche,
    /// BBRv2 from cloudflare/quiche.
    Bbr2,
    NewReno,
    /// Taut: Cage's built-in congestion controller.
    Taut,
}

impl CongestionController {
    /// Default sender policy for TUIC and HTTP/3 endpoints.
    pub const fn quic_default() -> Self {
        Self::Taut
    }

    /// Cable always defaults to Taut.
    pub const fn cage_cable_default() -> Self {
        Self::Taut
    }
}

/// UDP relay transport mode for TUIC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdpRelayMode {
    /// QUIC datagrams.
    #[default]
    Native,
    /// QUIC unidirectional streams.
    Quic,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    #[default]
    Tcp,
    Ws,
    Grpc,
}

fn default_alpn() -> Vec<String> {
    vec!["h3".into()]
}

fn default_true() -> bool {
    true
}

pub fn default_ws_path() -> String {
    "/".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CageWireKtls {
    pub enabled: bool,
    #[serde(rename = "pipeSizeKiB")]
    pub pipe_size_kib: u16,
}

impl Default for CageWireKtls {
    fn default() -> Self {
        Self {
            enabled: false,
            pipe_size_kib: 256,
        }
    }
}

impl CageWireKtls {
    pub fn validate(self) -> Result<(), &'static str> {
        if !(4..=512).contains(&self.pipe_size_kib) {
            return Err("Cage Wire ktls.pipeSizeKiB must be between 4 and 512");
        }
        Ok(())
    }

    pub fn pipe_size(self) -> Option<usize> {
        self.enabled
            .then_some(usize::from(self.pipe_size_kib) * 1024)
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CageWirePrewarm {
    pub enabled: bool,
    pub min_idle: usize,
    pub max_idle: usize,
    pub idle_ttl_secs: u64,
    pub deactivate_after_secs: u64,
}

impl Default for CageWirePrewarm {
    fn default() -> Self {
        Self {
            enabled: true,
            min_idle: 2,
            max_idle: 4,
            idle_ttl_secs: 45,
            deactivate_after_secs: 120,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CageWireTls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default = "wire_alpn")]
    pub alpn: Vec<String>,
    #[serde(default = "default_true")]
    pub session_resumption: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_cert_verify: bool,
}
fn wire_alpn() -> Vec<String> {
    vec!["http/1.1".into()]
}
impl Default for CageWireTls {
    fn default() -> Self {
        Self {
            sni: None,
            fingerprint: None,
            alpn: wire_alpn(),
            session_resumption: true,
            skip_cert_verify: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CageWireMode {
    #[default]
    Chunked,
    Raw,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CageWireInitialPadding {
    Off,
    #[default]
    Auto,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CageWireTcp {
    pub mode: CageWireMode,
    pub raw_escalation_bytes: Option<usize>,
    pub flow_trailer: bool,
    pub initial_padding: CageWireInitialPadding,
    pub allow_flow_trailer: bool,
}
impl Default for CageWireTcp {
    fn default() -> Self {
        Self {
            mode: CageWireMode::Chunked,
            raw_escalation_bytes: Some(1 << 20),
            flow_trailer: true,
            allow_flow_trailer: true,
            initial_padding: CageWireInitialPadding::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CageWireReuse {
    pub enabled: bool,
    pub idle_timeout_secs: u16,
    pub max_idle_per_user: usize,
    pub max_idle_total: usize,
    pub max_flows_per_carrier: u16,
    pub max_carrier_age_secs: u32,
    pub drain_grace_secs: u64,
}
impl Default for CageWireReuse {
    fn default() -> Self {
        Self {
            enabled: true,
            idle_timeout_secs: 75,
            max_idle_per_user: 16,
            max_idle_total: 512,
            max_flows_per_carrier: 128,
            max_carrier_age_secs: 900,
            drain_grace_secs: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CageWireLimits {
    pub max_carriers: usize,
    pub max_carriers_per_user: usize,
    pub max_preauth: usize,
    pub max_opening: usize,
    /// Omission inherits the per-user carrier limit; an explicit value remains
    /// an additional bound on in-flight openings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_opening_per_user: Option<usize>,
    pub max_predial_buffered_bytes: usize,
}
impl Default for CageWireLimits {
    fn default() -> Self {
        Self {
            max_carriers: 2048,
            max_carriers_per_user: 128,
            max_preauth: 256,
            max_opening: 256,
            max_opening_per_user: None,
            max_predial_buffered_bytes: 32 * 1024 * 1024,
        }
    }
}
fn wire_open_timeout() -> u64 {
    10
}
fn wire_confirm_timeout() -> u64 {
    5
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum ProxyKind {
    #[serde(rename = "warp-l4")]
    WarpL4(WarpL4Proxy),
    Socks5(Socks5Proxy),
    Http(HttpProxy),
    Hysteria2 {
        server: String,
        /// Single port or official port-hopping specification, e.g. `"20000-50000"` or `"443,8443-8450"`.
        port: Hysteria2Port,
        /// Port-hopping interval in seconds; defaults to 30.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hop_interval: Option<u64>,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        /// Salamander obfuscation password; disables obfuscation when omitted.
        #[serde(default)]
        obfs_password: Option<String>,
    },
    Tuic {
        server: String,
        port: u16,
        uuid: String,
        password: String,
        /// TLS server name (SNI); defaults to `server`.
        #[serde(default)]
        sni: Option<String>,
        #[serde(default = "default_alpn")]
        alpn: Vec<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default = "CongestionController::quic_default")]
        congestion_controller: CongestionController,
        #[serde(default)]
        udp_relay_mode: UdpRelayMode,
        #[serde(default)]
        zero_rtt: bool,
    },
    /// Cage Cable: native mimicry, state-aware H2/H3 proxy protocol.
    #[serde(rename = "cage-cable")]
    CageCable {
        #[serde(default)]
        access: CageCableAccess,
        #[serde(default)]
        carrier: CageCableCarrier,
        server: String,
        port: u16,
        uuid: String,
        /// 32-byte unpadded Base64URL or 64-character hex PSK.
        psk: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proof_header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default = "CongestionController::cage_cable_default")]
        congestion_controller: CongestionController,
        #[serde(default)]
        inner_cipher: CageCableInnerCipher,
        #[serde(default)]
        udp_multi_target: bool,
        #[serde(default)]
        h2: CageCableH2Config,
        #[serde(default = "cable_default_record_size_kib", rename = "recordSizeKiB")]
        record_size_kib: u32,
        /// Whether to use unreliable HTTP/3 Datagrams (RFC 9297) for UDP over direct H3 (defaults to true).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        h3_datagram: Option<bool>,
    },
    #[serde(rename = "cage-wire")]
    CageWire {
        server: String,
        port: u16,
        uuid: String,
        psk: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_id: Option<String>,
        #[serde(default)]
        tls: CageWireTls,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_header: Option<String>,
        #[serde(default)]
        tcp: CageWireTcp,
        #[serde(default)]
        reuse: CageWireReuse,
        #[serde(default)]
        prewarm: CageWirePrewarm,
        #[serde(default = "wire_open_timeout")]
        open_timeout_secs: u64,
        #[serde(default = "wire_confirm_timeout")]
        recycle_confirm_timeout_secs: u64,
        #[serde(default, skip_serializing_if = "CageWireKtls::is_default")]
        ktls: CageWireKtls,
    },
    Vless {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prewarm: Option<Prewarm>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        server: String,
        port: u16,
        uuid: String,
        /// Whether to use TLS; defaults to true.
        #[serde(default = "default_true")]
        tls: bool,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default)]
        network: Network,
        #[serde(default = "default_ws_path")]
        ws_path: String,
        /// WebSocket `Host` header; defaults to SNI, falling back to `server`.
        #[serde(default)]
        ws_host: Option<String>,
        #[serde(default)]
        grpc_service_name: Option<String>,
    },
    AnyTls {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        multiplex: Option<crate::v1::AnyTlsMultiplex>,
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        skip_cert_verify: bool,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default)]
        network: Network,
        #[serde(default = "default_ws_path")]
        ws_path: String,
        /// WebSocket `Host` header; defaults to SNI, falling back to `server`.
        #[serde(default)]
        ws_host: Option<String>,
        #[serde(default)]
        grpc_service_name: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpCarrier {
    #[default]
    H1,
    H2,
    H3,
}

impl HttpCarrier {
    pub fn is_h1(&self) -> bool {
        *self == Self::H1
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H2 => "h2",
            Self::H3 => "h3",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Socks5Proxy {
    pub server: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_cert_verify: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// TLS protects TCP only; native UDP must be explicitly allowed when TLS is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

impl Socks5Proxy {
    pub fn validate_transport(&self) -> Result<(), &'static str> {
        if !self.tls && (self.sni.is_some() || self.skip_cert_verify) {
            return Err("TLS must be enabled to configure SNI or certificate verification options");
        }
        if self.sni.as_ref().is_some_and(|sni| {
            sni.is_empty() || sni.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        }) {
            return Err("Invalid SNI");
        }
        match (&self.username, &self.password) {
            (None, None) => Ok(()),
            (Some(username), Some(password)) => validate_socks5_credentials(username, password),
            _ => Err("Both username and password must be provided"),
        }
    }
}

pub fn validate_socks5_credentials(username: &str, password: &str) -> Result<(), &'static str> {
    if !(1..=255).contains(&username.len()) || !(1..=255).contains(&password.len()) {
        return Err("SOCKS5 username and password must each be 1 to 255 bytes");
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpProxy {
    pub server: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "HttpCarrier::is_h1")]
    pub carrier: HttpCarrier,
    /// HTTP/1.1 defaults to plaintext; HTTP/2 and HTTP/3 default to TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_cert_verify: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl HttpProxy {
    pub fn uses_tls(&self) -> bool {
        self.tls.unwrap_or(!self.carrier.is_h1())
    }

    pub fn validate_transport(&self) -> Result<(), &'static str> {
        if !self.uses_tls() {
            if !self.carrier.is_h1() {
                return Err("HTTP/2 and HTTP/3 proxies require TLS");
            }
            if self.sni.is_some() || self.skip_cert_verify {
                return Err("TLS must be enabled to configure SNI or certificate verification options");
            }
        }
        if self.sni.as_ref().is_some_and(|sni| {
            sni.is_empty() || sni.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        }) {
            return Err("Invalid SNI");
        }
        match (&self.username, &self.password) {
            (None, None) => Ok(()),
            (Some(username), Some(password))
                if !username.trim().is_empty() && !password.is_empty() =>
            {
                if username.chars().any(char::is_control) {
                    return Err("Username contains unsupported characters");
                }
                Ok(())
            }
            _ => Err("Both username and password must be provided"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Hysteria2Port {
    Single(u16),
    Hopping(String),
}

impl ProxyNode {
    /// Effective download bandwidth: the smaller non-zero value of nominal bandwidth and download rate limit in bytes/sec, or 0 if unknown.
    pub fn download_bandwidth(&self) -> u64 {
        let nominal = self.bandwidth.as_ref().map_or(0, Bandwidth::download);
        let limit = self
            .rate_limit
            .as_ref()
            .map_or(0, NodeRateLimit::download_bytes);
        match (nominal, limit) {
            (0, value) | (value, 0) => value,
            (nominal, limit) => nominal.min(limit),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum QuicVersion {
    V1,
    V2,
}

impl QuicVersion {
    pub fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }
}

/// Configured limits share the v1 type; runtime limits are resolved to bytes per second.
pub type NodeRateLimit = crate::v1::RateLimit;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    #[serde(default, skip_serializing_if = "zero")]
    pub upload: u64,
    #[serde(default, skip_serializing_if = "zero")]
    pub download: u64,
}
fn zero(value: &u64) -> bool {
    *value == 0
}
impl RateLimit {
    pub fn enabled(self) -> bool {
        self.upload != 0 || self.download != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Prewarm {
    pub enabled: bool,
    pub capacity: usize,
    /// Measured from dial start; must be shorter than the server's header wait timeout.
    pub max_idle_ms: u64,
    /// Pool replenishment window after the most recent stream open.
    pub active_ms: u64,
    pub connect_timeout_ms: u64,
}
impl Default for Prewarm {
    fn default() -> Self {
        Self {
            enabled: true,
            capacity: 1,
            max_idle_ms: 2_000,
            active_ms: 3_000,
            connect_timeout_ms: 3_000,
        }
    }
}
impl Prewarm {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=2).contains(&self.capacity) {
            return Err("Prewarm capacity must be 1 or 2".into());
        }
        if [self.max_idle_ms, self.active_ms, self.connect_timeout_ms]
            .iter()
            .any(|&value| value == 0 || value > 60_000)
        {
            return Err("Prewarm timeouts must be between 1 and 60000 ms".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CageCableAccess {
    #[default]
    Direct,
    Cdn,
}

/// Allowed server access modes: accepts a single `"direct"` / `"cdn"` or an array `["direct", "cdn"]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CageCableServerAccess {
    pub direct: bool,
    pub cdn: bool,
}

impl Default for CageCableServerAccess {
    fn default() -> Self {
        Self {
            direct: true,
            cdn: false,
        }
    }
}

impl CageCableServerAccess {
    pub fn is_default_direct(&self) -> bool {
        self.direct && !self.cdn
    }
}

impl Serialize for CageCableServerAccess {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match (self.direct, self.cdn) {
            (true, false) => serializer.serialize_str("direct"),
            (false, true) => serializer.serialize_str("cdn"),
            (true, true) => ["direct", "cdn"].serialize(serializer),
            (false, false) => serializer.serialize_str("direct"),
        }
    }
}

impl<'de> Deserialize<'de> for CageCableServerAccess {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(CageCableAccess),
            Many(Vec<CageCableAccess>),
        }
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(CageCableAccess::Direct) => Ok(Self {
                direct: true,
                cdn: false,
            }),
            OneOrMany::One(CageCableAccess::Cdn) => Ok(Self {
                direct: false,
                cdn: true,
            }),
            OneOrMany::Many(list) => {
                if list.is_empty() {
                    return Err(serde::de::Error::custom(
                        "access cannot be an empty array; specify at least direct or cdn",
                    ));
                }
                let mut out = Self {
                    direct: false,
                    cdn: false,
                };
                for item in list {
                    match item {
                        CageCableAccess::Direct => out.direct = true,
                        CageCableAccess::Cdn => out.cdn = true,
                    }
                }
                Ok(out)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CageCableInnerCipher {
    #[default]
    Auto,
    Chacha20,
    Aes256Gcm,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CageCableCarrier {
    #[default]
    Auto,
    H2,
    H3,
    Ws,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WarpStorage {
    /// Persisted as a file in the data directory across restarts.
    #[default]
    Persistent,
    /// In-process only; unregistered when the host exits.
    Memory,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarpL4Proxy {
    #[serde(default = "default_warp_server")]
    pub server: String,
    #[serde(default = "default_warp_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<WarpStorage>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_terms: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}
fn default_warp_server() -> String {
    "162.159.198.1".into()
}
fn default_warp_port() -> u16 {
    443
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wire_v1_carrier_defaults() {
        let input = json!({
            "name": "wire",
            "type": "cage-wire",
            "server": "wire.test",
            "port": 443,
            "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "psk": "test"
        });
        let proxy: ProxyNode = serde_json::from_value(input).unwrap();
        match &proxy.kind {
            ProxyKind::CageWire {
                tls, tcp, reuse, ..
            } => {
                assert_eq!(tls.alpn, ["http/1.1"]);
                assert_eq!(tcp.mode, CageWireMode::Chunked);
                assert_eq!(tcp.raw_escalation_bytes, Some(1 << 20));
                assert!(reuse.enabled);
            }
            _ => panic!("unexpected Wire config"),
        }
        assert_eq!(serde_json::to_value(proxy).unwrap()["type"], "cage-wire");
    }

    #[test]
    fn proxy_handshake_settings_round_trip() {
        let input = json!({
            "name": "example",
            "type": "hysteria2",
            "server": "example.com",
            "port": 443,
            "password": "test",
            "tls": {"fingerprint":"chrome"},
            "quicVersion": "v2",
        });

        let proxy: ProxyNode = serde_json::from_value(input).unwrap();
        assert_eq!(proxy.client_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(proxy.quic_version, Some(QuicVersion::V2));

        let saved = serde_json::to_value(proxy).unwrap();
        assert_eq!(saved["tls"]["fingerprint"], "chrome");
        assert_eq!(saved["quicVersion"], "v2");
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CageCableH2Config {
    #[serde(rename = "maxFrameSizeKiB")]
    pub max_frame_size_kib: u32,
    pub soft_stream_limit: usize,
    #[serde(rename = "interactiveSendBufferKiB")]
    pub interactive_send_buffer_kib: usize,
    #[serde(rename = "bulkSendBufferKiB")]
    pub bulk_send_buffer_kib: usize,
}

impl Default for CageCableH2Config {
    fn default() -> Self {
        Self {
            max_frame_size_kib: 72,
            soft_stream_limit: 2,
            interactive_send_buffer_kib: 64,
            bulk_send_buffer_kib: 256,
        }
    }
}
impl CageCableH2Config {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
    pub fn is_valid(&self) -> bool {
        (16..=136).contains(&self.max_frame_size_kib)
            && (1..=128).contains(&self.soft_stream_limit)
            && (16..=512).contains(&self.interactive_send_buffer_kib)
            && (64..=512).contains(&self.bulk_send_buffer_kib)
    }
}

pub const fn cable_default_record_size_kib() -> u32 {
    64
}

pub fn is_default_cable_record_size(value: &u32) -> bool {
    *value == cable_default_record_size_kib()
}

#[cfg(test)]
mod cable_next_config_tests {
    use super::*;

    #[test]
    fn cable_config_preserves_cipher_and_frame_limits() {
        let proxy: ProxyNode = serde_json::from_value(serde_json::json!({
            "name":"cable","type": "cage-cable", "access": "cdn", "carrier": "h2",
            "server": "localhost", "port": 443,
            "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "psk": "0000000000000000000000000000000000000000000000000000000000000000",
            "innerCipher": "aes-256-gcm", "recordSizeKiB": 128,
            "h2": { "maxFrameSizeKiB": 136 }
        }))
        .unwrap();
        let ProxyKind::CageCable {
            access,
            inner_cipher,
            record_size_kib,
            h2,
            ..
        } = proxy.kind
        else {
            panic!()
        };
        assert_eq!(access, CageCableAccess::Cdn);
        assert_eq!(inner_cipher, CageCableInnerCipher::Aes256Gcm);
        assert_eq!(record_size_kib, 128);
        assert_eq!(h2.max_frame_size_kib, 136);
    }
}
