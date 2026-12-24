//! Client proxy and endpoint wire types.
use super::{Bandwidth, Bounded, LiteralBool, RateLimit, RawEscalationBytes, optional};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Local AnyTLS scheduling policy. Only TCP streams share a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnyTlsMultiplex {
    /// Defaults to false. Disabled sessions retain sequential reuse.
    #[serde(default)]
    pub enabled: bool,
    /// Defaults to four when enabled. One selects the sequential implementation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub max_streams: Option<Bounded<1, 16>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Congestion {
    Cubic,
    Bbr,
    BbrQuiche,
    Bbr2,
    NewReno,
    Taut,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum QuicVersion {
    V1,
    V2,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TargetFamily {
    Dual,
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum UdpRelayMode {
    Native,
    Quic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum VisionFlow {
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CarrierAccess {
    Direct,
    Cdn,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CableCarrier {
    Auto,
    H2,
    H3,
    Ws,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum InnerCipher {
    Auto,
    Chacha20,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WireTcpMode {
    Chunked,
    Raw,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum InitialPadding {
    Off,
    Auto,
    Always,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WarpStorage {
    Persistent,
    Memory,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WarpTransport {
    Auto,
    H3,
    H2,
    Wireguard,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ClientEch {
    ConfigList {
        /// Defaults to true.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        enabled: Option<bool>,
        #[serde(rename = "configList")]
        config_list: String,
    },
    Dns {
        /// Defaults to true.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        enabled: Option<bool>,
        upstream: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientTls {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub sni: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub verify_name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub alpn: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub fingerprint: Option<String>,
    /// Defaults to false.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub skip_cert_verify: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub ech: Option<ClientEch>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct WireClientTls {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub sni: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub verify_name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub alpn: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub fingerprint: Option<String>,
    /// Defaults to false.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub skip_cert_verify: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub ech: Option<ClientEch>,
    /// Defaults to true.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub session_resumption: Option<bool>,
}

/// VLESS requires an explicit choice between plaintext and TLS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum VlessTls {
    Plaintext(LiteralBool<false>),
    Tls(ClientTls),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ClientStreamTransport {
    Tcp {},
    Ws {
        /// Defaults to /.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        path: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        host: Option<String>,
    },
    Grpc {
        /// Defaults to GunService.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "serviceName")]
        service_name: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum HttpProtocol {
    H1 {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
    },
    H2 {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
    },
    H3 {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "quicVersion")]
        quic_version: Option<QuicVersion>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyDns {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub upstream: Option<String>,
    /// Defaults to false.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub dnssec: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct VlessPrewarm {
    /// Defaults to true.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub enabled: Option<bool>,
    /// Defaults to 1.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub capacity: Option<usize>,
    /// Defaults to 2000.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub max_idle_ms: Option<u64>,
    /// Defaults to 3000.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub active_ms: Option<u64>,
    /// Defaults to 3000.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub connect_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct CableH2 {
    /// Defaults to 72.
    #[serde(rename = "maxFrameSizeKiB")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub max_frame_size_kib: Option<Bounded<16, 136>>,
    /// Defaults to 2.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub soft_stream_limit: Option<Bounded<1, 128>>,
    /// Defaults to 64.
    #[serde(rename = "interactiveSendBufferKiB")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub interactive_send_buffer_kib: Option<Bounded<16, 512>>,
    /// Defaults to 256.
    #[serde(rename = "bulkSendBufferKiB")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub bulk_send_buffer_kib: Option<Bounded<64, 512>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct WireClientTcp {
    /// Defaults to chunked.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub mode: Option<WireTcpMode>,
    /// Defaults to 1048576 bytes; null disables automatic upgrade.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub raw_escalation_bytes: Option<RawEscalationBytes>,
    /// Defaults to true.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub flow_trailer: Option<bool>,
    /// Defaults to auto.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub initial_padding: Option<InitialPadding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct WirePrewarm {
    /// Defaults to true.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub enabled: Option<bool>,
    /// Defaults to 2.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub min_idle: Option<usize>,
    /// Defaults to 4.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub max_idle: Option<usize>,
    /// Defaults to 45.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub idle_timeout_secs: Option<u64>,
    /// Defaults to 120.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub deactivate_after_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct WireKtls {
    /// Defaults to true when the block is present.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub enabled: Option<bool>,
    /// Defaults to 256.
    #[serde(rename = "pipeSizeKiB")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub pipe_size_kib: Option<Bounded<4, 512>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum WarpL4Account {
    Auto {
        #[serde(rename = "acceptTerms")]
        accept_terms: LiteralBool<true>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        storage: Option<WarpStorage>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        license: Option<String>,
    },
    Manual {
        #[serde(rename = "privateKey")]
        private_key: String,
        #[serde(rename = "peerPublicKey")]
        peer_public_key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum HysteriaPort {
    Single(u16),
    Range(String),
}

// Expand common fields into each tagged variant, rather than using serde flatten.
macro_rules! proxy_nodes {
    ($( $(#[$meta:meta])* $variant:ident { $($fields:tt)* }, )*) => {
        /// A node exposes only parameters supported by its protocol.
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(
            tag = "type",
            rename_all = "kebab-case",
            rename_all_fields = "camelCase",
            deny_unknown_fields
        )]
        pub enum ProxyNode {
            $(
                $(#[$meta])*
                $variant {
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    id: Option<String>,
                    name: String,
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    dialer: Option<String>,
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    tags: Option<Vec<String>>,
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    country: Option<String>,
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    multiplier: Option<super::Multiplier>,
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    bandwidth: Option<Bandwidth>,
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    #[serde(rename = "rateLimit")]
                    rate_limit: Option<RateLimit>,
                    /// Inherits egress.targetFamily, then dual.
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    #[serde(rename = "targetFamily")]
                    target_family: Option<TargetFamily>,
                    #[serde(
                        default,
                        skip_serializing_if = "Option::is_none",
                        deserialize_with = "optional"
                    )]
                    dns: Option<ProxyDns>,
                    $($fields)*
                },
            )*
        }
    };
}

proxy_nodes! {
    Socks5 {
        server: String,
        port: u16,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        username: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        password: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
        /// Defaults to true for plaintext and false for TLS.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        udp: Option<bool>,
    },
    Http {
        server: String,
        port: u16,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        username: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        password: Option<String>,
        /// Defaults to h1.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        protocol: Option<HttpProtocol>,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        tls: VlessTls,
        /// Defaults to tcp.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        transport: Option<ClientStreamTransport>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        flow: Option<VisionFlow>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        prewarm: Option<VlessPrewarm>,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
        /// Defaults to tcp.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        transport: Option<ClientStreamTransport>,
    },
    #[serde(rename = "anytls")]
    Anytls {
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional")]
        multiplex: Option<AnyTlsMultiplex>,
        server: String,
        port: u16,
        password: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
    },
    Tuic {
        server: String,
        port: u16,
        uuid: String,
        password: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "quicVersion")]
        quic_version: Option<QuicVersion>,
        /// Defaults to taut.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        congestion: Option<Congestion>,
        /// Defaults to native.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "udpRelayMode")]
        udp_relay_mode: Option<UdpRelayMode>,
        /// Defaults to false.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "zeroRtt")]
        zero_rtt: Option<bool>,
    },
    Hysteria2 {
        server: String,
        port: HysteriaPort,
        /// Defaults to 30.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "hopIntervalSecs")]
        hop_interval_secs: Option<Bounded<5, { u64::MAX }>>,
        password: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "quicVersion")]
        quic_version: Option<QuicVersion>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "obfsPassword")]
        obfs_password: Option<String>,
    },
    CageCable {
        server: String,
        port: u16,
        uuid: String,
        psk: String,
        /// Defaults to direct.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        access: Option<CarrierAccess>,
        /// Defaults to auto.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        carrier: Option<CableCarrier>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "serviceId")]
        service_id: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        path: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "authHeader")]
        auth_header: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "proofHeader")]
        proof_header: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<ClientTls>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "quicVersion")]
        quic_version: Option<QuicVersion>,
        /// Defaults to taut.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        congestion: Option<Congestion>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "innerCipher")]
        inner_cipher: Option<InnerCipher>,
        /// Defaults to false.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "udpMultiTarget")]
        udp_multi_target: Option<bool>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        h2: Option<CableH2>,
        /// Defaults to 64.
        #[serde(rename = "recordSizeKiB")]
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        record_size_kib: Option<Bounded<1, 128>>,
        /// Defaults to true.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "h3Datagram")]
        h3_datagram: Option<bool>,
    },
    CageWire {
        server: String,
        port: u16,
        uuid: String,
        psk: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "serviceId")]
        service_id: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tls: Option<WireClientTls>,
        /// Defaults to /.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        path: Option<String>,
        /// Defaults to authorization.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "authHeader")]
        auth_header: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        tcp: Option<WireClientTcp>,
        /// Defaults to true.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        reuse: Option<bool>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        prewarm: Option<WirePrewarm>,
        /// Defaults to 10.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "openTimeoutSecs")]
        open_timeout_secs: Option<u64>,
        /// Defaults to 5.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "recycleConfirmTimeoutSecs")]
        recycle_confirm_timeout_secs: Option<u64>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        ktls: Option<WireKtls>,
    },
    #[serde(rename = "warp-l4")]
    WarpL4 {
        /// Defaults to 162.159.198.1.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        server: Option<String>,
        /// Defaults to 443.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        port: Option<u16>,
        account: WarpL4Account,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum WireguardReserved {
    Bytes([u8; 3]),
    Base64(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct WireguardPeer {
    pub server: String,
    /// Defaults to 51820.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub port: Option<u16>,
    pub public_key: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub pre_shared_key: Option<String>,
    /// Defaults to 25.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub keepalive_secs: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub reserved: Option<WireguardReserved>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum WarpAccount {
    Auto {
        #[serde(rename = "acceptTerms")]
        accept_terms: LiteralBool<true>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        server: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        storage: Option<WarpStorage>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        license: Option<String>,
    },
    Manual {
        server: String,
        #[serde(rename = "privateKey")]
        private_key: String,
        #[serde(rename = "peerPublicKey")]
        peer_public_key: String,
        ipv4: Ipv4Addr,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        ipv6: Option<Ipv6Addr>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum EndpointNode {
    Interface {
        name: String,
        interface: String,
    },
    Wireguard {
        name: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        dialer: Option<String>,
        #[serde(rename = "privateKey")]
        private_key: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        ipv4: Option<Ipv4Addr>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        ipv6: Option<Ipv6Addr>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        dns: Option<Vec<IpAddr>>,
        /// Defaults to 1420.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        mtu: Option<Bounded<576, 1500>>,
        /// V1 supports exactly one peer.
        peers: [WireguardPeer; 1],
    },
    Warp {
        name: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        dialer: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        port: Option<u16>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        #[serde(rename = "h2Server")]
        h2_server: Option<String>,
        /// Defaults to auto.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        transport: Option<WarpTransport>,
        /// Defaults to 1280.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional"
        )]
        mtu: Option<Bounded<576, 1500>>,
        account: WarpAccount,
    },
}

super::json_object!(ClientTls);
super::json_object!(WireClientTls);
super::json_object!(ProxyDns);
super::json_object!(VlessPrewarm);
super::json_object!(CableH2);
super::json_object!(WireClientTcp);
super::json_object!(WirePrewarm);
super::json_object!(WireKtls);
super::json_object!(WireguardPeer);
