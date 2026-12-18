//! Endpoint configuration (interface, WireGuard, WARP), validation, and outbound construction.
use super::proxies::server_error;
use super::{label_error, node_name_error};
use crate::Tweak;
use outbound::{Bound, Direct, Outbound};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Endpoint: underlying connectivity to any destination, optionally carried over a proxy or another endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct EndpointNode {
    /// Unique name sharing a namespace with proxies; referenced by rules and `dialer`.
    pub name: String,
    /// Proxy or endpoint carrying the underlying connection; omitted or DIRECT means direct connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer: Option<String>,
    #[serde(flatten)]
    pub kind: EndpointKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum EndpointKind {
    /// Direct egress via a specific network interface: network service name or device name (e.g. `en7`).
    Interface { interface: String },
    /// Cloudflare WARP IP tunnel (MASQUE), carrying TCP and UDP over a userspace network stack.
    Warp(WarpEndpoint),
    /// Single-peer WireGuard tunnel carrying TCP and UDP over a userspace network stack.
    WireGuard(WireGuardEndpoint),
}

/// WireGuard endpoint. Fields mirror wg-quick configuration; only a single peer is supported.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardEndpoint {
    pub server: String,
    #[serde(
        default = "default_wireguard_port",
        skip_serializing_if = "is_default_wireguard_port"
    )]
    pub port: u16,
    /// Local private key (Base64).
    pub private_key: String,
    /// Peer public key (Base64).
    pub peer_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<String>,
    /// In-tunnel IP address; at least one must be provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<std::net::Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<std::net::Ipv6Addr>,
    /// In-tunnel DNS servers; defaults to 1.1.1.1, or 2606:4700:4700::1111 when no IPv4 address is configured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<std::net::IpAddr>,
    /// Maximum in-tunnel MTU; also bounded by the upstream MTU when carried over another tunnel endpoint.
    #[serde(
        default = "default_wireguard_mtu",
        skip_serializing_if = "is_default_wireguard_mtu"
    )]
    pub mtu: u16,
    /// Keepalive interval in seconds; 0 disables keepalive.
    #[serde(
        default = "default_wireguard_keepalive",
        skip_serializing_if = "is_default_wireguard_keepalive"
    )]
    pub keepalive: u16,
    /// 3 reserved header bytes, such as WARP's `client_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<WireGuardReserved>,
}

/// Reserved bytes: 3 integers or their Base64 encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WireGuardReserved {
    Bytes([u8; 3]),
    Base64(String),
}

impl WireGuardReserved {
    fn bytes(&self) -> Option<[u8; 3]> {
        match self {
            WireGuardReserved::Bytes(bytes) => Some(*bytes),
            WireGuardReserved::Base64(text) => endpoint::wireguard::decode_reserved(text),
        }
    }
}

fn default_wireguard_port() -> u16 {
    51820
}

fn is_default_wireguard_port(value: &u16) -> bool {
    *value == default_wireguard_port()
}

fn default_wireguard_mtu() -> u16 {
    1420
}

fn is_default_wireguard_mtu(value: &u16) -> bool {
    *value == default_wireguard_mtu()
}

fn default_wireguard_keepalive() -> u16 {
    25
}

fn is_default_wireguard_keepalive(value: &u16) -> bool {
    *value == default_wireguard_keepalive()
}

/// WARP endpoint. Automatically registers a device on first use if credentials are omitted; manual credentials mirror usque `config.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarpEndpoint {
    /// QUIC or WireGuard endpoint address (`endpoint_v4` or `endpoint_v6`); defaults to the registration result when auto-registered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Defaults to 443 for MASQUE and 2408 for WireGuard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// HTTP/2 endpoint address; defaults to `162.159.198.2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_server: Option<String>,
    #[serde(default, skip_serializing_if = "is_default_warp_transport")]
    pub transport: WarpTransport,
    /// Maximum in-tunnel MTU; effective value does not exceed the QUIC datagram limit.
    #[serde(
        default = "default_warp_mtu",
        skip_serializing_if = "is_default_warp_mtu"
    )]
    pub mtu: u16,
    /// Manual credentials: registered P-256 private key, Base64-encoded SEC1 DER.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    /// Manual credentials: endpoint public key (PEM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_public_key: Option<String>,
    /// Manual credentials: in-tunnel IP addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<std::net::Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<std::net::Ipv6Addr>,
    /// Auto-registration: credential storage mode; persisted by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<WarpStorage>,
    /// Auto-registration: acceptance of Cloudflare Terms of Service; must be true.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_terms: bool,
    /// Auto-registration: WARP+ or similar license key; removing it unbinds the license.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

pub use config_model::WarpStorage;

impl WarpEndpoint {
    fn manual(&self) -> bool {
        self.private_key.is_some()
            || self.peer_public_key.is_some()
            || self.ipv4.is_some()
            || self.ipv6.is_some()
    }

    fn validate(&self, name: &str) -> Result<(), String> {
        if let Some(server) = &self.server
            && let Some(error) = server_error(name, server, self.port.unwrap_or(443))
        {
            return Err(error);
        }
        if self.manual() {
            if self.transport == WarpTransport::WireGuard {
                return Err(format!(
                    "Endpoint '{name}' cannot use WireGuard transport with manual credentials; use a WireGuard endpoint instead"
                ));
            }
            if self.server.is_none()
                || self.private_key.is_none()
                || self.peer_public_key.is_none()
                || self.ipv4.is_none()
            {
                return Err(format!(
                    "Endpoint '{name}' manual credentials must provide server, privateKey, peerPublicKey, and ipv4 together"
                ));
            }
            if self.storage.is_some() || self.accept_terms || self.license.is_some() {
                return Err(format!(
                    "Endpoint '{name}' cannot set storage, acceptTerms, or license when using manual credentials"
                ));
            }
        } else {
            if !self.accept_terms {
                return Err(format!(
                    "Endpoint '{name}' auto-registration requires accepting Cloudflare Terms of Service (acceptTerms)"
                ));
            }
            if self.license.as_deref().is_some_and(|license| {
                license.is_empty()
                    || license.len() > 64
                    || !license
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-')
            }) {
                return Err(format!("Endpoint '{name}' has an invalid license"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WarpTransport {
    /// Prefer HTTP/3, falling back to HTTP/2 when unavailable.
    #[default]
    Auto,
    H3,
    H2,
    /// Available with auto-registration only; not part of `auto` fallback.
    WireGuard,
}

fn default_warp_mtu() -> u16 {
    1280
}

fn is_default_warp_mtu(value: &u16) -> bool {
    *value == 1280
}

fn is_default_warp_transport(value: &WarpTransport) -> bool {
    *value == WarpTransport::default()
}

impl EndpointNode {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if let Some(error) = node_name_error(&self.name, "Endpoint") {
            return Err(error);
        }
        let dialer = self
            .dialer
            .as_deref()
            .filter(|name| !name.eq_ignore_ascii_case("DIRECT"));
        match &self.kind {
            EndpointKind::Interface { interface } => {
                if dialer.is_some() {
                    return Err(format!(
                        "Interface endpoint '{}' cannot specify a dialer",
                        self.name
                    ));
                }
                // Network service names may contain spaces, slashes, etc.; matches rule syntax (no `,`, `(`, `)`).
                if let Some(error) =
                    label_error(interface, &format!("Endpoint '{}' interface name", self.name))
                {
                    return Err(error);
                }
            }
            EndpointKind::Warp(warp) => {
                warp.validate(&self.name)?;
                if warp
                    .h2_server
                    .as_deref()
                    .is_some_and(|server| server_error(&self.name, server, 443).is_some())
                {
                    return Err(format!(
                        "Endpoint '{}' has an invalid HTTP/2 server address",
                        self.name
                    ));
                }
                if !(576..=1500).contains(&warp.mtu) {
                    return Err(format!(
                        "Endpoint '{}' MTU must be between 576 and 1500",
                        self.name
                    ));
                }
            }
            EndpointKind::WireGuard(wireguard) => {
                if let Some(error) = server_error(&self.name, &wireguard.server, wireguard.port) {
                    return Err(error);
                }
                if !(576..=1500).contains(&wireguard.mtu) {
                    return Err(format!(
                        "Endpoint '{}' MTU must be between 576 and 1500",
                        self.name
                    ));
                }
                if wireguard
                    .reserved
                    .as_ref()
                    .is_some_and(|reserved| reserved.bytes().is_none())
                {
                    return Err(format!(
                        "Endpoint '{}' reserved field must be 3 bytes",
                        self.name
                    ));
                }
            }
        }
        Ok(())
    }

    /// Interface name of a network-interface endpoint.
    pub(crate) fn interface(&self) -> Option<&str> {
        match &self.kind {
            EndpointKind::Interface { interface } => Some(interface),
            _ => None,
        }
    }

    pub(crate) fn outbound(
        &self,
        dialer: Option<Arc<dyn Outbound>>,
        tweak: &Tweak,
    ) -> Result<Arc<dyn Outbound>, String> {
        Ok(match &self.kind {
            EndpointKind::Interface { interface } => {
                Arc::new(Bound::new(Arc::new(Direct), interface.clone()))
            }
            EndpointKind::Warp(warp) => {
                use endpoint::warp::{Account, Storage};
                let account = match (&warp.private_key, &warp.peer_public_key, warp.ipv4) {
                    (Some(private_key), Some(peer_public_key), Some(ipv4)) => Account::Manual {
                        private_key,
                        peer_public_key,
                        ipv4,
                        ipv6: warp.ipv6,
                    },
                    _ => Account::Registered {
                        key: self.name.to_lowercase(),
                        storage: match warp.storage.unwrap_or_default() {
                            WarpStorage::Persistent => Storage::Persistent,
                            WarpStorage::Memory => Storage::Memory,
                        },
                        license: warp.license.clone(),
                    },
                };
                let config = endpoint::warp::Config::new(endpoint::warp::Settings {
                    server: warp.server.clone(),
                    port: warp.port,
                    h2_server: warp.h2_server.clone(),
                    transport: match warp.transport {
                        WarpTransport::Auto => endpoint::warp::Transport::Auto,
                        WarpTransport::H3 => endpoint::warp::Transport::H3,
                        WarpTransport::H2 => endpoint::warp::Transport::H2,
                        WarpTransport::WireGuard => endpoint::warp::Transport::WireGuard,
                    },
                    mtu: warp.mtu.into(),
                    account,
                    buffers: tweak.stack_buffers(),
                })
                .map_err(|error| format!("Endpoint '{}': {error}", self.name))?;
                Arc::new(endpoint::warp::Warp::new(config, dialer))
            }
            EndpointKind::WireGuard(wireguard) => {
                let config = endpoint::wireguard::Config::new(endpoint::wireguard::Settings {
                    server: wireguard.server.clone(),
                    port: wireguard.port,
                    private_key: &wireguard.private_key,
                    peer_public_key: &wireguard.peer_public_key,
                    pre_shared_key: wireguard.pre_shared_key.as_deref(),
                    ipv4: wireguard.ipv4,
                    ipv6: wireguard.ipv6,
                    dns: wireguard.dns.clone(),
                    mtu: wireguard.mtu.into(),
                    keepalive: wireguard.keepalive,
                    reserved: wireguard
                        .reserved
                        .as_ref()
                        .and_then(WireGuardReserved::bytes)
                        .unwrap_or_default(),
                    buffers: tweak.stack_buffers(),
                })
                .map_err(|error| format!("Endpoint '{}': {error}", self.name))?;
                Arc::new(endpoint::wireguard::WireGuard::new(config, dialer))
            }
        })
    }
}

impl serde::Serialize for EndpointNode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct Normalized<'a>(#[serde(with = "EndpointNode")] &'a EndpointNode);
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(Normalized(self)).map_err(serde::ser::Error::custom)?,
        );
        config_model::v1::convert::endpoint_encode(&mut value);
        let document: config_model::v1::EndpointNode =
            serde_json::from_value(serde_json::Value::Object(value))
                .map_err(serde::ser::Error::custom)?;
        document.serialize(serializer)
    }
}
impl<'de> serde::Deserialize<'de> for EndpointNode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let document = config_model::v1::EndpointNode::deserialize(deserializer)?;
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(document).map_err(serde::de::Error::custom)?,
        );
        config_model::v1::convert::endpoint_decode(&mut value);
        Self::deserialize(serde_json::Value::Object(value)).map_err(serde::de::Error::custom)
    }
}
