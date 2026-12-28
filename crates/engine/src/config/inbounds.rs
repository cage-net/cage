//! Inbound configuration.
use super::proxies::{
    CongestionController, Network, default_ws_path, is_default_network, is_default_ws_path,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct InboundConfig {
    pub name: String,
    /// Listen address such as `127.0.0.1:1080`, or an array of addresses such as `["127.0.0.1:1080", "[::1]:1080"]`.
    #[serde(
        default,
        with = "listen_addresses",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub listen: Vec<std::net::SocketAddr>,
    #[serde(rename = "type")]
    pub kind: InboundKind,
    /// Outbound and return packet mark for Linux transparent inbounds; capture rules must exclude this mark.
    #[serde(
        default,
        rename = "bypassMark",
        skip_serializing_if = "Option::is_none"
    )]
    pub bypass_mark: Option<u32>,
    /// TUN device name, independent of the inbound name.
    #[serde(
        default,
        rename = "interfaceName",
        skip_serializing_if = "Option::is_none"
    )]
    pub interface_name: Option<String>,
    /// Underlying egress interface for Windows/macOS TUN.
    #[serde(
        default,
        rename = "bypassInterface",
        skip_serializing_if = "Option::is_none"
    )]
    pub bypass_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<InboundUser>,
    /// Native SOCKS5 UDP relay; enabled by default for plaintext inbounds and disabled for TLS inbounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    /// Mixed, SOCKS5, and HTTP inbounds only: reply to CONNECT before awaiting remote target confirmation on pipelined outbounds; defaults to false.
    #[serde(
        default,
        rename = "optimisticConnect",
        skip_serializing_if = "Option::is_none"
    )]
    pub optimistic_connect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTls>,
    #[serde(default, skip_serializing_if = "is_default_network")]
    pub network: Network,
    #[serde(
        default = "default_ws_path",
        rename = "wsPath",
        skip_serializing_if = "is_default_ws_path"
    )]
    pub ws_path: String,
    #[serde(
        default,
        rename = "grpcServiceName",
        skip_serializing_if = "Option::is_none"
    )]
    pub grpc_service_name: Option<String>,
    /// Preserve omission separately from an explicit CUBIC override.
    #[serde(
        default,
        rename = "congestionController",
        skip_serializing_if = "Option::is_none"
    )]
    pub congestion_controller: Option<CongestionController>,
    /// Cage Cable, Http, and Adaptive: `host:port` or HTTP(S) URL (e.g. `https://ip.guide`) to forward unauthenticated connections to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// Adaptive only: list of enabled compatible protocols; defaults to all base protocols when omitted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<AdaptiveProtocol>,
    /// Hysteria2 only: Salamander obfuscation password.
    #[serde(
        default,
        rename = "obfsPassword",
        skip_serializing_if = "Option::is_none"
    )]
    pub obfs_password: Option<String>,
    /// Hysteria2 only: static masquerade response for unauthenticated requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade: Option<InboundMasquerade>,
    /// Cage Cable only: allowed access modes (`"direct"`, `"cdn"`, or `["direct", "cdn"]`; defaults to `"direct"`).
    #[serde(
        default,
        skip_serializing_if = "config_model::CageCableServerAccess::is_default_direct"
    )]
    pub access: config_model::CageCableServerAccess,
    /// Cage Cable and Cage Wire: logical service identifier bound to the auth context (must match client `serviceId`).
    #[serde(default, rename = "serviceId", skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Timeout for unauthenticated Cage Wire connections; defaults to 5 seconds.
    #[serde(
        default,
        rename = "preauthTimeoutSecs",
        skip_serializing_if = "Option::is_none"
    )]
    pub preauth_timeout_secs: Option<std::num::NonZeroU32>,
    #[serde(default, rename = "allowUdp", skip_serializing_if = "Option::is_none")]
    pub allow_udp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ktls: Option<config_model::CageWireKtls>,
    #[serde(
        default,
        rename = "openTimeoutSecs",
        skip_serializing_if = "Option::is_none"
    )]
    pub open_timeout_secs: Option<std::num::NonZeroU32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse: Option<config_model::CageWireReuse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<config_model::CageWireTcp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<config_model::CageWireLimits>,
    /// Cage Cable only: gRPC route path (defaults to `/api.v1.SyncService/Stream`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Cage Cable / Wire only: authentication request header name (defaults to `authorization`).
    #[serde(
        default,
        rename = "authHeader",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_header: Option<String>,
    /// Cage Cable Direct only: response proof header name (defaults to `x-request-id`).
    #[serde(
        default,
        rename = "proofHeader",
        skip_serializing_if = "Option::is_none"
    )]
    pub proof_header: Option<String>,
    #[serde(
        default,
        rename = "allowInnerAesGcm",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_inner_aes_gcm: Option<bool>,
    #[serde(
        default,
        rename = "allowUdpMultiTarget",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_udp_multi_target: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "config_model::CageCableH2Config::is_default"
    )]
    pub h2: config_model::CageCableH2Config,
    #[serde(
        default = "config_model::cable_default_record_size_kib",
        rename = "recordSizeKiB",
        skip_serializing_if = "config_model::is_default_cable_record_size"
    )]
    pub record_size_kib: u32,
    /// Cage Cable only: custom `Alt-Svc` response header value.
    #[serde(default, rename = "altSvc", skip_serializing_if = "Option::is_none")]
    pub alt_svc: Option<String>,
    /// Cage Cable only: whether direct H3 may negotiate unreliable HTTP/3 datagrams for UDP relay (defaults to `true`).
    #[serde(
        default,
        rename = "h3Datagram",
        skip_serializing_if = "Option::is_none"
    )]
    pub h3_datagram: Option<bool>,
    /// Cage Cable and Http: maximum total connections on this inbound; defaults to 1024.
    #[serde(
        default,
        rename = "maxConnections",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_connections: Option<std::num::NonZeroUsize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundUser {
    #[serde(default, rename = "rateLimit", skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<config_model::NodeRateLimit>,
    /// Per-user concurrent traffic stream limit on this node; unlimited by default.
    #[serde(
        default,
        rename = "maxConnections",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_connections: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(
        default,
        rename = "previousPsk",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_psk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// VLESS only: `xtls-rprx-vision` requires this user's TCP requests to use Vision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateFiles {
    pub certificate: String,
    pub private_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<CertificateFiles>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme: Option<super::AcmeInbound>,
}

impl CertificateConfig {
    pub(super) fn validate(&self, label: &str) -> Result<(), String> {
        match (&self.file, &self.acme) {
            (Some(file), None)
                if !file.certificate.trim().is_empty() && !file.private_key.trim().is_empty() =>
            {
                Ok(())
            }
            (Some(_), None) => Err(format!(
                "'{label}' must configure both certificate chain and private key files"
            )),
            (None, Some(_)) => Ok(()),
            _ => Err(format!(
                "'{label}' must configure either file or acme, not both"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundTls {
    #[serde(flatten)]
    pub cert: CertificateConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<InboundEch>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(
        default,
        rename = "alpnBySni",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub alpn_by_sni: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default, rename = "zeroRtt")]
    pub zero_rtt: bool,
}

impl<'de> Deserialize<'de> for InboundTls {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Fields {
            file: Option<CertificateFiles>,
            acme: Option<super::AcmeInbound>,
            cert_ref: Option<String>,
            ech: Option<InboundEch>,
            #[serde(default)]
            alpn: Vec<String>,
            #[serde(default)]
            alpn_by_sni: std::collections::BTreeMap<String, Vec<String>>,
            #[serde(default)]
            zero_rtt: bool,
        }
        let fields = Fields::deserialize(deserializer)?;
        Ok(Self {
            cert: CertificateConfig {
                file: fields.file,
                acme: fields.acme,
            },
            cert_ref: fields.cert_ref,
            ech: fields.ech,
            alpn: fields.alpn,
            alpn_by_sni: fields.alpn_by_sni,
            zero_rtt: fields.zero_rtt,
        })
    }
}

impl InboundTls {
    /// Return active ECH configuration only when `tls.ech` is present and `enabled == true`.
    pub fn active_ech(&self) -> Option<&InboundEch> {
        self.ech.as_ref().filter(|ech| ech.enabled)
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InboundEch {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub public_certificate: String,
    pub public_private_key: String,
    pub keys: Vec<InboundEchKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InboundEchKey {
    /// File containing one serialized ECHConfig.
    pub config: String,
    /// File containing the corresponding raw X25519 private key.
    pub private_key: String,
    /// Retired keys may be accepted without advertising them to clients.
    pub retry: bool,
}

impl InboundConfig {
    pub fn cage_wire_server_config(&self) -> Result<cage_wire::server::Config, String> {
        use cage_wire::server::{Config, Limits};

        let service_id = self
            .service_id
            .clone()
            .ok_or_else(|| format!("Cage Wire inbound '{}' requires serviceId", self.name))?;
        let reuse = self.reuse.clone().unwrap_or_default();
        let limits = self.limits.clone().unwrap_or_default();
        let tcp = self.tcp.clone().unwrap_or_default();
        Ok(Config {
            service_id,
            path: self
                .path
                .clone()
                .unwrap_or_else(|| cage_wire::wire::DEFAULT_HANDSHAKE_PATH.into()),
            auth_header: self
                .auth_header
                .clone()
                .unwrap_or_else(|| cage_wire::wire::DEFAULT_AUTH_HEADER.into()),
            reuse: reuse.enabled,
            allow_udp: self.allow_udp.unwrap_or(true),
            allow_trailer: tcp.allow_flow_trailer,
            idle_ttl: reuse.idle_timeout_secs,
            max_age: reuse.max_carrier_age_secs,
            max_flows: reuse.max_flows_per_carrier,
            raw_threshold: tcp.raw_escalation_bytes,
            ktls_pipe_size: self.ktls.unwrap_or_default().pipe_size(),
            preauth_timeout: Duration::from_secs(
                self.preauth_timeout_secs.map_or(5, |n| u64::from(n.get())),
            ),
            open_timeout: Duration::from_secs(
                self.open_timeout_secs.map_or(10, |n| u64::from(n.get())),
            ),
            drain_grace: Duration::from_secs(reuse.drain_grace_secs),
            limits: Limits {
                carriers: limits.max_carriers,
                carriers_per_user: limits.max_carriers_per_user,
                preauth: limits.max_preauth,
                opening: limits.max_opening,
                opening_per_user: limits.max_opening_per_user,
                predial_bytes: limits.max_predial_buffered_bytes,
                idle: reuse.max_idle_total,
                idle_per_user: reuse.max_idle_per_user,
            },
        })
    }

    /// Select the protocol-specific sender policy when the operator omitted it.
    pub fn effective_congestion_controller(&self) -> CongestionController {
        self.congestion_controller
            .unwrap_or_else(|| match self.kind {
                InboundKind::CageCable => CongestionController::cage_cable_default(),
                InboundKind::Tuic | InboundKind::Http | InboundKind::Adaptive => {
                    CongestionController::quic_default()
                }
                InboundKind::Hysteria2 => CongestionController::BbrQuiche,
                _ => CongestionController::default(),
            })
    }

    /// Clone retaining a single listen address; each runtime listener holds one copy.
    pub fn at(&self, address: std::net::SocketAddr) -> Self {
        Self {
            listen: vec![address],
            ..self.clone()
        }
    }

    /// Listen address of a clone produced by [`Self::at`].
    pub fn address(&self) -> std::net::SocketAddr {
        self.listen[0]
    }

    /// Effective protocols enabled for an Adaptive inbound; defaults to all four base protocols when omitted.
    pub fn effective_adaptive_protocols(&self) -> Vec<AdaptiveProtocol> {
        if self.protocols.is_empty() {
            vec![
                AdaptiveProtocol::Vless,
                AdaptiveProtocol::Trojan,
                AdaptiveProtocol::Tuic,
                AdaptiveProtocol::Hysteria2,
            ]
        } else {
            self.protocols.clone()
        }
    }
}

/// `listen` accepts a single address or an array of addresses; serializes as a single string when only one is present.
pub(crate) mod listen_addresses {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::net::SocketAddr;

    pub fn serialize<S: Serializer>(
        value: &[SocketAddr],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            [single] => single.serialize(serializer),
            many => many.serialize(serializer),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<SocketAddr>, D::Error> {
        Ok(config_model::v1::Listen::deserialize(deserializer)?.into_vec())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdaptiveProtocol {
    Vless,
    Trojan,
    Tuic,
    Hysteria2,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InboundKind {
    AnyTls,
    Adaptive,
    Http,
    Hysteria2,
    Trojan,
    Mixed,
    Socks5,
    Transparent,
    Tun,
    Tuic,
    #[serde(rename = "cage-cable")]
    CageCable,
    #[serde(rename = "cage-wire")]
    CageWire,
    Vless,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundMasquerade {
    pub body: String,
    #[serde(default = "masquerade_status")]
    pub status: u16,
    #[serde(default = "masquerade_content_type", rename = "contentType")]
    pub content_type: String,
}
fn masquerade_status() -> u16 {
    200
}
fn masquerade_content_type() -> String {
    "text/html; charset=utf-8".into()
}

impl serde::Serialize for InboundConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct Normalized<'a>(#[serde(with = "InboundConfig")] &'a InboundConfig);
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(Normalized(self)).map_err(serde::ser::Error::custom)?,
        );
        crate::config::document::inbound_encode(&mut value);
        let document: config_model::v1::InboundConfig =
            serde_json::from_value(serde_json::Value::Object(value))
                .map_err(serde::ser::Error::custom)?;
        document.serialize(serializer)
    }
}
impl<'de> serde::Deserialize<'de> for InboundConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let document = config_model::v1::InboundConfig::deserialize(deserializer)?;
        let mut value = config_model::v1::convert::object(
            serde_json::to_value(document).map_err(serde::de::Error::custom)?,
        );
        crate::config::document::inbound_decode(&mut value);
        Self::deserialize(serde_json::Value::Object(value)).map_err(serde::de::Error::custom)
    }
}
