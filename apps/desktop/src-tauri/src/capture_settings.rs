//! Local capture preferences and inbound selection; excluded from proxy configs and sync.
use engine::{InboundKind, ProxyConfig};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    Transparent,
    Vpn,
    Tun,
    SystemProxy,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Transparent => "transparent",
            Self::Vpn => "vpn",
            Self::Tun => "tun",
            Self::SystemProxy => "systemProxy",
        }
    }

    pub fn is_local(self) -> bool {
        matches!(self, Self::Tun | Self::SystemProxy)
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub mode: Option<Mode>,
    pub tun: Tun,
    pub system_proxy: SystemProxy,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Tun {
    pub inbound: Option<String>,
    pub configure_routes: bool,
    pub routes: Vec<engine::IpNet>,
    pub exclude: Vec<engine::IpNet>,
}

impl Default for Tun {
    fn default() -> Self {
        Self {
            inbound: None,
            configure_routes: true,
            routes: Vec::new(),
            exclude: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEndpoint {
    pub inbound: String,
    pub listen: SocketAddr,
    #[serde(default)]
    pub protocol: ProxyProtocol,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    #[default]
    Http,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SystemProxy {
    pub target: Option<ProxyEndpoint>,
    pub exclude: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Choices {
    pub tun: Vec<String>,
    pub system_proxy: Vec<ProxyEndpoint>,
}

pub fn choices(config: &ProxyConfig) -> Result<Choices, String> {
    let inbounds = config.inbound_definitions()?;
    let mut result = Choices {
        tun: Vec::new(),
        system_proxy: Vec::new(),
    };
    for inbound in inbounds.iter() {
        match inbound.kind {
            InboundKind::Tun => result.tun.push(inbound.name.clone()),
            InboundKind::Mixed if inbound.users.is_empty() => {
                result
                    .system_proxy
                    .extend(inbound.listen.iter().filter_map(|&listen| {
                        let ip = listen.ip();
                        let local = ip.is_loopback()
                            || ip.is_unspecified()
                            || outbound::interfaces::interface_for_ip(ip).is_some();
                        (listen.port() != 0 && local && !ip.is_multicast()).then(|| ProxyEndpoint {
                            inbound: inbound.name.clone(),
                            listen,
                            protocol: ProxyProtocol::Http,
                        })
                    }));
            }
            _ => {}
        }
    }
    Ok(result)
}

impl ProxyEndpoint {
    pub fn connect_address(&self) -> SocketAddr {
        let ip = match self.listen.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        SocketAddr::new(ip, self.listen.port())
    }
}

impl Choices {
    pub fn tun(&self, settings: &Tun) -> Option<&str> {
        self.tun
            .iter()
            .find(|name| Some(*name) == settings.inbound.as_ref())
            .or_else(|| self.tun.first())
            .map(String::as_str)
    }

    pub fn system_proxy(&self, settings: &SystemProxy) -> Option<&ProxyEndpoint> {
        self.system_proxy
            .iter()
            .find(|endpoint| Some(*endpoint) == settings.target.as_ref())
            .or_else(|| self.system_proxy.first())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_uses_the_first_eligible_endpoint_and_keeps_explicit_ports() {
        let config = serde_json::from_value(serde_json::json!({"inbounds":[{"name":"first","type":"mixed","listen":["0.0.0.0:1080","127.0.0.1:1081"]},{"name":"second","type":"mixed","listen":"127.0.0.1:1082"},{"name":"main","type":"tun","interfaceName":"cage0","bypass":{"type":"mark","mark":255}},{"name":"work","type":"tun","interfaceName":"cage1","bypass":{"type":"mark","mark":255}}]}))
        .unwrap();
        let choices = choices(&config).unwrap();
        let automatic = choices.system_proxy(&SystemProxy::default()).unwrap();
        assert_eq!(automatic.connect_address().to_string(), "127.0.0.1:1080");
        let settings = SystemProxy {
            target: Some(choices.system_proxy[1].clone()),
            ..Default::default()
        };
        assert_eq!(choices.system_proxy(&settings).unwrap().listen.port(), 1081);
        assert_eq!(choices.tun(&Tun::default()), Some("main"));
        assert_eq!(
            choices.tun(&Tun {
                inbound: Some("work".into()),
                configure_routes: false,
                ..Tun::default()
            }),
            Some("work")
        );
    }

    #[test]
    fn choices_respect_platform_inbounds_without_provider_cache() {
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["RULE-SET,remote/default,DIRECT"],"provider":{"sources":[{"id":"remote","name":"Remote","url":"https://example.com/rules.yaml","format":"clash-domain"}]},"inbounds":[{"name":"base","type":"mixed","listen":"127.0.0.1:1080"}],"platforms":{
                (std::env::consts::OS): {
                    "inbounds": [{"name":"platform","type":"mixed","listen":"127.0.0.1:1081"}]
                }
            }}))
        .unwrap();
        assert_eq!(config.missing_provider().as_deref(), Some("remote"));
        let choices = choices(&config).unwrap();
        assert_eq!(choices.system_proxy.len(), 1);
        assert_eq!(choices.system_proxy[0].inbound, "platform");
    }
}
