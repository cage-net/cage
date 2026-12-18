//! Control API settings. The runtime HTTP server listens on these addresses; when a built-in domain
//! is configured, DNS replies with a virtual address and connections to it are rewritten to the local control port.
use crate::ProxyConfig;
use outbound::{
    BoxStream, Connecting, ConnectingWithInfo, Datagrams, Error, Exit, Io, Outbound, Target,
    UdpConnecting,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerConfig {
    /// Listen address(es); the first address is also the rewrite target for the built-in domain. Validation reports a clear error if missing.
    #[serde(
        default,
        with = "crate::config::listen_addresses",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub listen: Vec<SocketAddr>,
    #[serde(default = "default_webui")]
    pub webui: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Management hostname forwarded by a same-host HTTPS reverse proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_host: Option<String>,
    /// Explicitly enabled LAN HTTP management address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_http: Option<SocketAddr>,
    #[serde(default = "default_address")]
    pub address: Ipv4Addr,
}

fn default_webui() -> bool {
    true
}

fn default_address() -> Ipv4Addr {
    Ipv4Addr::new(198, 19, 255, 254)
}

impl ControllerConfig {
    pub(crate) fn validate(&self, config: &ProxyConfig) -> Result<(), String> {
        if self.listen.is_empty() {
            return Err("Controller requires a listen address".into());
        }
        let mut seen = std::collections::HashSet::new();
        if self
            .listen
            .iter()
            .any(|address| address.port() == 0 || !seen.insert(*address))
        {
            return Err("Controller listen address is invalid or duplicated".into());
        }
        // The HTTP listener is intended only for loopback and same-host HTTPS reverse proxies.
        if self
            .listen
            .iter()
            .any(|address| !address.ip().is_loopback())
        {
            return Err("Controller listen address must be a loopback address".into());
        }
        if self.lan_http.is_some_and(|address| {
            address.port() == 0 || !matches!(address.ip(), IpAddr::V4(ip) if ip.is_private())
        }) {
            return Err("LAN HTTP management requires a private IPv4 address and port".into());
        }
        if self
            .https_host
            .as_deref()
            .is_some_and(|host| !valid_domain(host.trim_end_matches('.')))
        {
            return Err("Invalid HTTPS management hostname".into());
        }
        let Some(domain) = &self.domain else {
            return Ok(());
        };
        let domain = domain.trim_end_matches('.');
        if !valid_domain(domain) {
            return Err(format!("Invalid controller domain: {domain}"));
        }
        if domain.to_ascii_lowercase().ends_with(".local") {
            return Err("Controller domain cannot use the .local suffix".into());
        }
        let address = self.address;
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
        {
            return Err("Invalid controller address".into());
        }
        let ip = IpAddr::V4(address);
        let dns = config
            .dns
            .as_ref()
            .ok_or("Controller domain requires DNS to be enabled")?;
        let occupied = config
            .inbounds
            .iter()
            .flat_map(|inbound| &inbound.listen)
            .chain(dns.listen.iter().map(dns::Listener::address))
            .map(SocketAddr::ip)
            .chain(dns.upstream.iter().flat_map(|upstream| {
                upstream
                    .server
                    .as_deref()
                    .and_then(|server| server.parse().ok())
                    .into_iter()
                    .chain(upstream.bootstrap.iter().copied())
            }));
        if occupied.into_iter().any(|other| other == ip) {
            return Err("Controller address cannot match an inbound or DNS address".into());
        }
        if config.bypass_cidr.iter().any(|net| net.contains(&ip)) {
            return Err("Controller address cannot be inside bypassCidr".into());
        }
        Ok(())
    }
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Control target inside the engine; domain is lowercased with no trailing dot.
pub(crate) struct Route {
    pub domain: String,
    pub address: Ipv4Addr,
    pub target: SocketAddr,
}

impl Route {
    /// No rewrite is needed when no built-in domain is configured.
    pub fn new(config: &ControllerConfig) -> Option<Self> {
        Some(Self {
            domain: config
                .domain
                .as_deref()?
                .trim_end_matches('.')
                .to_ascii_lowercase(),
            address: config.address,
            target: *config.listen.first()?,
        })
    }

    pub fn matches(&self, host: &str) -> bool {
        match host.parse::<IpAddr>() {
            Ok(ip) => ip.to_canonical() == IpAddr::V4(self.address),
            Err(_) => host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&self.domain),
        }
    }
}

/// Inbounds without source info (network extensions, Windows redirect) only capture local connections.
pub(crate) fn is_local(source: Option<&flow::Endpoint>) -> bool {
    let Some(source) = source else {
        return true;
    };
    let Ok(ip) = source.host.parse::<IpAddr>() else {
        return false;
    };
    let ip = ip.to_canonical();
    // Only local host addresses can be bound.
    ip.is_loopback() || std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// When accessing the control target: rewrite TCP port 80 to the local control port, reject other ports immediately, and drop UDP.
pub(crate) struct Gateway {
    pub route: Arc<Route>,
    pub inner: Arc<dyn Outbound>,
}

impl Gateway {
    fn rewrite(&self, target: &Target, exit: Exit) -> Result<(Target, Exit), Error> {
        match self.route.target {
            control if target.port == 80 => Ok((
                Target {
                    host: control.ip().to_string(),
                    port: control.port(),
                },
                // Loopback connections must not be bound to a physical interface.
                Exit {
                    interface_index: None,
                    ..exit
                },
            )),
            _ => Err(Error::Connect(io::ErrorKind::ConnectionRefused.into())),
        }
    }
}

impl Outbound for Gateway {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            if !self.route.matches(&target.host) {
                return self.inner.connect_tcp(target, exit).await;
            }
            let (target, exit) = self.rewrite(target, exit)?;
            self.inner.connect_tcp(&target, exit).await
        })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            if !self.route.matches(&target.host) {
                return self.inner.connect_tcp_with_info(target, exit).await;
            }
            let (target, exit) = self.rewrite(target, exit)?;
            self.inner.connect_tcp_with_info(&target, exit).await
        })
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial_upload: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            if !self.route.matches(&target.host) {
                return self
                    .inner
                    .connect_tcp_with_initial(target, exit, initial_upload)
                    .await;
            }
            let (target, exit) = self.rewrite(target, exit)?;
            self.inner
                .connect_tcp_with_initial(&target, exit, initial_upload)
                .await
        })
    }

    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            if self.route.matches(&target.host) {
                return Err(Error::Unsupported);
            }
            self.inner.connect_udp_target(target, exit).await
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { self.udp_session_with_info(exit).await.map(|c| c.io) })
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let mut connected = self.inner.udp_session_with_info(exit).await?;
            connected.io = Box::new(Filtered {
                route: self.route.clone(),
                inner: connected.io,
            });
            Ok(connected)
        })
    }

    fn notify_network_change<'a>(
        &'a self,
        exit: Exit,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.inner.notify_network_change(exit)
    }
}

struct Filtered {
    route: Arc<Route>,
    inner: Box<dyn Datagrams>,
}

impl Datagrams for Filtered {
    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        self.inner.shutdown_send()
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        if self.route.matches(&target.host) {
            Box::pin(async { Ok(()) })
        } else {
            self.inner.send_to(target, payload)
        }
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        self.inner.recv_from()
    }
}

#[cfg(test)]
mod tests {
    use crate::{Engine, ProxyConfig, Route};
    use flow::{Endpoint, FlowDescriptor, NetworkContext, Transport};
    use outbound::{Exit, Target};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn config(controller: serde_json::Value) -> ProxyConfig {
        crate::fixtures::parse(serde_json::json!({"dns":{"hijack":["udp:53"],"upstreams":[{"name":"dns","type":"udp","server":"192.0.2.53"}]},"controller":controller,"rules":["MATCH,REJECT"]}))
        .unwrap()
    }

    fn flow(host: &str, source: Option<&str>) -> FlowDescriptor {
        FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 0,
            transport: Transport::Tcp,
            source: source.map(|host| Endpoint {
                host: host.into(),
                port: 50000,
            }),
            destination: Endpoint {
                host: host.into(),
                port: 80,
            },
            domain: None,
            domain_source: None,
            query_domain: None,
            tags: Default::default(),
            protocol: None,
            application: None,
            network: NetworkContext {
                interface: None,
                interface_type: None,
                service: None,
                is_bound: None,
            },
            inbound: None,
        }
    }

    #[tokio::test]
    async fn controller_target_precedes_rules_and_only_port_80_reaches_control_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = config(serde_json::json!({
            "listen": listener.local_addr().unwrap(), "domain": "Cage.Internal."
        }));
        let engine = Engine::new(&config).unwrap();
        for host in ["198.19.255.254", "::ffff:198.19.255.254", "cage.internal"] {
            assert_eq!(
                engine.decide_with_rule(&flow(host, Some("127.0.0.1"))),
                (Route::Direct, Some("CONTROLLER"))
            );
        }
        assert_eq!(
            engine.decide(&flow("198.19.255.254", Some("192.0.2.10"))),
            Route::Block
        );
        assert_eq!(engine.decide(&flow("198.19.255.253", None)), Route::Block);

        let direct = engine.direct();
        let target = |port| Target {
            host: "cage.internal".into(),
            port,
        };
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"ok").await.unwrap();
        });
        let mut stream = direct
            .connect_tcp(&target(80), Exit::bound(Some(65000)))
            .await
            .unwrap();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        server.await.unwrap();
        assert!(
            direct
                .connect_tcp(&target(443), Exit::default())
                .await
                .is_err()
        );
    }

    #[test]
    fn controller_requires_loopback_listener_and_dns_for_domain() {
        let listen = "127.0.0.1:9090";
        assert!(
            config(serde_json::json!({"listen": listen}))
                .validate()
                .is_ok()
        );
        assert!(
            config(serde_json::json!({"listen": listen, "domain": "cage.internal"}))
                .validate()
                .is_ok()
        );
        for controller in [
            serde_json::json!({"listen": []}),
            serde_json::json!({"listen": "0.0.0.0:9090"}),
            serde_json::json!({"listen": listen, "domain": "cage.local"}),
            serde_json::json!({"listen": listen, "domain": "cage"}),
            serde_json::json!({"listen": listen, "domain": "cage.internal", "address": "127.0.0.2"}),
            serde_json::json!({"listen": listen, "domain": "cage.internal", "address": "192.0.2.53"}),
        ] {
            assert!(
                config(controller.clone()).validate().is_err(),
                "{controller}"
            );
        }
        let mut without_dns =
            config(serde_json::json!({"listen": listen, "domain": "cage.internal"}));
        without_dns.dns = None;
        assert!(without_dns.validate().is_err());
        without_dns.controller.as_mut().unwrap().domain = None;
        assert!(without_dns.validate().is_ok());
    }
}
