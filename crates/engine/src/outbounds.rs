//! Build outbounds for all proxies and endpoints from the `dialer` dependency graph.
mod client;

pub(crate) use client::build_proxy_outbound;

use crate::config::label_error;
use crate::{EndpointNode, ProxyNode, Tweak};
use outbound::{Bound, Direct, Outbound};
use std::collections::HashMap;
use std::sync::Arc;

/// Node in the upstream dependency graph referenced by name; indexed with proxies first, then endpoints.
#[derive(Clone, Copy)]
enum Node<'a> {
    Proxy(&'a ProxyNode),
    Endpoint(&'a EndpointNode),
}

impl Node<'_> {
    fn name(&self) -> &str {
        match self {
            Node::Proxy(proxy) => &proxy.name,
            Node::Endpoint(endpoint) => &endpoint.name,
        }
    }

    fn dialer(&self) -> Option<&str> {
        match self {
            Node::Proxy(proxy) => proxy.dialer.as_deref(),
            Node::Endpoint(endpoint) => endpoint.dialer.as_deref(),
        }
        .filter(|name| !name.eq_ignore_ascii_case("DIRECT"))
    }

    fn ech_dns(&self) -> Option<&str> {
        match self {
            Node::Proxy(proxy) => proxy
                .ech
                .as_ref()
                .and_then(config_model::ProxyEch::active_dns),
            Node::Endpoint(_) => None,
        }
    }

    fn dnssec(&self) -> Option<&config_model::ProxyDns> {
        match self {
            Node::Proxy(proxy) => proxy.dns.as_ref().filter(|dns| dns.dnssec),
            Node::Endpoint(_) => None,
        }
    }
}

struct Built {
    outbound: Arc<dyn Outbound>,
    depth: usize,
    /// Interface name of a network-interface endpoint.
    interface: Option<String>,
}

/// Preserves `notify_network_change` propagation across `outbound::Bound` and `outbound::tcp_tuning::Tuned`.
struct NotifiedOutbound {
    wrapped: Arc<dyn Outbound>,
    inner: Arc<dyn Outbound>,
    bound_interface: Option<String>,
    lowat: Option<u32>,
}

impl Outbound for NotifiedOutbound {
    fn selected_outbound(&self) -> Option<Arc<dyn Outbound>> {
        self.wrapped.selected_outbound()
    }

    fn selected_outbound_for(&self, host: &str) -> Option<Arc<dyn Outbound>> {
        self.wrapped.selected_outbound_for(host)
    }

    fn request_guard(&self) -> Option<outbound::bandwidth::RequestGuard> {
        self.wrapped.request_guard()
    }

    fn connect_tcp<'a>(
        &'a self,
        target: &'a outbound::Target,
        exit: outbound::Exit,
    ) -> outbound::Connecting<'a> {
        self.wrapped.connect_tcp(target, exit)
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a outbound::Target,
        exit: outbound::Exit,
    ) -> outbound::ConnectingWithInfo<'a, outbound::BoxStream> {
        self.wrapped.connect_tcp_with_info(target, exit)
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a outbound::Target,
        exit: outbound::Exit,
        initial_upload: &'a [u8],
    ) -> outbound::ConnectingWithInfo<'a, outbound::BoxStream> {
        self.wrapped
            .connect_tcp_with_initial(target, exit, initial_upload)
    }

    fn connect_udp_target<'a>(
        &'a self,
        target: &'a outbound::Target,
        exit: outbound::Exit,
    ) -> outbound::ConnectingWithInfo<'a, Box<dyn outbound::Datagrams>> {
        self.wrapped.connect_udp_target(target, exit)
    }

    fn udp_session<'a>(&'a self, exit: outbound::Exit) -> outbound::UdpConnecting<'a> {
        self.wrapped.udp_session(exit)
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: outbound::Exit,
    ) -> outbound::ConnectingWithInfo<'a, Box<dyn outbound::Datagrams>> {
        self.wrapped.udp_session_with_info(exit)
    }

    fn notify_network_change<'a>(
        &'a self,
        mut exit: outbound::Exit,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        if let Some(lowat) = self.lowat {
            exit.tcp_not_sent_lowat = Some(lowat);
        }
        if let Some(interface) = &self.bound_interface {
            let Some(index) = outbound::interface_index(interface) else {
                return Box::pin(async {});
            };
            exit.interface_index = Some(index);
        }
        self.inner.notify_network_change(exit)
    }
}

/// Build outbounds for all proxies and endpoints in the same index order as [`ProxyConfig::outbound_names`].
/// When the upstream is an interface endpoint, the node binds its own native sockets to that interface, matching direct interface binding.
pub(crate) fn build_outbounds(
    proxies: &[ProxyNode],
    endpoints: &[EndpointNode],
    tweak: &Tweak,
    dns_config: Option<&dns::Config>,
    default_family: crate::TargetFamily,
) -> Result<Vec<Arc<dyn Outbound>>, String> {
    let nodes: Vec<Node> = proxies
        .iter()
        .map(Node::Proxy)
        .chain(endpoints.iter().map(Node::Endpoint))
        .collect();
    let indices: HashMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.name().to_lowercase(), index))
        .collect();
    fn build(
        index: usize,
        nodes: &[Node],
        tweak: &Tweak,
        dns_config: Option<&dns::Config>,
        default_family: crate::TargetFamily,
        indices: &HashMap<String, usize>,
        visiting: &mut Vec<usize>,
        built: &mut [Option<Built>],
    ) -> Result<(), String> {
        if built[index].is_some() {
            return Ok(());
        }
        let node = nodes[index];
        if visiting.contains(&index) {
            let path = visiting
                .iter()
                .chain(std::iter::once(&index))
                .map(|&i| nodes[i].name())
                .collect::<Vec<_>>()
                .join(" → ");
            return Err(format!("Circular dialer reference: {path}"));
        }
        if visiting.len() >= 64 {
            return Err("Dialer nesting depth cannot exceed 64".into());
        }
        visiting.push(index);
        let upstream = match node.dialer() {
            None => None,
            Some(name) => {
                if let Some(error) = label_error(name, "dialer name") {
                    return Err(error);
                }
                let upstream = *indices
                    .get(&name.to_lowercase())
                    .ok_or_else(|| format!("Unknown dialer '{name}' for '{}'", node.name()))?;
                build(
                    upstream,
                    nodes,
                    tweak,
                    dns_config,
                    default_family,
                    indices,
                    visiting,
                    built,
                )?;
                built[upstream].as_ref()
            }
        };
        let depth = upstream.map_or(1, |upstream| upstream.depth + 1);
        if depth > 64 {
            return Err("Dialer nesting depth cannot exceed 64".into());
        }
        let bound = upstream.and_then(|upstream| upstream.interface.clone());
        let dialer = upstream
            .filter(|upstream| upstream.interface.is_none())
            .map(|upstream| upstream.outbound.clone());
        let ech_upstream = node.ech_dns();
        let dnssec = node.dnssec();
        let upstream_name = match dnssec {
            Some(policy) => {
                if let (Some(ordinary), Some(ech)) = (policy.upstream.as_deref(), ech_upstream)
                    && !ordinary.eq_ignore_ascii_case(ech)
                {
                    return Err(format!(
                        "Proxy '{}' must use the same DNS upstream for DNS and ECH",
                        node.name()
                    ));
                }
                Some(policy.upstream.as_deref().or(ech_upstream).ok_or_else(|| {
                    format!(
                        "Proxy '{}' requires an encrypted DNS upstream when DNSSEC is enabled",
                        node.name()
                    )
                })?)
            }
            None => ech_upstream,
        };
        let resolver = if let Some(name) = upstream_name {
            let config = dns_config
                .ok_or_else(|| format!("Proxy '{}' requires DNS configuration", node.name()))?;
            let backend = config
                .upstream
                .iter()
                .find(|backend| backend.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| {
                    format!(
                        "Proxy '{}' references unknown DNS upstream '{name}'",
                        node.name()
                    )
                })?;
            if !matches!(
                backend.kind,
                dns::Protocol::Doh | dns::Protocol::Dot | dns::Protocol::Doq
            ) {
                return Err(format!(
                    "Proxy '{}' requires an encrypted DNS upstream for node resolution",
                    node.name()
                ));
            }
            let dns_dialer: Arc<dyn Outbound> = if backend.outbound().eq_ignore_ascii_case("DIRECT")
            {
                let direct: Arc<dyn Outbound> = if default_family == crate::TargetFamily::Dual {
                    Arc::new(Direct)
                } else {
                    Arc::new(
                        outbound::Marked::with_exit(
                            Arc::new(Direct),
                            outbound::Exit {
                                target_family: Some(default_family),
                                ..outbound::Exit::default()
                            },
                        )
                        .map_err(|error| error.to_string())?,
                    )
                };
                outbound::tcp_tuning::Tuned::wrap(direct, tweak.tcp_not_sent_lowat())
            } else {
                let upstream =
                    *indices
                        .get(&backend.outbound().to_lowercase())
                        .ok_or_else(|| {
                            format!(
                                "Proxy '{}' DNS outbound must be DIRECT, a proxy, or an endpoint",
                                node.name()
                            )
                        })?;
                build(
                    upstream,
                    nodes,
                    tweak,
                    dns_config,
                    default_family,
                    indices,
                    visiting,
                    built,
                )?;
                built[upstream].as_ref().unwrap().outbound.clone()
            };
            Some(dns::NodeResolver::new(
                config,
                backend,
                dns_dialer,
                dnssec.is_some(),
            )?)
        } else {
            None
        };
        let (ech_dns, node_resolver) = if ech_upstream.is_some() {
            (resolver.map(dns::https::EchResolver::with_resolver), None)
        } else {
            (None, resolver)
        };
        let (outbound, interface) = match node {
            Node::Proxy(proxy) => (
                {
                    let mut proxy = proxy.clone();
                    proxy.target_family = Some(proxy.target_family.unwrap_or(default_family));
                    build_proxy_outbound(&proxy, dialer, tweak, ech_dns, node_resolver)?
                },
                None,
            ),
            Node::Endpoint(endpoint) => (
                crate::target_family::restrict(endpoint.outbound(dialer, tweak)?, default_family),
                endpoint.interface().map(str::to_owned),
            ),
        };
        let inner = outbound.clone();
        let lowat = tweak.tcp_not_sent_lowat();
        let wrapped = match bound.clone() {
            Some(interface) => Arc::new(Bound::new(outbound, interface)) as Arc<dyn Outbound>,
            None => outbound,
        };
        let wrapped = outbound::tcp_tuning::Tuned::wrap(wrapped, lowat);
        let outbound = if bound.is_some() || lowat.is_some() {
            Arc::new(NotifiedOutbound {
                wrapped,
                inner,
                bound_interface: bound,
                lowat,
            }) as Arc<dyn Outbound>
        } else {
            wrapped
        };
        visiting.pop();
        built[index] = Some(Built {
            outbound,
            depth,
            interface,
        });
        Ok(())
    }
    let mut built: Vec<Option<Built>> = (0..nodes.len()).map(|_| None).collect();
    for index in 0..nodes.len() {
        build(
            index,
            &nodes,
            tweak,
            dns_config,
            default_family,
            &indices,
            &mut Vec::new(),
            &mut built,
        )?;
    }
    Ok(built
        .into_iter()
        .map(|built| built.unwrap().outbound)
        .collect())
}
