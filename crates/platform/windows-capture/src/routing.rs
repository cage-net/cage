use crate::error;
use flow::{FlowDescriptor, Transport};
use std::{net::IpAddr, path::Path, sync::Arc};

pub fn load(path: &Path) -> Result<Arc<engine::Engine>, String> {
    let config: engine::ProxyConfig =
        serde_json::from_slice(&std::fs::read(path).map_err(error)?).map_err(error)?;
    let engine = Arc::new(engine::Engine::new_with_default_dns(
        &config,
        engine::DefaultDns::Transparent,
    )?);
    config.netfilter_process_rules()?;
    Ok(engine)
}

/// Evaluate routing; for flows without a domain, decide via DNS hints first and populate the domain if adopted.
pub fn decide<'a>(
    engine: &'a engine::Engine,
    flow: &mut FlowDescriptor,
) -> (engine::Route, Option<&'a str>) {
    if let Some((hinted, route, rule)) = engine.hinted(flow) {
        *flow = hinted;
        return (route, rule);
    }
    engine.decide_with_metadata(flow)
}
/// Outbound target host: pass the domain when proxying with a reliable domain so the proxy resolves it;
/// DNS-hinted domains may map to multiple hostnames or a CNAME target, so keep the original IP. Transparent UDP
/// always keeps the original IP so proxy re-resolution does not change the reply source. Direct always uses the IP.
pub fn target_host(flow: &FlowDescriptor, ip: IpAddr, proxy: bool) -> String {
    if flow.transport == Transport::Udp {
        return ip.to_canonical().to_string();
    }
    match flow.domain.as_deref() {
        Some(domain) if proxy && flow.domain_source != Some(flow::DomainSource::Dns) => {
            domain.to_owned()
        }
        _ => ip.to_canonical().to_string(),
    }
}
/// Returns `None` when rejected; an already-captured `PASS` cannot be handed back to the OS, so it falls back to `DIRECT`.
pub fn choose(
    engine: &engine::Engine,
    route: engine::Route,
) -> Result<Option<engine::Selected<'_>>, String> {
    match route {
        engine::Route::Proxy(_) => engine
            .select(route)
            .ok_or("Proxy outbound does not exist".into())
            .map(Some),
        _ => Ok(engine.select(route)),
    }
}

pub fn selected_outbound(selected: engine::Selected<'_>) -> session::SelectedOutbound<'_> {
    session::SelectedOutbound {
        name: selected.name,
        proxied: selected.proxied,
        quality: selected.quality,
        outbound: selected.outbound,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use flow::{Endpoint, NetworkContext};
    #[test]
    fn captured_pass_uses_the_direct_outbound() {
        let config = serde_json::from_value(serde_json::json!({"rules": ["MATCH,PASS"]})).unwrap();
        let engine = engine::Engine::new(&config).unwrap();
        let pass = choose(&engine, engine::Route::Pass).unwrap().unwrap();
        assert_eq!(pass.name, "DIRECT");
        assert!(!pass.proxied);
        assert!(choose(&engine, engine::Route::Block).unwrap().is_none());
    }

    #[test]
    fn hands_only_reliable_domains_to_the_proxy() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let with_source = |source| FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 1,
            transport: Transport::Udp,
            source: None,
            destination: Endpoint {
                host: ip.to_string(),
                port: 443,
            },
            domain: Some("example.com".into()),
            domain_source: Some(source),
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
        };
        let hinted = with_source(flow::DomainSource::Dns);
        let mut sni = with_source(flow::DomainSource::Sni);
        assert_eq!(target_host(&hinted, ip, true), "192.0.2.1");
        assert_eq!(target_host(&sni, ip, true), "192.0.2.1");
        assert_eq!(target_host(&sni, ip, false), "192.0.2.1");
        sni.transport = Transport::Tcp;
        assert_eq!(target_host(&sni, ip, true), "example.com");
    }
}
