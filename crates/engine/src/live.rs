//! Captures a config snapshot when a flow starts; existing sessions keep their original engine and outbounds, while STUN protection updates synchronously on config publish.
use crate::{Engine, ProxyConfig};
use std::sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone)]
pub struct EngineGeneration {
    pub revision: u64,
    pub engine: Arc<Engine>,
}

#[derive(Clone)]
pub struct LiveEngine(Arc<RwLock<LiveState>>);

/// A prepared listener change owns its reservations until committed or dropped.
pub type CommitInbounds = Box<dyn FnOnce() -> Result<(), String> + Send>;
type PrepareInbounds = dyn Fn(&ProxyConfig) -> Result<CommitInbounds, String> + Send + Sync;

struct LiveState {
    prepare_inbounds: Option<Arc<PrepareInbounds>>,
    listeners: Option<Arc<Vec<std::net::SocketAddr>>>,
    current: EngineGeneration,
    inbound_exit: outbound::Exit,
    /// Outbound sessions may outlive their config snapshot; weak references cover older generations still forwarding.
    stun_switches: Vec<Weak<AtomicBool>>,
}

impl LiveEngine {
    pub fn new(engine: Arc<Engine>, revision: u64) -> Self {
        engine.activate_network_settings();
        Self::prepare(engine, revision)
    }

    /// Hold a pending engine so listeners can bind to it. Shared settings are applied on publish.
    pub fn prepare(engine: Arc<Engine>, revision: u64) -> Self {
        Self(Arc::new(RwLock::new(LiveState {
            prepare_inbounds: None,
            listeners: None,
            stun_switches: vec![Arc::downgrade(&engine.block_stun)],
            current: EngineGeneration { revision, engine },
            inbound_exit: outbound::Exit::default(),
        })))
    }

    pub fn set_inbound_reload(&self, prepare: Arc<PrepareInbounds>) {
        self.0.write().unwrap().prepare_inbounds = Some(prepare);
    }

    pub fn set_listener_addresses(&self, addresses: Arc<Vec<std::net::SocketAddr>>) {
        self.0.write().unwrap().listeners = Some(addresses);
    }

    pub fn listener_addresses(&self) -> Option<Arc<Vec<std::net::SocketAddr>>> {
        self.0.read().unwrap().listeners.clone()
    }

    /// Called under the controller's apply lock, before committing any persisted state.
    pub fn prepare_reload(
        &self,
        current: &ProxyConfig,
        effective: &ProxyConfig,
    ) -> Result<Option<CommitInbounds>, String> {
        let current = current.effective()?;
        let restart =
            "Listen address or capture scope changes require turning off the proxy first.";
        if fixed_resources_changed(&current, effective) {
            return Err(restart.into());
        }
        if serde_json::to_value(&current.inbounds).map_err(|e| e.to_string())?
            == serde_json::to_value(&effective.inbounds).map_err(|e| e.to_string())?
        {
            return Ok(None);
        }
        let prepare = self
            .0
            .read()
            .unwrap()
            .prepare_inbounds
            .clone()
            .ok_or(restart)?;
        prepare(effective).map(Some)
    }

    pub fn snapshot(&self) -> EngineGeneration {
        self.0.read().unwrap().current.clone()
    }

    pub fn tcp_tuning_provider(&self) -> outbound::tcp_tuning::Provider {
        let live = self.clone();
        Arc::new(move || live.snapshot().engine.tweak().tcp_not_sent_lowat())
    }

    pub fn inbound_exit(&self) -> outbound::Exit {
        self.0.read().unwrap().inbound_exit
    }

    pub fn set_inbound_exit(&self, exit: outbound::Exit) {
        self.0.write().unwrap().inbound_exit = exit;
    }

    pub async fn notify_network_change(&self) {
        let (engine, exit) = {
            let state = self.0.read().unwrap();
            (state.current.engine.clone(), state.inbound_exit)
        };
        engine.notify_network_change_with_exit(exit).await;
    }

    pub fn publish(&self, engine: Arc<Engine>, revision: u64) {
        let mut state = self.0.write().unwrap();
        engine.activate_network_settings();
        let enabled = engine.block_stun.load(Ordering::Acquire);
        state.stun_switches.retain(|switch| {
            if let Some(switch) = switch.upgrade() {
                switch.store(enabled, Ordering::Release);
                true
            } else {
                false
            }
        });
        state.stun_switches.push(Arc::downgrade(&engine.block_stun));
        state.current = EngineGeneration { revision, engine };
    }

    pub fn start_dns_listeners(
        &self,
        exit: outbound::Exit,
    ) -> Result<Option<dns::Running>, String> {
        let live = self.clone();
        dns::Running::start_dynamic_with_tcp_tuning(
            self.snapshot().engine.dns(),
            Arc::new(move || live.snapshot().engine.dns()),
            exit,
            self.tcp_tuning_provider(),
        )
        .map_err(|e| format!("DNS listener failed: {e}"))
    }
}

/// These resources are owned by the runtime and cannot have their lifetime extended by old flow snapshots.
pub fn requires_restart(current: &ProxyConfig, next: &ProxyConfig) -> bool {
    let (Ok(current), Ok(next)) = (current.effective(), next.effective()) else {
        return true;
    };
    fixed_resources_changed(&current, &next)
        || serde_json::json!(current.inbounds) != serde_json::json!(next.inbounds)
}

fn fixed_resources_changed(current: &ProxyConfig, next: &ProxyConfig) -> bool {
    let resources = |config: &ProxyConfig| {
        let mut encrypted = config.dns.iter().flat_map(dns::Config::encrypted_listeners);
        let quic = (encrypted.any(|listener| listener.kind == dns::EncryptedProtocol::Doq)
            || config
                .ingress
                .iter()
                .any(|entry| entry.h3 && entry.routes.iter().any(|route| route.doh.is_some())))
        .then(|| {
            let transmit = config.tweak.quic_transmit();
            (transmit.segments, transmit.datagrams)
        });
        serde_json::json!({
            "dnsListen": config.dns.as_ref().map(|dns| &dns.listen).cloned().unwrap_or_default(),
            "dnsQuicTransmit": quic,
            "controllerAddress": config.controller.as_ref().filter(|c| c.domain.is_some()).map(|c| c.address),
            "sourceMacInterfaces": if cfg!(target_os = "linux") { &config.source_mac_interfaces[..] } else { &[] },
            "ingress": config.ingress,
            "certs": config.certs,
            "acme": config.acme,
        })
    };
    resources(current) != resources(next)
}

/// Linux writes Fake IP ranges into the capture destination subnets fixed at startup.
pub fn fake_ip_ranges_changed(current: &ProxyConfig, next: &ProxyConfig) -> bool {
    let (Ok(current), Ok(next)) = (current.effective(), next.effective()) else {
        return true;
    };
    let ranges = |config: &ProxyConfig| {
        config
            .dns
            .as_ref()
            .and_then(|dns| dns.fake_ip.as_ref())
            .filter(|fake| fake.enabled)
            .map(dns::FakeIpSettings::ranges)
    };
    ranges(&current) != ranges(&next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Route;
    use flow::{Endpoint, FlowDescriptor, NetworkContext, Transport};

    #[test]
    fn restart_checks_only_current_platform_resources() {
        let mut old: ProxyConfig =
            crate::fixtures::parse(serde_json::json!({"platforms":{}})).unwrap();
        let platform = std::env::consts::OS;
        old.platforms
            .insert(platform.into(), serde_json::json!({"inbounds":[]}));
        let mut next = old.clone();
        let foreign = if platform == "linux" {
            "windows"
        } else {
            "linux"
        };
        next.platforms.insert(foreign.into(), serde_json::json!({"inbounds":[{"name":"other","type":"mixed","listen":"127.0.0.1:1081"}]}));
        assert!(!requires_restart(&old, &next));
        next.platforms.insert(platform.into(), serde_json::json!({"inbounds":[{"name":"test","type":"mixed","listen":"127.0.0.1:1080"}]}));
        assert!(requires_restart(&old, &next));
    }

    #[test]
    fn restart_checks_merged_dns_resources() {
        let mut old: ProxyConfig = crate::fixtures::parse(serde_json::json!({"dns":{"listen":"127.0.0.1:5353","upstreams":[{"name":"common","type":"system"}]}})).unwrap();
        let platform = std::env::consts::OS;
        old.platforms.insert(
            platform.into(),
            serde_json::json!({"dns":{"timeoutMs":1000}}),
        );
        let mut next = old.clone();
        next.platforms.get_mut(platform).unwrap()["dns"]["timeoutMs"] = serde_json::json!(2000);
        assert!(!requires_restart(&old, &next));
        next.platforms.get_mut(platform).unwrap()["dns"]["listen"] = serde_json::json!([]);
        assert!(requires_restart(&old, &next));
    }

    #[test]
    fn old_flow_keeps_its_decision_after_publish() {
        let config =
            |rule: &str| crate::fixtures::parse(serde_json::json!({"rules": [rule]})).unwrap();
        let live = LiveEngine::new(Arc::new(Engine::new(&config("MATCH,DIRECT")).unwrap()), 1);
        let old = live.snapshot();
        live.publish(Arc::new(Engine::new(&config("MATCH,REJECT")).unwrap()), 2);
        let flow = FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 1,
            transport: Transport::Tcp,
            source: None,
            destination: Endpoint {
                host: "1.1.1.1".into(),
                port: 443,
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
        };
        assert!(matches!(old.engine.decide(&flow), Route::Direct));
        assert!(matches!(live.snapshot().engine.decide(&flow), Route::Block));
        assert_eq!(old.revision, 1);
        assert_eq!(live.snapshot().revision, 2);
    }
}
