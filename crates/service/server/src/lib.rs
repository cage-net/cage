//! Inbound assembly and execution: explicit proxy, remote protocol, Linux transparent, and TUN inbounds share engine, rule, and session management.
use engine::{BackendKind, Engine, InboundConfig, InboundKind, LiveEngine, ProxyConfig, Route};
use flow::{
    DomainSource, Endpoint, FlowDescriptor, InboundContext, InboundProtocol, NetworkContext,
    Transport,
};
#[cfg(test)]
use inbound::relay_response as relay_http_response;
use inbound::{Completion, Kind, Outcome, Request};
use outbound::{Datagrams, Exit, Target};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(any(test, target_os = "linux"))]
use tokio::net::UdpSocket;
use tokio::net::{TcpListener, TcpStream};

use connection::{ConnectionLog, Side, Tagged};
#[cfg(test)]
use handler::handle;
use handler::{handle_inner, handle_request};
use std::sync::atomic::{AtomicBool, Ordering};

mod adaptive;
#[cfg(feature = "agent")]
pub mod agent;
mod certificates;
mod connection;
mod dns_server;
mod flow_admission;
mod handler;
mod ingress;
mod node_telemetry;
pub mod protocol_listener;
#[cfg(test)]
mod protocol_tests;
mod reload;
#[cfg(target_os = "linux")]
mod splice;
#[cfg(test)]
mod tests;
#[cfg(target_os = "linux")]
mod transparent;
#[cfg(all(
    any(target_os = "linux", target_os = "windows", target_os = "macos"),
    feature = "tun"
))]
pub mod tun;

/// Notification channel signaled when startup completes.
pub type Ready = std::sync::mpsc::SyncSender<()>;

pub const EBPF_SUPPORTED: bool = cfg!(all(target_os = "linux", feature = "ebpf"));
pub const TUN_SUPPORTED: bool = cfg!(feature = "tun");
pub const AGENT_SUPPORTED: bool = cfg!(feature = "agent");

pub fn build_features() -> Vec<&'static str> {
    let mut features = engine::build_features();
    if AGENT_SUPPORTED {
        features.push("agent");
    }
    if TUN_SUPPORTED {
        features.push("tun");
    }
    if EBPF_SUPPORTED {
        features.push("ebpf");
    }
    features.sort_unstable();
    features.dedup();
    features
}

#[derive(Default)]
pub struct InboundOptions {
    /// Pre-bound default listener from port selection so the port is not lost during startup.
    pub listener: Option<(SocketAddr, std::net::TcpListener)>,
    /// Outbound exit override so shared ingress and DNS bypass system routes once configured.
    pub exit: Option<Exit>,
}

enum Listener {
    Mixed(TcpListener),
    Protocol(Box<dyn inbound::Listener>),
    #[cfg(target_os = "linux")]
    Transparent(transparent::Listener),
}

/// Capture and inbounds share the engine and stop signal; readiness is reported only once both are ready, and setting stop shuts both down.
pub async fn serve_with_capture(
    config: ProxyConfig,
    live: LiveEngine,
    stop: Arc<std::sync::atomic::AtomicBool>,
    mut ready: Option<Ready>,
    backend: impl FnOnce(Ready) -> Result<(), String> + Send + 'static,
) -> Result<(), String> {
    let (started, startup) = std::sync::mpsc::sync_channel(2);
    let mut workers = tokio::task::JoinSet::new();
    let inbound_stop = stop.clone();
    let inbound_ready = started.clone();
    workers.spawn(async move {
        serve_inner(
            config,
            None,
            Some(live),
            inbound_stop,
            Some(inbound_ready),
            true,
            None,
        )
        .await
    });
    workers.spawn_blocking(move || backend(started));
    let mut started_count = 0;
    let result = loop {
        tokio::select! {
            _ = wait_stop(&stop) => break Ok(()),
            result = workers.join_next() => {
                break match result {
                    Some(Ok(Err(error))) => Err(error),
                    Some(Err(error)) => Err(format!("Proxy worker thread panicked: {error}")),
                    _ if stop.load(std::sync::atomic::Ordering::Acquire) => Ok(()),
                    _ => Err("Proxy worker terminated unexpectedly".into()),
                };
            },
            _ = tokio::time::sleep(Duration::from_millis(10)), if started_count < 2 => {
                started_count += startup.try_iter().count();
                if started_count == 2 {
                    tracing::info!("Transparent capture and configured inbounds are ready");
                    if let Some(ready) = ready.take() {
                        if let Err(error) = ready.send(()) {
                            break Err(error.to_string());
                        }
                    }
                }
            },
        }
    };
    stop.store(true, std::sync::atomic::Ordering::Release);
    tracing::debug!("Stopping capture and configured inbounds");
    let mut result = result;
    while let Some(worker) = workers.join_next().await {
        let failure = match worker {
            Ok(Err(error)) => Some(error),
            Err(error) => Some(format!("Proxy worker thread panicked: {error}")),
            _ => None,
        };
        if result.is_ok() {
            if let Some(error) = failure {
                result = Err(error);
            }
        }
    }
    tracing::info!("Capture and configured inbounds stopped");
    result
}

/// Starts all configured inbounds; `capture` sets the built-in Linux capture scope. Setting `stop` shuts down all inbounds and cleans up capture.
pub async fn serve(
    config: ProxyConfig,
    capture: Option<&serde_json::Value>,
    live: Option<LiveEngine>,
    stop: Arc<AtomicBool>,
    ready: Option<Ready>,
) -> Result<(), String> {
    serve_inner(
        config,
        capture,
        live,
        stop,
        ready,
        false,
        None,
    )
    .await
}

pub async fn serve_managed(
    config: ProxyConfig,
    live: LiveEngine,
    stop: Arc<AtomicBool>,
    ready: Ready,
    options: InboundOptions,
) -> Result<(), String> {
    serve_inner(config, None, Some(live), stop, Some(ready), false, Some(options)).await
}

async fn serve_inner(
    config: ProxyConfig,
    capture: Option<&serde_json::Value>,
    live: Option<LiveEngine>,
    stop: Arc<AtomicBool>,
    ready: Option<Ready>,
    capture_owns_services: bool,
    options: Option<InboundOptions>,
) -> Result<(), String> {
    // Managed desktop capture pins an OS proxy address or creates a synthetic inbound.
    let reloadable = live.is_some() && ready.is_some() && options.is_none();
    let mut options = options.unwrap_or_default();
    let mut config = config.effective()?.into_owned();
    certificates::apply_service_ids(&config.certs, &mut config.inbounds);
    if !capture_owns_services {
        let backend = if capture.is_some() {
            BackendKind::Linux
        } else {
            BackendKind::Listeners
        };
        config.application_filter.validate_backend(backend)?;
        if let Some(warning) = config.application_filter.backend_warning(backend) {
            tracing::warn!("{warning}");
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    if capture.is_some() {
        return Err("Linux eBPF capture requires building with --features ebpf".into());
    }
    #[cfg(all(target_os = "linux", not(feature = "ebpf")))]
    if !config.source_mac_interfaces.is_empty() {
        return Err("Linux source MAC capture requires building with --features ebpf".into());
    }
    let default_dns = if capture.is_some() {
        engine::DefaultDns::Transparent
    } else {
        engine::DefaultDns::None
    };
    let engine = match &live {
        Some(live) => live.snapshot().engine,
        None => Arc::new(Engine::from_effective_config_with_default_dns(&config, default_dns)?),
    };
    for warning in config.bypass_warnings() {
        tracing::warn!("{warning}");
    }
    let dns_exit = options.exit.map_or_else(|| config.dns_exit(), Ok)?;
    let standalone = live.is_none();
    let live = live.unwrap_or_else(|| LiveEngine::prepare(engine.clone(), 0));
    live.set_inbound_exit(options.exit.unwrap_or_default());
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let linux_config = capture
        .map(|value| {
            let settings: linux_capture::Config = serde_json::from_value(value.clone())
                .map_err(|error| format!("Invalid capture scope format: {error}"))?;
            if let Some(dns) = &config.dns {
                dns.validate_system_capture(
                    settings.local,
                    unsafe { libc::geteuid() },
                    &settings.bypass_uids,
                )?;
            }
            let inbound = config
                .inbounds
                .iter()
                .find(|inbound| inbound.name == settings.inbound)
                .ok_or_else(|| format!("Transparent inbound '{}' does not exist", settings.inbound))?;
            let mark = inbound.bypass_mark.ok_or("Built-in capture requires bypassMark")?;
            if inbound.kind != InboundKind::Transparent {
                return Err("Linux capture entry must be a transparent inbound".into());
            }
            if config.inbounds.iter().any(|inbound| {
                inbound.kind == InboundKind::Transparent && inbound.bypass_mark != Some(mark)
            }) {
                return Err("Built-in capture requires all transparent inbounds to share the same bypassMark".into());
            }
            let mut resolved = settings.resolve(&inbound.listen, mark)?;
            resolved.bypass_cidr = engine.bypass_cidr().to_vec();
            resolved.bypass_ports = engine.bypass_ports().to_vec();
            resolved.application_filter = config.application_filter.clone();
            // Controller address and Fake IP range must fall within the capture scope, otherwise traffic to them bypasses rewriting.
            let destinations = &mut resolved.settings.destinations;
            if let Some(address) = engine.controller_address() {
                let address = std::net::IpAddr::V4(address);
                if !destinations.iter().any(|net| net.contains(&address)) {
                    destinations.push(engine::IpNet::from(address));
                }
            }
            for range in engine.fake_ip_ranges() {
                if !destinations.iter().any(|net| net.contains(range)) {
                    destinations.push(*range);
                }
            }
            resolved.validate()?;
            Ok::<_, String>(resolved)
        })
        .transpose()?;
    if !capture_owns_services
        && config.inbounds.is_empty()
        && config.ingress.is_empty()
        && engine
            .dns()
            .is_none_or(|dns| dns.config().listen.is_empty())
    {
        return Err("Configure at least one inbound".into());
    }
    #[allow(unused_mut)]
    let mut certificate_resolvers = certificates::load_files(&config, &HashMap::new())?;
    #[cfg(feature = "acme")]
    let acme_setup = build_acme_manager(&config)?;
    #[cfg(feature = "acme")]
    if let Some((_, resolvers)) = &acme_setup {
        certificate_resolvers.extend(resolvers.clone());
    }
    #[cfg(feature = "acme")]
    let (acme_pending, mut acme_handle) = match acme_setup {
        // Foreground serve completes initial ACME issuance before listening when uncached so handshakes work immediately.
        Some((manager, _)) if ready.is_none() => (None, Some(manager.start(true).await?)),
        Some((manager, _)) => (Some(manager), None),
        None => (None, None),
    };
    // Start accepting only after all listeners bind, avoiding partially open ports if startup later fails.
    let mut listeners = Vec::new();
    let mut ingress_targets: HashMap<String, Arc<ingress::InboundTarget>> = HashMap::new();
    let mut ingress_acceptors: Vec<(
        InboundConfig,
        tokio::sync::mpsc::Receiver<inbound::Accepted>,
    )> = Vec::new();
    let mut ingress_listeners = Vec::new();
    let mut wire_handlers = Vec::new();
    let referenced_by_ingress: std::collections::HashSet<String> = config
        .ingress
        .iter()
        .flat_map(|entry| entry.routes.iter())
        .filter_map(|route| route.inbound.as_deref())
        .map(str::to_lowercase)
        .collect();
    let flows = Arc::new(flow_admission::FlowAdmission::for_config(&config));
    let transmit = config.tweak.quic_transmit();
    #[cfg(all(
        any(target_os = "linux", target_os = "windows", target_os = "macos"),
        feature = "tun"
    ))]
    let mut tunnels = Vec::new();
    for inbound in &config.inbounds {
        if reloadable && reload::supported(inbound, &referenced_by_ingress) {
            continue;
        }
        let cable_admission = protocol_listener::cable_admission(inbound);
        let wire = if inbound.kind == InboundKind::CageWire {
            Some(Arc::new(protocol_listener::wire_handler(
                inbound,
                protocol_listener::build_static_user_registry(inbound)?,
                Some(flows.clone()),
            )?))
        } else {
            None
        };
        if let Some(handler) = &wire {
            wire_handlers.push(handler.clone());
        }
        if referenced_by_ingress.contains(&inbound.name.to_lowercase()) {
            let registry = protocol_listener::build_static_user_registry(inbound)?;
            let (tx, rx) = tokio::sync::mpsc::channel::<inbound::Accepted>(128);
            let target = Arc::new(ingress::InboundTarget::build_with_wire(
                inbound,
                registry,
                tx,
                cable_admission.clone(),
                wire.clone(),
            )?);
            ingress_targets.insert(inbound.name.to_lowercase(), target);
            ingress_acceptors.push((inbound.clone(), rx));
        }
        if inbound.kind == InboundKind::Tun {
            #[cfg(all(
                any(target_os = "linux", target_os = "windows", target_os = "macos"),
                feature = "tun"
            ))]
            {
                tunnels.push(
                    tun::Listener::bind(inbound)
                        .map_err(|error| format!("Failed to create inbound '{}': {error}", inbound.name))?,
                );
                continue;
            }
            #[cfg(not(all(
                any(target_os = "linux", target_os = "windows", target_os = "macos"),
                feature = "tun"
            )))]
            return Err("TUN inbound requires building with --features packet on Linux, Windows, or macOS".into());
        }
        let certificate = certificates::for_inbound(&certificate_resolvers, inbound).cloned();
        for address in inbound.listen.clone() {
            let inbound = inbound.at(address);
            let listener = match inbound.kind {
                InboundKind::Tun => unreachable!("TUN is created separately"),
                InboundKind::Adaptive
                | InboundKind::Http
                | InboundKind::Hysteria2
                | InboundKind::Socks5
                | InboundKind::Tuic
                | InboundKind::CageCable
                | InboundKind::CageWire
                | InboundKind::Vless
                | InboundKind::Trojan
                | InboundKind::AnyTls => Listener::Protocol(
                    protocol_listener::bind_with_wire(
                        &inbound,
                        transmit,
                        certificate.clone(),
                        cable_admission.clone(),
                        wire.clone(),
                    )
                    .await?,
                ),
                InboundKind::Mixed => {
                    let bound = if options
                        .listener
                        .as_ref()
                        .is_some_and(|(selected, _)| *selected == address)
                    {
                        let (_, listener) = options.listener.take().unwrap();
                        TcpListener::from_std(listener)
                    } else {
                        TcpListener::bind(address).await
                    };
                    Listener::Mixed(bound.map_err(|error| {
                        format!("Failed to bind {address}: inbound '{}': {error}", inbound.name)
                    })?)
                }
                #[cfg(target_os = "linux")]
                InboundKind::Transparent => {
                    Listener::Transparent(transparent::Listener::bind(&inbound).map_err(
                        |error| format!("Failed to bind {address}: inbound '{}': {error}", inbound.name),
                    )?)
                }
                #[cfg(not(target_os = "linux"))]
                InboundKind::Transparent => return Err("Transparent inbound is only supported on Linux".into()),
            };
            listeners.push((inbound, listener));
        }
    }
    for entry in &config.ingress {
        let certificate = certificates::for_ingress(&certificate_resolvers, entry).cloned();
        let bound = ingress::Listener::bind_all(
            entry,
            &config.inbounds,
            &ingress_targets,
            certificate,
            transmit,
            (&live, dns_exit),
        )
        .await?;
        ingress_listeners.extend(bound);
    }
    let dns_listeners = dns_server::Listeners::bind(
        config.dns.as_ref(),
        !capture_owns_services,
        &certificate_resolvers,
        transmit,
        &live,
        dns_exit,
    )
    .await?;
    let addresses: Arc<Vec<SocketAddr>> = Arc::new(
        listeners
            .iter()
            .filter(|(inbound, _)| {
                !matches!(inbound.kind, InboundKind::Tuic | InboundKind::Hysteria2)
            })
            .map(|(inbound, _)| inbound.address())
            .chain(ingress_listeners.iter().map(|l| l.address))
            .collect(),
    );
    let _management = if ready.is_none() {
        Some(
            session::management::RuntimeServer::start(
                session::SessionManager::global().clone(),
                "Cage CLI",
            )
            .map_err(|error| format!("Failed to start connection management server: {error}"))?,
        )
    } else {
        None
    };
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let source_mac = if config.source_mac_interfaces.is_empty() {
        None
    } else {
        Some(Arc::new(linux_capture::SourceMacCapture::attach(
            &config.source_mac_interfaces,
        )?))
    };
    if standalone {
        engine.activate_network_settings();
    }
    let mut tasks = tokio::task::JoinSet::new();
    #[cfg(all(
        any(target_os = "linux", target_os = "windows", target_os = "macos"),
        feature = "tun"
    ))]
    for tunnel in tunnels {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let tunnel = tunnel.with_source_mac_capture(source_mac.clone());
        tasks.spawn(tunnel.serve_live(live.clone()));
    }
    #[cfg(target_os = "linux")]
    let transparent_context = Arc::new(transparent::Context {
        #[cfg(feature = "ebpf")]
        source_mac,
        ..transparent::Context::default()
    });
    let mut dynamic = if reloadable {
        Some(reload::start(
            &config, live.clone(), referenced_by_ingress, addresses.clone(),
            flows.clone(), certificate_resolvers,
        ).await?)
    } else {
        None
    };
    for (inbound, listener) in listeners {
        tracing::info!(inbound = %inbound.name, address = %inbound.address(), "Inbound listener started");
        let live = live.clone();
        let addresses = addresses.clone();
        #[allow(
            clippy::infallible_destructuring_match,
            reason = "Transparent inbound only exists on Linux; other platforms have a single branch"
        )]
        let listener = match listener {
            Listener::Mixed(listener) => listener,
            Listener::Protocol(listener) => {
                tasks.spawn(serve_protocol(
                    listener,
                    inbound,
                    live,
                    addresses,
                    None,
                    flows.clone(),
                ));
                continue;
            }
            #[cfg(target_os = "linux")]
            Listener::Transparent(listener) => {
                let udp_inbound = inbound.clone();
                let udp_engine = live.clone();
                let context = transparent_context.clone();
                tasks.spawn(transparent::udp(
                    listener.udp,
                    udp_inbound,
                    udp_engine,
                    context.clone(),
                ));
                tasks.spawn(async move {
                    const MAX_TRANSPARENT_SESSIONS: usize = 4096;
                    let mut sessions = tokio::task::JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = sessions.join_next(), if !sessions.is_empty() => {}
                            accepted = outbound::tcp_tuning::scope(live.tcp_tuning_provider(), transparent::accept(&listener.tcp)), if sessions.len() < MAX_TRANSPARENT_SESSIONS => {
                                let (client, peer) = accepted?;
                                let inbound = inbound.clone();
                                let engine = live.snapshot().engine;
                                let context = context.clone();
                                sessions.spawn(async move {
                                    transparent::tcp(client, peer, &inbound, &engine, &context).await;
                                });
                            }
                        }
                    }
                    #[allow(unreachable_code)]
                    Ok::<(), io::Error>(())
                });
                continue;
            }
        };
        tasks.spawn(serve_mixed(listener, inbound, live, addresses, None));
    }
    for (inbound, received) in ingress_acceptors {
        tasks.spawn(serve_accepted_channel(
            received,
            inbound,
            live.clone(),
            addresses.clone(),
            None,
            flows.clone(),
        ));
    }
    for listener in ingress_listeners {
        tracing::info!(ingress = %listener.name, address = %listener.address, "Ingress listener started");
        tasks.spawn(listener.serve());
    }
    if let Some(listeners) = dns_listeners {
        tracing::info!("DNS listener started");
        tasks.spawn(listeners.serve(live.clone(), dns_exit));
    }
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let mut guard = linux_config
        .as_ref()
        .map(linux_capture::Guard::start)
        .transpose()?;
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if let Some(guard) = &mut guard {
        transparent_context
            .metadata
            .set(guard.metadata())
            .map_err(|_| "Connection metadata lookup is already initialized")?;
        guard.activate()?;
        tracing::info!("Linux eBPF capture enabled");
    }
    #[cfg(feature = "acme")]
    if let Some(manager) = acme_pending {
        acme_handle = Some(manager.start(false).await?);
    }
    if let Some(ready) = ready {
        ready.send(()).map_err(|e| e.to_string())?;
    }
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let scope = |engine: &Engine| linux_capture::Scope {
        application_filter: engine.application_filter().clone(),
        bypass_cidr: engine.bypass_cidr().to_vec(),
        bypass_ports: engine.bypass_ports().to_vec(),
    };
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let (mut revision, mut applied) = {
        let generation = live.snapshot();
        (generation.revision, Some(scope(&generation.engine)))
    };
    let result = tokio::select! {
        _ = wait_stop(&stop) => Ok(()),
        result = tasks.join_next(), if !tasks.is_empty() => Err(format!("Inbound listener terminated: {result:?}")),
        result = async { dynamic.as_mut().unwrap().run().await }, if dynamic.is_some() => {
            result.map_err(|error| format!("Inbound listener terminated: {error}"))
        }
        result = async {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                #[cfg(all(target_os = "linux", feature = "ebpf"))]
                if let Some(guard) = &mut guard {
                    if guard.exited()? { return Err("Linux capture helper exited".into()); }
                    let generation = live.snapshot();
                    if generation.revision != revision {
                        revision = generation.revision;
                        let next = scope(&generation.engine);
                        if applied.as_ref() != Some(&next) {
                            // Keep the previous capture scope on failure and retry on the next generation.
                            applied = match guard.update(&next) {
                                Ok(()) => Some(next),
                                Err(error) => {
                                    tracing::error!(%error, "Failed to update Linux capture scope");
                                    None
                                }
                            };
                        }
                    }
                }
            }
        } => result,
    };
    if let Some(service) = dynamic {
        service.shutdown().await;
    }
    if result.is_ok() {
        drain_wire_handlers(wire_handlers).await;
    }
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if let Some(guard) = &mut guard {
        guard.stop()?;
    }
    #[cfg(feature = "acme")]
    if let Some(handle) = acme_handle {
        handle.shutdown().await;
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    result
}

#[cfg(feature = "acme")]
fn build_acme_manager(
    config: &ProxyConfig,
) -> Result<Option<(acme::Manager, certificates::Resolvers)>, String> {
    let mut orders = Vec::new();
    let mut dns = None;
    let global_acme = config.acme.as_ref();
    for (id, source) in config.server_certificates() {
        let Some(order) = &source.acme else { continue };
        let eff = engine::resolve_inbound_acme(&id, order, global_acme)?;
        let hosts = eff
            .hosts
            .iter()
            .map(|h| acme::HostId::parse(h))
            .collect::<Result<Vec<_>, _>>()?;
        let challenge = match eff.challenge {
            engine::EffectiveChallenge::Http01(http) => acme::ChallengeSpec::Http01 {
                listen: http.listen,
                mode: match http.mode {
                    engine::Http01Mode::OnDemand => acme::Http01Mode::OnDemand,
                    engine::Http01Mode::Persistent => acme::Http01Mode::Persistent,
                },
                redirect_to_https: http.redirect_to_https,
                webroot: http.webroot.map(std::path::PathBuf::from),
            },
            engine::EffectiveChallenge::Dns01 { provider_ref } => {
                let global = global_acme.ok_or("DNS-01 requires global ACME configuration")?;
                dns.get_or_insert_with(|| acme::Dns01Config {
                    providers: global.dns_providers.clone(),
                    zones: global.dns_zones.clone(),
                });
                acme::ChallengeSpec::Dns01 { provider_ref }
            }
            engine::EffectiveChallenge::DnsPersist01 => acme::ChallengeSpec::DnsPersist01,
        };
        orders.push(acme::OrderSpec {
            id,
            account_ref: eff.account_ref,
            directory_url: eff.directory,
            email: eff.email,
            eab: eff.eab.map(|creds| acme::EabCredentials {
                kid: creds.kid,
                hmac_key: creds.hmac_key,
            }),
            profile: eff.profile,
            hosts,
            challenge,
            renew_before_days: eff.renew_before_days,
            exit: Exit::default(),
        });
    }
    if orders.is_empty() {
        return Ok(None);
    }
    let storage_dir =
        acme::resolve_storage_dir(global_acme.and_then(|acme| acme.storage.as_deref()));
    let ids: Vec<_> = orders.iter().map(|order| order.id.clone()).collect();
    let mut settings = acme::ManagerConfig::new(storage_dir, orders);
    settings.dns01 = dns;
    let manager = acme::Manager::new(settings)?;
    let resolvers = ids
        .into_iter()
        .filter_map(|id| Some((id.clone(), manager.resolver_for(&id)?)))
        .collect();
    Ok(Some((manager, resolvers)))
}

#[cfg(all(test, feature = "acme"))]
mod acme_wiring_tests {
    use super::*;

    #[test]
    fn build_acme_manager_shares_resolver_for_matching_inbounds() {
        let cfg: ProxyConfig = serde_json::from_value(serde_json::json!({"inbounds":[{"name":"vless-in","type":"vless","listen":["127.0.0.1:0"],"users":[{"uuid":"f81c4f7a-3b5d-4e9a-8c21-0abcdef01234"}],"tls":{"cert":{"type":"acme","hosts":["proxy.example.com","198.51.100.10"]}}},{"name":"hysteria-in","type":"hysteria2","listen":["127.0.0.1:0"],"users":[{"password":"secret"}],"tls":{"cert":{"type":"acme","hosts":["198.51.100.10","proxy.example.com"]}}}],"acme":{"challenge":{"type":"http-01","mode":{"type":"persistent","redirectToHttps":true}},"account":{"directory":"letsencrypt-staging","email":"ops@example.com"}},"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":{"type":"acme","hosts":["proxy.example.com","198.51.100.10"]}},"fallback":"http://127.0.0.1:8080","routes":[]}]}))
        .unwrap();
        let (manager, resolvers) = build_acme_manager(&cfg)
            .unwrap()
            .expect("should create ACME manager");
        let r1 = resolvers.get("inbound:vless-in").unwrap();
        let r2 = resolvers.get("inbound:hysteria-in").unwrap();
        assert!(
            Arc::ptr_eq(r1, r2),
            "multiple inbounds with the same subject should share one certificate resolver"
        );
        assert!(Arc::ptr_eq(r1, resolvers.get("ingress:edge").unwrap()));
        assert_eq!(manager.status().certs.len(), 1);
    }

    #[test]
    fn named_acme_has_one_order_and_is_shared_by_ingress_and_inbound() {
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"inbounds":[{"name":"edge","type":"tuic","listen":"127.0.0.1:8443","tls":{"cert":"edge"},"users":[]}],"certs":{"edge":{"type":"acme","hosts":["example.com"]}},"ingress":[{"name":"edge","listen":"127.0.0.1:443","tls":{"cert":"edge"},"fallback":"http://127.0.0.1:8080","routes":[]}]})).unwrap();
        let (manager, resolvers) = build_acme_manager(&config).unwrap().unwrap();
        let inbound = certificates::for_inbound(&resolvers, &config.inbounds[0]).unwrap();
        let ingress = certificates::for_ingress(&resolvers, &config.ingress[0]).unwrap();
        assert!(Arc::ptr_eq(inbound, ingress));
        assert_eq!(manager.status().certs.len(), 1);
        assert_eq!(manager.status().certs[0].id, "edge");
    }
}

async fn serve_mixed(
    listener: TcpListener,
    inbound: InboundConfig,
    live: LiveEngine,
    addresses: Arc<Vec<SocketAddr>>,
    mut retirement: Option<reload::Retire>,
) -> io::Result<()> {
    const MAX_MIXED_SESSIONS: usize = 4096;
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            ack = reload::retire(&mut retirement) => {
                drop(listener);
                if let Some(ack) = ack { let _ = ack.send(()); }
                while sessions.join_next().await.is_some() {}
                return Ok(());
            }
            _ = sessions.join_next(), if !sessions.is_empty() => {}
            accepted = listener.accept(), if sessions.len() < MAX_MIXED_SESSIONS => {
                let (client, peer) = accepted?;
                let engine = live.snapshot().engine;
                let flow_live = live.clone();
                let inbound = inbound.clone();
                let addresses = addresses.clone();
                sessions.spawn(async move {
                    if let Err(error) =
                        handle_inner(client, peer, &inbound, &engine, &addresses, Some(flow_live))
                            .await
                    {
                        connection::inbound_failed("TCP", peer, None, None, &inbound.name, &error);
                    }
                });
            }
        }
    }
}

/// Channel consumer loop for an `ingress`-mounted target inbound; shares routing, admission, and logging with `serve_protocol`.
async fn serve_accepted_channel(
    mut received: tokio::sync::mpsc::Receiver<inbound::Accepted>,
    mut inbound: InboundConfig,
    live: LiveEngine,
    addresses: Arc<Vec<SocketAddr>>,
    telemetry: Option<Arc<node_telemetry::Telemetry>>,
    flows: Arc<flow_admission::FlowAdmission>,
) -> io::Result<()> {
    // Actual ingress endpoint comes from Accepted.local; the target's standalone listen addresses do not apply.
    inbound.listen.clear();
    let inbound = Arc::new(inbound);
    let mut sessions = tokio::task::JoinSet::new();
    let mut report = tokio::time::interval(flow_admission::REPORT_INTERVAL);
    report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut load_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    load_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = report.tick() => flows.report(),
            _ = load_tick.tick() => flows.refresh_load_hint(),
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                if let Err(error) = result { tracing::debug!(%error, "Inbound session task ended"); }
            }
            accepted = received.recv(), if sessions.len() < 4096 => {
                let Some(accepted) = accepted else { return Ok(()); };
                let inbound = inbound.clone();
                let live = live.clone();
                let addresses = addresses.clone();
                let engine = live.snapshot().engine;
                let telemetry = telemetry.clone();
                let flows = flows.clone();
                sessions.spawn(async move {
                    let result = accepted.timing.unwrap_or_default().scope(handle_request(
                        accepted.stream, accepted.peer, accepted.local, &inbound, &engine,
                        &addresses, Some(live), accepted.request, telemetry.as_ref(), Some(&flows),
                    )).await;
                    if let Err(error) = result {
                        connection::inbound_failed("proxy", accepted.peer, None, None, &inbound.name, &error);
                    }
                });
            }
        }
    }
}

/// Dispatches accepted requests from a protocol listener to session handling; cancelling this task terminates all owned sessions.
async fn serve_protocol(
    listener: Box<dyn inbound::Listener>,
    inbound: InboundConfig,
    live: LiveEngine,
    addresses: Arc<Vec<SocketAddr>>,
    telemetry: Option<Arc<node_telemetry::Telemetry>>,
    flows: Arc<flow_admission::FlowAdmission>,
) -> io::Result<()> {
    serve_protocol_until(listener, inbound, live, addresses, telemetry, flows, None).await
}

async fn serve_protocol_until(
    listener: Box<dyn inbound::Listener>,
    inbound: InboundConfig,
    live: LiveEngine,
    addresses: Arc<Vec<SocketAddr>>,
    telemetry: Option<Arc<node_telemetry::Telemetry>>,
    flows: Arc<flow_admission::FlowAdmission>,
    mut retirement: Option<reload::Retire>,
) -> io::Result<()> {
    let inbound = Arc::new(inbound);
    let (sender, mut received) = tokio::sync::mpsc::channel::<inbound::Accepted>(128);
    let tuning = live.tcp_tuning_provider();
    let mut listener_task = Box::pin(async move {
        outbound::tcp_tuning::scope(tuning, listener.serve(sender)).await
    });
    let mut sessions = tokio::task::JoinSet::new();
    let mut report = tokio::time::interval(flow_admission::REPORT_INTERVAL);
    report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut load_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    load_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = report.tick() => flows.report(),
            _ = load_tick.tick() => flows.refresh_load_hint(),
            ack = reload::retire(&mut retirement) => {
                drop(listener_task);
                if let Some(ack) = ack { let _ = ack.send(()); }
                while sessions.join_next().await.is_some() {}
                return Ok(());
            }
            result = &mut listener_task => return result,
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                if let Err(error) = result { tracing::debug!(%error, "Inbound session task ended"); }
            }
            accepted = received.recv(), if sessions.len() < 4096 => {
                let Some(accepted) = accepted else { return Err(io::Error::other("Protocol listener closed")); };
                let inbound = inbound.clone();
                let live = live.clone();
                let addresses = addresses.clone();
                let engine = live.snapshot().engine;
                let telemetry = telemetry.clone();
                let flows = flows.clone();
                sessions.spawn(async move {
                    let result = accepted.timing.unwrap_or_default().scope(handle_request(
                        accepted.stream, accepted.peer, accepted.local, &inbound, &engine,
                        &addresses, Some(live), accepted.request, telemetry.as_ref(), Some(&flows),
                    )).await;
                    if let Err(error) = result {
                        connection::inbound_failed("proxy", accepted.peer, None, None, &inbound.name, &error);
                    }
                });
            }
        }
    }
}

pub(crate) async fn drain_wire_handlers(handlers: Vec<Arc<cage_wire::server::Handler>>) {
    let mut unique = Vec::new();
    for handler in handlers {
        if !unique.iter().any(|old| Arc::ptr_eq(old, &handler)) {
            handler.set_draining();
            unique.push(handler);
        }
    }
    if unique.is_empty() {
        return;
    }
    let mut tasks = tokio::task::JoinSet::new();
    for handler in unique {
        tasks.spawn(async move { handler.wait_drained().await });
    }
    while let Some(result) = tasks.join_next().await {
        if !matches!(result, Ok(true)) {
            tracing::warn!("Cage Wire draining grace expired");
        }
    }
}

async fn wait_stop(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
