//! Device-independent L3 session relay; TUN and VPN Plugin share rules, outbounds, and connection management.
use engine::{Engine, LiveEngine, Route};
use flow::{ApplicationIdentity, Endpoint, FlowDescriptor, InboundContext, InboundProtocol, MacAddress, NetworkContext, Transport};
use inspect::{DatagramInspector, Inspection, Outcome};
use outbound::{Exit, MAX_UDP_SEND_BATCH, Target};
use packet::{PacketBackend, Session};
use std::{io, net::{IpAddr, SocketAddr}, sync::Arc, time::Duration};
const UDP_IDLE: Duration = Duration::from_secs(120);
/// DNS is a single request/response exchange; keeping it around as a regular session would quickly fill the session table.
const DNS_IDLE: Duration = Duration::from_secs(3);
use session::{
    Connection, ForwardingConnection, SelectedOutbound, SessionManager, relay::ConnectError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
const MAX_SESSIONS: usize = 4096;

pub type SourceMacLookup = Arc<dyn Fn(SocketAddr, SocketAddr, Transport) -> Option<MacAddress> + Send + Sync>;
pub type ApplicationLookup = Arc<dyn Fn(SocketAddr, SocketAddr, Transport)
    -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<ApplicationIdentity>> + Send>> + Send + Sync>;
pub type ConnectionObserver = Arc<dyn Fn(u64, SocketAddr, SocketAddr, Transport) + Send + Sync>;

#[derive(Default)]
pub struct PacketMetadata {
    pub source_mac: Option<SourceMacLookup>,
    pub manager: Option<Arc<SessionManager>>,
    pub on_connection: Option<ConnectionObserver>,
    pub application: Option<ApplicationLookup>,
}

/// Dropping the returned future cancels all relay tasks for this inbound.
pub async fn serve(
    mut packets: PacketBackend,
    engine: LiveEngine,
    name: String,
    exit: Exit,
    proto: InboundProtocol,
    backend: session::Backend,
    mut metadata: PacketMetadata,
) -> io::Result<()> {
    // TUN inbounds ignore application filters; transparent capture still validates backend capability.
    if proto != InboundProtocol::Tun && backend != session::Backend::AndroidVpn {
        engine
            .snapshot()
            .engine
            .application_filter()
            .validate_backend(engine::BackendKind::Packet)
            .map_err(io::Error::other)?;
    }
    let manager = metadata.manager.take().unwrap_or_else(|| SessionManager::global().clone());
    let metadata = Arc::new(metadata);
    let mut relays = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = relays.join_next(), if !relays.is_empty() => {
                match result {
                    Ok(Ok(())) => {},
                    Ok(Err(error)) => tracing::warn!(%error, "packet session failed"),
                    Err(error) => tracing::warn!(%error, "packet session terminated"),
                }
            }
            connection = packets.accept() => {
                let connection = connection?;
                if relays.len() >= MAX_SESSIONS { continue; }
                let engine = engine.snapshot().engine;
                let name = name.clone();
                let manager = manager.clone();
                let metadata = metadata.clone();
                relays.spawn(async move {
                    relay(connection, &engine, &name, exit, proto, backend, &manager, &metadata).await
                });
            }
        }
    }
}

async fn relay(
    mut session: Session,
    engine: &Engine,
    name: &str,
    exit: Exit,
    proto: InboundProtocol,
    backend: session::Backend,
    manager: &SessionManager,
    metadata: &PacketMetadata,
) -> io::Result<()> {
    let (source, destination, transport) = match &session {
        Session::Tcp {
            source,
            destination,
            ..
        } => (*source, *destination, Transport::Tcp),
        Session::Udp(udp) => (udp.source, udp.destination, Transport::Udp),
    };
    let application = if engine.uses_android_application() {
        match &metadata.application {
            Some(lookup) => lookup(source, destination, transport).await,
            None => None,
        }
    } else {
        None
    };
    let flow = FlowDescriptor {
        source_mac: metadata.source_mac.as_ref().and_then(|lookup| lookup(source, destination, transport)),
        route_trace: None,
        id: 0,
        transport,
        source: Some(Endpoint {
            host: source.ip().to_string(),
            port: source.port(),
        }),
        destination: Endpoint {
            host: destination.ip().to_string(),
            port: destination.port(),
        },
        domain: None,
        domain_source: None,
        query_domain: None,
        tags: Default::default(),
        protocol: None,
        application,
        // TUN is an ingress device, not the application's original egress; leave uncollected fields empty.
        network: NetworkContext {
            interface: None,
            interface_type: None,
            service: None,
            is_bound: None,
        },
        inbound: Some(InboundContext {
            user_id: None,
            name: name.into(),
            proto,
            port: 0,
        }),
    };
    let mut conn = Connection::admit(manager, backend, flow);
    if let Some(observe) = &metadata.on_connection {
        observe(conn.descriptor().id, source, destination, transport);
    }
    let mut initial = Vec::new();
    let rule_span = conn.timing().span("rule");
    let mut hinted = engine.hinted(conn.descriptor());
    let dns = engine
        .dns()
        .is_some_and(|dns| dns.hijacks(transport, destination.port()));
    let inspect = !dns && (engine.depends_on_protocol(conn.descriptor()) || engine.uses_domain() && hinted.is_none());
    let rule_span = if inspect {
        rule_span.complete();
        let timing = conn.timing().clone();
        let cancel = conn.cancellation();
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            result = timing.scope(outbound::timing::measure(
                "stream-inspect",
                inspect_session(&mut session, conn.descriptor_mut(), &mut initial),
            )) => result,
        };
        if let Err(error) = result {
            conn.fail(None, None, "Traffic detection failed", error.to_string());
            return Err(error);
        }
        // Inspection may fill in a domain or protocol, changing the hinted routing outcome.
        let span = conn.timing().span("rule");
        hinted = engine.hinted(conn.descriptor());
        span
    } else {
        rule_span
    };
    let (route, matched_rule) = match hinted {
        Some((flow, route, rule)) => {
            *conn.descriptor_mut() = flow;
            (route, rule)
        }
        None => engine.decide_with_metadata(conn.descriptor_mut()),
    };
    let identity = engine.hinted_rule_identity(conn.descriptor(), matched_rule);
    rule_span.complete();
    tracing::debug!(connection_id = conn.descriptor().id, ?transport, %source, %destination, ?route, inbound = %name, "TUN rule decision completed");
    if route == Route::Block {
        conn.reject(matched_rule, identity);
        return Ok(());
    }
    let Some(selected) = engine.select(route) else {
        let error = io::Error::other("Outbound does not exist");
        conn.fail(matched_rule, identity, "Outbound failed", error.to_string());
        return Err(error);
    };
    let target = Target {
        host: destination.ip().to_string(),
        port: destination.port(),
    };
    let Some(conn) = conn.forward(
        matched_rule,
        identity,
        SelectedOutbound {
            name: selected.name,
            proxied: selected.proxied,
            quality: selected.quality,
            outbound: selected.outbound,
        },
        target,
    ) else { return Ok(()); };
    let active = &conn.guard.connection;
    let result = tokio::select! {
        biased;
        _ = active.cancelled() => {
            conn.guard.cancel();
            return Ok(());
        },
        result = transfer(session, initial, &conn, exit, manager, engine.tweak()) => result,
    };
    match &result {
        Ok(()) => conn.guard.finish("Closed"),
        Err(failure) => conn.guard.fail(failure.reason, failure.error.to_string()),
    }
    result.map_err(|failure| failure.error)
}

fn apply_inspection(flow: &mut FlowDescriptor, inspection: Inspection) {
    flow.protocol = Some(inspection.protocol);
    if let Some(host) = inspection.host {
        flow.domain = Some(host);
        flow.domain_source = Some(if inspection.protocol == flow::AppProtocol::Http {
            flow::DomainSource::Http
        } else {
            flow::DomainSource::Sni
        });
    }
}

/// Inspects initial payload within a fixed deadline and buffer limit; all read bytes must be forwarded intact.
async fn inspect_session(
    session: &mut Session,
    flow: &mut FlowDescriptor,
    initial: &mut Vec<Vec<u8>>,
) -> io::Result<()> {
    // The most recent datagram decrypted as a client Initial, but ClientHello is still incomplete.
    let mut quic = false;
    let probe = async {
        match session {
            Session::Tcp { stream, .. } => {
                initial.push(Vec::new());
                let prefix = &mut initial[0];
                loop {
                    match inspect::stream(prefix) {
                        Outcome::Done(inspection) => {
                            apply_inspection(flow, inspection);
                            break;
                        }
                        Outcome::Unknown => break,
                        Outcome::Incomplete => {}
                    }
                    if prefix.len() >= inspect::MAX_BUFFER {
                        break;
                    }
                    let mut bytes = [0u8; 4096];
                    let size = bytes.len().min(inspect::MAX_BUFFER - prefix.len());
                    let count = stream.read(&mut bytes[..size]).await?;
                    if count == 0 {
                        break;
                    }
                    prefix.extend_from_slice(&bytes[..count]);
                }
            }
            Session::Udp(udp) => {
                let mut inspector = DatagramInspector::new();
                let mut bytes = 0;
                while initial.len() < 8 && bytes < inspect::MAX_BUFFER {
                    let Some(packet) = udp.recv().await else {
                        break;
                    };
                    let result = inspector.push(&packet);
                    bytes += packet.len();
                    initial.push(packet);
                    quic = result == Outcome::Incomplete;
                    match result {
                        Outcome::Done(inspection) => {
                            apply_inspection(flow, inspection);
                            break;
                        }
                        Outcome::Unknown => break,
                        Outcome::Incomplete => {}
                    }
                }
            }
        }
        Ok(())
    };
    let result = tokio::time::timeout(Duration::from_secs(1), probe)
        .await
        .unwrap_or(Ok(()));
    // Even without SNI, the protocol is known to be QUIC for routing decisions.
    if quic {
        flow.protocol = Some(flow::AppProtocol::Quic);
    }
    result
}

/// Connection failure status and error details.
struct Failure {
    reason: &'static str,
    error: io::Error,
}

impl Failure {
    fn new(
        reason: &'static str,
        error: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self {
            reason,
            error: io::Error::other(error),
        }
    }

    fn transfer(error: io::Error) -> Self {
        Self {
            reason: "Transfer interrupted",
            error,
        }
    }
}

async fn transfer(
    session: Session,
    initial: Vec<Vec<u8>>,
    conn: &ForwardingConnection<'_>,
    exit: Exit,
    manager: &SessionManager,
    tweak: &engine::Tweak,
) -> Result<(), Failure> {
    let active = &conn.guard.connection;
    let outbound = &*conn.outbound;
    let target = &conn.target;
    let endpoint = format!("{}:{}", target.host, target.port);
    let connect_timeout = tweak.connect_timeout();
    let timeout = |transport| {
        Failure::new(
            "Outbound timed out",
            format!(
                "{transport} outbound setup timed out for {endpoint} after {}s",
                connect_timeout.as_secs_f64()
            ),
        )
    };
    let failed = |transport, error: outbound::Error| {
        Failure::new(
            "Outbound failed",
            format!("{transport} outbound setup failed for {endpoint}: {error:?}"),
        )
    };
    match session {
        Session::Tcp { stream, .. } => {
            let first = initial.first().map_or(&[][..], Vec::as_slice);
            let started=tokio::time::Instant::now();
            let upstream = session::relay::connect_tcp_pending_with_initial(active, outbound, target, exit, first, connect_timeout)
                .await
                .map_err(|error| match error {
                    ConnectError::Timeout => timeout("TCP"),
                    ConnectError::Outbound(error) => failed("TCP", error),
                })?;
            let remote_confirm=upstream.info.take_remote_confirm();
            let buffer = upstream.info.relay_buffer_size();
            let consumed = upstream.info.initial_upload_consumed();
            if consumed && !first.is_empty() {
                active.record_upload(first, manager);
            }
            active.set_connection_info(upstream.info);
            let mut upstream = upstream.io;
            let relayed=async{
            for prefix in initial.into_iter().skip(usize::from(consumed)) {
                upstream
                    .write_all(&prefix)
                    .await?;
                active.record_upload(&prefix, manager);
            }
            let mut stream = session::TrackedStream::new(stream, active.clone(), manager);
            let size = buffer.unwrap_or(session::relay::RELAY_BUFFER);
            let outcome = outbound::relay::copy_bidirectional_until(
                &mut stream,&mut upstream,size,size,outbound::relay::HALF_CLOSE_IDLE,|_,_|false
            ).await?;
            if matches!(outcome,outbound::relay::RelayOutcome::Complete(_)){active.mark_flow_complete();}
            Ok::<(),io::Error>(())
            };
            session::relay::relay_with_confirmation(remote_confirm,started+connect_timeout,relayed,||manager.mark_connected(active.id)).await.map_err(|error|match error{
                session::relay::PendingRelayError::Confirm(error) if error.kind()==io::ErrorKind::TimedOut=>timeout("TCP"),
                session::relay::PendingRelayError::Confirm(error)=>failed("TCP",outbound::Error::Connect(error)),
                session::relay::PendingRelayError::Transfer(error)=>Failure::transfer(error),
            })?;
        }
        Session::Udp(mut udp) => {
            let destination = udp.destination;
            let mut initial = initial;
            if initial.is_empty() && let Some(packet) = udp.try_recv() {
                initial.push(packet);
            }
            let connected = session::relay::connect_udp_with_initial(
                active, outbound, target, exit, connect_timeout, initial.first().map(Vec::as_slice),
            ).await
                .map_err(|error| match error {
                    ConnectError::Timeout => timeout("UDP"),
                    ConnectError::Outbound(error) => failed("UDP", error),
                })?;
            let upstream = connected.io;
            let mut initial = initial.into_iter();
            if connected.info.initial_upload_consumed() && let Some(first) = initial.next() {
                active.record_upload(&first, manager);
            }
            manager.mark_connected(active.id);
            let idle = if destination.port() == 53 {
                DNS_IDLE
            } else {
                tweak.udp_idle_timeout(UDP_IDLE)
            };
            let last = std::sync::Mutex::new(tokio::time::Instant::now());
            let touch = || *last.lock().unwrap() = tokio::time::Instant::now();
            // Relay upload and download concurrently so stalled upstream sends (e.g. underlying TCP backpressure) do not block replies.
            let replier = udp.replier();
            let upload = async {
                for packet in initial {
                    upstream.send_to(target, &packet).await?;
                    active.record_upload(&packet, manager);
                    touch();
                }
                let mut queued = Vec::new();
                while let Some(first) = udp.recv().await {
                    touch();
                    let next = if upstream.supports_send_batch(target.port) {
                        udp.try_recv()
                    } else {
                        None
                    };
                    if let Some(second) = next {
                        queued.push(first);
                        queued.push(second);
                        while queued.len() < MAX_UDP_SEND_BATCH {
                            let Some(packet) = udp.try_recv() else {
                                break;
                            };
                            queued.push(packet);
                        }
                        let mut payloads = [&[][..]; MAX_UDP_SEND_BATCH];
                        for (payload, packet) in payloads.iter_mut().zip(&queued) {
                            *payload = packet.as_slice();
                        }
                        let mut offset = 0;
                        while offset < queued.len() {
                            let count = upstream
                                .send_batch(target, &payloads[offset..queued.len()])
                                .await?;
                            for packet in &queued[offset..offset + count] {
                                active.record_upload(packet, manager);
                            }
                            offset += count;
                        }
                        queued.clear();
                    } else {
                        upstream.send_to(target, &first).await?;
                        active.record_upload(&first, manager);
                    }
                }
                Err(io::Error::other("session closed"))
            };
            let download = async {
                loop {
                    let (peer, payload) = upstream.recv_from().await?;
                    // Fixed-target sessions accept replies only from that destination.
                    if peer.port == target.port
                        && peer.host.parse::<IpAddr>().ok() == Some(destination.ip())
                    {
                        touch();
                        let length = payload.len();
                        replier.send(payload).await?;
                        active.record_download(length, manager);
                    }
                }
            };
            let expiry = async {
                loop {
                    let deadline = *last.lock().unwrap() + idle;
                    tokio::time::sleep_until(deadline).await;
                    if *last.lock().unwrap() + idle <= tokio::time::Instant::now() {
                        return Ok(());
                    }
                }
            };
            tokio::select! {
                result = upload => result,
                result = download => result,
                result = expiry => result,
            }
            .map_err(Failure::transfer)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddr, sync::Arc};

    #[tokio::test]
    async fn tun_ignores_application_filter_while_transparent_packets_reject_it() {
        for mode in ["include", "exclude"] {
            let config = serde_json::from_value(serde_json::json!({
                "capture":{"apps":{"mode":mode,(if mode=="exclude"{"exclude"}else{"include"}):["curl.exe"]}}
            }))
            .unwrap();
            let engine = LiveEngine::new(Arc::new(Engine::new(&config).unwrap()), 1);
            let (_io, packets) = PacketBackend::new(1500).unwrap();
            // With no incoming packets it should wait for sessions rather than exiting immediately due to the application filter.
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(20),
                    serve(
                        packets,
                        engine.clone(),
                        "tun".into(),
                        Exit::default(),
                        InboundProtocol::Tun,
                        session::Backend::Tun,
                        PacketMetadata::default(),
                    ),
                )
                .await
                .is_err()
            );
            let (_io, packets) = PacketBackend::new(1500).unwrap();
            let error = serve(
                packets,
                engine,
                "vpn".into(),
                Exit::default(),
                InboundProtocol::Transparent,
                session::Backend::WindowsVpn,
                PacketMetadata::default(),
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("Per-application routing is not supported in VPN mode"));
        }
    }

    /// Replies must still reach the client even while an upstream send is blocked (e.g. by underlying TCP backpressure).
    #[tokio::test]
    async fn udp_replies_are_delivered_while_upstream_send_waits() {
        struct Stalled {
            source: Target,
            replied: std::sync::atomic::AtomicBool,
        }
        impl outbound::Datagrams for Stalled {
            fn send_to<'a>(&'a self, _: &'a Target, _: &'a [u8]) -> outbound::Io<'a, ()> {
                Box::pin(std::future::pending())
            }
            fn recv_from(&self) -> outbound::Io<'_, (Target, Vec<u8>)> {
                Box::pin(async {
                    if self
                        .replied
                        .swap(true, std::sync::atomic::Ordering::Relaxed)
                    {
                        std::future::pending::<()>().await;
                    }
                    Ok((self.source.clone(), b"reply".to_vec()))
                })
            }
        }
        struct Upstream(Target);
        impl outbound::Outbound for Upstream {
            fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
                unreachable!()
            }
            fn udp_session<'a>(&'a self, _: Exit) -> outbound::UdpConnecting<'a> {
                Box::pin(async {
                    Ok(Box::new(Stalled {
                        source: self.0.clone(),
                        replied: Default::default(),
                    }) as Box<dyn outbound::Datagrams>)
                })
            }
        }

        let source: SocketAddr = "198.18.0.2:40000".parse().unwrap();
        let destination: SocketAddr = "192.0.2.1:3478".parse().unwrap();
        let target = Target {
            host: destination.ip().to_string(),
            port: destination.port(),
        };
        let (mut io, mut packets) = PacketBackend::new(1500).unwrap();
        let builder = etherparse::PacketBuilder::ipv4([198, 18, 0, 2], [192, 0, 2, 1], 64)
            .udp(source.port(), destination.port());
        let mut request = Vec::new();
        builder.write(&mut request, b"request").unwrap();
        io.input.send(request).await.unwrap();
        let session = packets.accept().await.unwrap();
        let engine = Engine::new(&serde_json::from_value(serde_json::json!({})).unwrap()).unwrap();
        let manager = SessionManager::default();
        let active =
            manager.create_active(flow::Transport::Udp, session::ConnectionMeta::default(), "DIRECT", false);
        let conn = ForwardingConnection {
            guard: session::SessionGuard::new(&manager, active),
            outbound: Arc::new(Upstream(target.clone())),
            target,
        };
        let relay = transfer(session, Vec::new(), &conn, Exit::default(), &manager, engine.tweak());
        let reply = async {
            loop {
                let packet = io.output.recv().await.unwrap().unwrap();
                let sliced = etherparse::SlicedPacket::from_ip(&packet).unwrap();
                if let Some(etherparse::TransportSlice::Udp(udp)) = sliced.transport {
                    return (
                        udp.source_port(),
                        udp.destination_port(),
                        udp.payload().to_vec(),
                    );
                }
            }
        };
        tokio::select! {
            _ = relay => panic!("session should not have ended"),
            reply = tokio::time::timeout(Duration::from_secs(3), reply) => {
                assert_eq!(reply.unwrap(), (destination.port(), source.port(), b"reply".to_vec()));
            }
        }
    }

    #[tokio::test]
    async fn tcp_inspection_routes_http_and_replays_consumed_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = listener.local_addr().unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: packet.test\r\n\r\n";
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, request);
            stream.write_all(b"reply").await.unwrap();
        });
        let config = serde_json::from_value::<engine::ProxyConfig>(serde_json::json!({
            "rules": ["DOMAIN,packet.test,PASS", "MATCH,REJECT"]
        }))
        .unwrap();
        let engine = Arc::new(Engine::new(&config).unwrap());
        let (mut client, accepted) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            let manager = SessionManager::default();
            relay(
                Session::Tcp {
                    source: "198.18.0.2:32123".parse().unwrap(),
                    destination,
                    stream: Box::new(accepted),
                },
                &engine,
                "test",
                Exit::default(),
                InboundProtocol::Transparent,
                session::Backend::MacosPacket,
                &manager,
                &PacketMetadata::default(),
            )
            .await
            .unwrap();
            manager.snapshot()
        });
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"reply");
        let snapshot = task.await.unwrap();
        assert!(snapshot.active.is_empty());
        let [closed] = snapshot.closed.as_slice() else {
            panic!("expected exactly one closed connection");
        };
        assert_eq!(closed.flow.domain.as_deref(), Some("packet.test"));
        assert_eq!(closed.flow.matched_rule.as_deref(), Some("DOMAIN,packet.test,PASS"));
        let path = closed.flow.route_trace.as_ref().unwrap();
        assert!(path.complete);
        assert_eq!(path.outbounds[0].name.as_ref(), "DIRECT");
        assert_eq!(closed.flow.outbound_name.as_deref(), Some("DIRECT"));
        assert_eq!(closed.upload_bytes, request.len() as u64);
        assert_eq!(closed.download_bytes, 5);
        let timing = closed.timing.as_ref().unwrap();
        let names: Vec<_> = timing.stages.iter().map(|stage| stage.name.as_str()).collect();
        let sniff = names.iter().position(|&name| name == "stream-inspect").unwrap();
        let rule = names.iter().rposition(|&name| name == "rule").unwrap();
        let outbound = names.iter().position(|&name| name == "outbound").unwrap();
        let upload = names.iter().position(|&name| name == "first-upload").unwrap();
        assert!(sniff < rule && rule < outbound && outbound < upload);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn default_packet_dns_uses_ipv6_physical_system_resolver_in_direct_mode() {
        let upstream = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let destination = upstream.local_addr().unwrap();
        let config = serde_json::from_value(serde_json::json!({
            "egress": {"targetFamily": "ipv4"},
            "proxies": [{"name":"proxy", "type":"socks5", "server":"127.0.0.1", "port":1}],
            "routing": {"mode":"direct"}
        }))
        .unwrap();
        let built = Engine::new_with_default_dns(&config, engine::DefaultDns::Packet).unwrap();
        built.attach_system_resolvers(engine::SystemResolvers::new([destination]));
        let engine = LiveEngine::new(Arc::new(built), 0);
        let manager = Arc::new(SessionManager::default());
        let metadata = PacketMetadata {
            manager: Some(manager.clone()),
            ..Default::default()
        };
        let (mut io, packets) = PacketBackend::new(1500).unwrap();
        let relay = serve(
            packets,
            engine,
            "ios-vpn".into(),
            Exit::default(),
            InboundProtocol::Transparent,
            session::Backend::IosVpn,
            metadata,
        );
        let query = async {
            let source: std::net::Ipv4Addr = "198.18.0.2".parse().unwrap();
            let virtual_dns: std::net::Ipv4Addr = "198.18.0.1".parse().unwrap();
            let dns_req = dns::lookup::request("direct.example.test", None).unwrap();
            let builder = etherparse::PacketBuilder::ipv4(source.octets(), virtual_dns.octets(), 64)
                .udp(32123, 53);
            let mut packet = Vec::new();
            builder.write(&mut packet, &dns_req).unwrap();
            io.input.send(packet).await.unwrap();
            let mut received = [0u8; 512];
            let (size, peer) = upstream.recv_from(&mut received).await.unwrap();
            let mut reply = received[..size].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[6] = 0;
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
            upstream.send_to(&reply, peer).await.unwrap();
            let packet = io.output.recv().await.unwrap().unwrap();
            let parsed = etherparse::SlicedPacket::from_ip(&packet).unwrap();
            let Some(etherparse::TransportSlice::Udp(udp)) = parsed.transport else {
                panic!("expected a UDP reply");
            };
            assert_eq!(udp.source_port(), 53);
            assert_eq!(udp.destination_port(), 32123);
            assert_eq!(
                dns::lookup::addresses(udp.payload()).unwrap(),
                [std::net::IpAddr::from([192, 0, 2, 7])]
            );
        };
        tokio::select! {
            result = relay => panic!("packet relay exited early: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(3), query) => result.unwrap(),
        }
        let snapshot = manager.snapshot();
        let [conn] = snapshot.active.as_slice() else { panic!("expected exactly one DNS connection") };
        assert_eq!(conn.flow.matched_rule.as_deref(), Some("DNS"));
    }

    #[tokio::test]
    async fn abort_during_tcp_inspection_closes_without_dialling() {
        let config = serde_json::from_value(serde_json::json!({"rules":["DOMAIN,packet.test,DIRECT"]})).unwrap();
        let engine = Engine::new(&config).unwrap();
        let manager = SessionManager::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, stream) = tokio::io::duplex(128);
        let metadata = PacketMetadata::default();
        let relay = relay(
            Session::Tcp {
                source: "127.0.0.1:12345".parse().unwrap(),
                destination: listener.local_addr().unwrap(),
                stream: Box::new(stream),
            },
            &engine,
            "test",
            Exit::default(),
            InboundProtocol::Tun,
            session::Backend::Tun,
            &manager,
            &metadata,
        );
        tokio::pin!(relay);
        // Advance the relay task to waiting for the first packet; the client never sends any data.
        tokio::select! {
            biased;
            result = &mut relay => panic!("inspection ended early: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        let snapshot = manager.snapshot();
        let [pending] = snapshot.active.as_slice() else { panic!("expected pending connection"); };
        assert_eq!(pending.status_text, "Preparing");
        assert!(pending.capabilities.can_close && !pending.capabilities.traffic);
        assert!(pending.timing.as_ref().unwrap().stages.iter().any(|stage| stage.name == "stream-inspect" && stage.status == "running"));
        assert!(manager.abort(pending.id.parse().unwrap()));
        tokio::time::timeout(Duration::from_millis(250), relay).await.unwrap().unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        let snapshot = manager.snapshot();
        assert!(snapshot.active.is_empty());
        let [closed] = snapshot.closed.as_slice() else { panic!("expected one closed record"); };
        assert_eq!((&closed.id, closed.start_time), (&pending.id, pending.start_time));
        assert_eq!(closed.status_text, "Disconnected");
        assert!(closed.flow.outbound_name.is_none());
        assert_eq!(snapshot.stats.total_direct_requests, 0);
    }

    #[tokio::test]
    async fn rejected_udp_records_one_connection() {
        let (io, mut packets) = PacketBackend::new(1500).unwrap();
        let mut request = Vec::new();
        etherparse::PacketBuilder::ipv4([198, 18, 0, 2], [192, 0, 2, 1], 64)
            .udp(40000, 3478)
            .write(&mut request, b"request")
            .unwrap();
        io.input.send(request).await.unwrap();
        let session = packets.accept().await.unwrap();
        let config = serde_json::from_value(serde_json::json!({
            "rules": ["NETWORK,UDP,REJECT"]
        }))
        .unwrap();
        let manager = SessionManager::default();
        let observed = Arc::new(std::sync::Mutex::new(None));
        let observed_in_callback = observed.clone();
        let observer: ConnectionObserver = Arc::new(move |id, source, destination, transport| {
            *observed_in_callback.lock().unwrap() = Some((id, source, destination, transport));
        });
        relay(
            session,
            &Engine::new(&config).unwrap(),
            "test",
            Exit::default(),
            InboundProtocol::Tun,
            session::Backend::Tun,
            &manager,
            &PacketMetadata { on_connection: Some(observer), ..Default::default() },
        )
        .await
        .unwrap();

        let snapshot = manager.snapshot();
        assert!(snapshot.active.is_empty());
        let [closed] = snapshot.closed.as_slice() else {
            panic!("expected exactly one rejected connection");
        };
        assert_eq!(closed.transport, "UDP");
        assert_eq!(*observed.lock().unwrap(), Some((
            closed.id.parse().unwrap(),
            "198.18.0.2:40000".parse().unwrap(),
            "192.0.2.1:3478".parse().unwrap(),
            Transport::Udp,
        )));
        assert_eq!(closed.route, "Reject");
        assert_eq!(
            closed.flow.matched_rule.as_deref(),
            Some("NETWORK,UDP,REJECT")
        );
        let timing = closed.timing.as_ref().unwrap();
        let [stage] = timing.stages.as_slice() else { panic!("blocked connection should record only the rule stage") };
        assert_eq!(stage.name, "rule");
    }

    #[tokio::test]
    async fn failed_tcp_dial_closes_the_selected_connection() {
        // Reserve a port without listening so direct dials are refused locally.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (_, accepted) = tokio::io::duplex(1024);
        let config = serde_json::from_value(serde_json::json!({
            "rules": ["MATCH,DIRECT"]
        }))
        .unwrap();
        let manager = SessionManager::default();
        relay(
            Session::Tcp {
                source: "198.18.0.2:32123".parse().unwrap(),
                destination: socket.local_addr().unwrap(),
                stream: Box::new(accepted),
            },
            &Engine::new(&config).unwrap(),
            "test",
            Exit::default(),
            InboundProtocol::Tun,
            session::Backend::Tun,
            &manager,
            &PacketMetadata::default(),
        )
        .await
        .unwrap_err();

        let snapshot = manager.snapshot();
        assert!(snapshot.active.is_empty());
        let [closed] = snapshot.closed.as_slice() else {
            panic!("expected exactly one failed outbound connection");
        };
        assert_eq!(closed.flow.outbound_name.as_deref(), Some("DIRECT"));
        assert_eq!(closed.status_text, "Outbound failed");
        assert!(closed.error.is_some());
        assert!(closed.timing.as_ref().unwrap().stages.iter().any(|stage| {
            stage.name == "outbound" && stage.status == "failed"
        }));
    }
}
