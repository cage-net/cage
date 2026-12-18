//! Linux transparent inbound. Traffic filtering, policy routing, and BPF attachment are configured by the caller.
use super::*;
use inspect::{AppProtocol, DatagramInspector, Inspection, Outcome};
use socket2::{Domain, Protocol, SockAddr, SockAddrStorage, Socket, Type};
use std::mem;
use std::os::fd::{AsRawFd, RawFd};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::time::Instant;

const UDP_IDLE: Duration = Duration::from_secs(120);
/// DNS is request-response with no follow-up traffic; keeping it at normal session TTL would quickly fill the table.
const DNS_IDLE: Duration = Duration::from_secs(3);
const MAX_SESSIONS: usize = 4096;
/// Retry delay after a transient accept failure (e.g., file descriptor exhaustion).
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// Total time budget for inspecting a byte stream.
const STREAM_INSPECT_TIMEOUT: Duration = Duration::from_secs(1);
/// Timeout waiting for initial client bytes. Server-speaks-first protocols (e.g., SMTP) send nothing here and skip inspection on timeout.
const FIRST_DATA_TIMEOUT: Duration = Duration::from_millis(300);
const QUIC_INSPECT_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_QUIC_DATAGRAMS: usize = 8;
const MAX_QUIC_BYTES: usize = 32 * 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub struct Listener {
    pub tcp: TcpListener,
    pub udp: UdpSocket,
}

#[derive(Default)]
pub struct Context {
    #[cfg(feature = "ebpf")]
    pub metadata: std::sync::OnceLock<Arc<linux_capture::Metadata>>,
    #[cfg(feature = "ebpf")]
    pub source_mac: Option<Arc<linux_capture::SourceMacCapture>>,
}

impl Context {
    fn enrich(
        &self,
        _conn: &mut session::PreparationGuard<'_>,
        _peer: SocketAddr,
        _destination: SocketAddr,
    ) -> Option<u32> {
        #[cfg(feature = "ebpf")]
        {
            let metadata = self.metadata.get();
            if metadata.is_none() && self.source_mac.is_none() {
                return None;
            }
            let flow = _conn.descriptor_mut();
            let original_interface = metadata.and_then(|metadata| metadata.enrich(flow));
            if flow.source_mac.is_none()
                && let Some(capture) = &self.source_mac
            {
                flow.source_mac = capture.lookup(_peer, _destination, flow.transport);
            }
            _conn.publish_metadata();
            original_interface
        }
        #[cfg(not(feature = "ebpf"))]
        {
            None
        }
    }
}

fn socket(address: SocketAddr, tcp: bool, mark: Option<u32>) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(address),
        if tcp { Type::STREAM } else { Type::DGRAM },
        Some(if tcp { Protocol::TCP } else { Protocol::UDP }),
    )?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // IPV6_TRANSPARENT and IP_TRANSPARENT belong to different socket levels.
    option(
        socket.as_raw_fd(),
        if address.is_ipv4() {
            libc::SOL_IP
        } else {
            libc::SOL_IPV6
        },
        if address.is_ipv4() {
            libc::IP_TRANSPARENT
        } else {
            libc::IPV6_TRANSPARENT
        },
    )?;
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

fn option(fd: RawFd, level: i32, name: i32) -> io::Result<()> {
    let value: libc::c_int = 1;
    // SAFETY: `value` points to a valid integer whose size matches its type.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast(),
            mem::size_of_val(&value) as _,
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl Listener {
    pub fn bind(inbound: &InboundConfig) -> io::Result<Self> {
        // Accepted sockets inherit the listener mark so SYN-ACK and subsequent TCP replies also bypass capture.
        let address = inbound.address();
        let tcp = socket(address, true, inbound.bypass_mark)?;
        tcp.listen(1024)?;
        let udp = socket(address, false, None)?;
        option(
            udp.as_raw_fd(),
            if address.is_ipv4() {
                libc::SOL_IP
            } else {
                libc::SOL_IPV6
            },
            if address.is_ipv4() {
                libc::IP_RECVORIGDSTADDR
            } else {
                libc::IPV6_RECVORIGDSTADDR
            },
        )?;
        Ok(Self {
            tcp: TcpListener::from_std(tcp.into())?,
            udp: UdpSocket::from_std(udp.into())?,
        })
    }
}

/// Accepts a transparent TCP connection. Transient resource exhaustion or pre-accept aborts do not terminate the listener; log and retry shortly.
pub async fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        match listener.accept().await {
            Ok(accepted) => {
                let _ = outbound::configure_tcp(&accepted.0);
                return Ok(accepted);
            }
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::EMFILE
                            | libc::ENFILE
                            | libc::ENOBUFS
                            | libc::ENOMEM
                            | libc::ECONNABORTED
                            | libc::EPROTO
                            | libc::EPERM
                    )
                ) =>
            {
                tracing::warn!(%error, "Transparent TCP accept failed; retrying shortly");
                tokio::time::sleep(ACCEPT_RETRY).await;
            }
            Err(error) => return Err(error),
        }
    }
}

fn exit(inbound: &InboundConfig) -> Exit {
    Exit {
        mark: inbound.bypass_mark,
        ..Exit::default()
    }
}

fn flow(
    inbound: &InboundConfig,
    peer: SocketAddr,
    destination: SocketAddr,
    transport: Transport,
) -> FlowDescriptor {
    FlowDescriptor {
        source_mac: None,
        route_trace: None,
        id: 0,
        transport,
        source: Some(Endpoint {
            host: peer.ip().to_string(),
            port: peer.port(),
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
        application: None,
        network: NetworkContext {
            interface: None,
            interface_type: None,
            service: None,
            is_bound: None,
        },
        inbound: Some(InboundContext {
            user_id: None,
            name: inbound.name.clone(),
            proto: InboundProtocol::Transparent,
            port: inbound.address().port(),
        }),
    }
}

/// Handles a transparent TCP connection; failures before outbound dialing are logged here with the original destination and identified initiating process.
pub async fn tcp(
    client: TcpStream,
    peer: SocketAddr,
    inbound: &InboundConfig,
    engine: &Engine,
    context: &Context,
) {
    let destination = match client.local_addr() {
        Ok(destination) => destination,
        Err(error) => {
            return connection::inbound_failed("TCP", peer, None, None, &inbound.name, &error);
        }
    };
    let flow = flow(inbound, peer, destination, Transport::Tcp);
    let manager = session::SessionManager::global();
    let mut conn = session::Connection::admit(manager, session::Backend::LinuxTransparent, flow);
    let original_interface = context.enrich(&mut conn, peer, destination);
    tcp_traced(
        client,
        peer,
        destination,
        conn,
        original_interface,
        inbound,
        engine,
        manager,
    )
    .await;
}

async fn tcp_traced(
    mut client: TcpStream,
    peer: SocketAddr,
    destination: SocketAddr,
    mut conn: session::PreparationGuard<'_>,
    original_interface: Option<u32>,
    inbound: &InboundConfig,
    engine: &Engine,
    manager: &session::SessionManager,
) {
    let _ = client.set_nodelay(true);
    let mut prefix = Vec::new();
    if engine.uses_domain() || engine.depends_on_protocol(conn.descriptor()) {
        let timing = conn.timing().clone();
        let cancel = conn.cancellation();
        let inspect = async {
            loop {
                match inspect::stream(&prefix) {
                    Outcome::Done(inspection) => {
                        apply(conn.descriptor_mut(), inspection);
                        break;
                    }
                    Outcome::Unknown => break,
                    Outcome::Incomplete => {}
                }
                if prefix.len() >= inspect::MAX_BUFFER {
                    break;
                }
                let mut buffer = [0u8; 4096];
                let limit = buffer.len().min(inspect::MAX_BUFFER - prefix.len());
                let read = client.read(&mut buffer[..limit]);
                let count = if prefix.is_empty() {
                    match tokio::time::timeout(FIRST_DATA_TIMEOUT, read).await {
                        Ok(count) => count?,
                        Err(_) => break,
                    }
                } else {
                    read.await?
                };
                if count == 0 {
                    break;
                }
                prefix.extend_from_slice(&buffer[..count]);
            }
            Ok::<(), io::Error>(())
        };
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            result = tokio::time::timeout(
                STREAM_INSPECT_TIMEOUT,
                timing.scope(outbound::timing::measure("stream-inspect", inspect)),
            ) => result,
        };
        if let Ok(Err(error)) = result {
            let process = connection::process(conn.descriptor().application.as_ref());
            connection::inbound_failed(
                "TCP",
                peer,
                Some(destination),
                process.as_deref(),
                &inbound.name,
                &error,
            );
            conn.fail(None, None, "Traffic detection failed", error.to_string());
            return;
        }
    }
    let span = conn.timing().span("rule");
    let (route, rule) = decide(engine, conn.descriptor_mut());
    let selected = engine.select(route);
    let connection = describe(
        conn.descriptor(),
        peer,
        destination,
        inbound,
        selected.as_ref(),
        rule,
    );
    let identity = engine.hinted_rule_identity(conn.descriptor(), rule);
    span.complete();
    let Some(selected) = selected else {
        if route == Route::Block {
            connection.rejected();
            conn.reject(rule, identity);
        } else {
            conn.fail(rule, identity, "Outbound failed", "Outbound does not exist".into());
        }
        return;
    };
    let target = Target {
        host: target_host(conn.descriptor(), destination.ip(), route),
        port: destination.port(),
    };
    let Some(conn) = conn.forward(rule, identity, selected_outbound(selected), target) else {
        return;
    };
    let active = &conn.guard.connection;
    let started = tokio::time::Instant::now();
    let connect_timeout = engine.tweak().connect_timeout();
    let exit = Exit {
        interface_index: original_interface,
        ..exit(inbound)
    };
    let upstream = tokio::select! {
        _ = active.cancelled() => { conn.guard.cancel(); return; }
        result = session::relay::connect_tcp_pending_with_initial(active, &*conn.outbound, &conn.target, exit, &prefix, connect_timeout) => result,
    };
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(session::relay::ConnectError::Outbound(error)) => {
            connection.connect_failed(&error);
            conn.guard.fail("Outbound failed", error.to_string());
            return;
        }
        Err(session::relay::ConnectError::Timeout) => {
            connection.connect_timed_out(connect_timeout);
            conn.guard.fail(
                "Outbound timed out",
                format!("Outbound connection timed out after {}s", connect_timeout.as_secs_f64()),
            );
            return;
        }
    };
    let remote_confirm = upstream.info.take_remote_confirm();
    let buffer = upstream.info.relay_buffer_size();
    let consumed = upstream.info.initial_upload_consumed();
    let prefix = if consumed {
        active.record_upload(&prefix, manager);
        &[][..]
    } else {
        prefix.as_slice()
    };
    active.set_connection_info(upstream.info);
    let relayed = async {
        #[cfg(target_os = "linux")]
        if crate::splice::can_offload_shaped(&*upstream.io) {
            let mut client: outbound::BoxStream = Box::new(client);
            let mut upstream = upstream.io;
            Tagged::new(&mut upstream, Side::Outbound)
                .write_all(prefix)
                .await?;
            active.record_upload(prefix, manager);
            let clean =
                crate::splice::relay_shaped(&mut client, &mut upstream, active, manager, buffer)
                    .await?;
            if clean {
                active.mark_flow_complete();
            }
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let Some(relay) =
            crate::splice::relay_tls(&client, &*upstream.io, prefix, active, manager)
        {
            return relay.await.map(drop);
        }
        // Forward in-kernel when direct outbound is a raw TCP socket; fall back to userspace if pipes are unavailable.
        #[cfg(target_os = "linux")]
        let upstream = match outbound::into_tcp(upstream.io) {
            Ok(tcp) => match crate::splice::Pipes::new() {
                Ok(pipes) => {
                    return crate::splice::relay(&client, &tcp, prefix, pipes, active, manager)
                        .await
                        .map(drop);
                }
                Err(error) => {
                    tracing::debug!(%error, "Failed to create splice pipes; falling back to userspace relay");
                    Box::new(tcp) as outbound::BoxStream
                }
            },
            Err(io) => io,
        };
        #[cfg(not(target_os = "linux"))]
        let upstream = upstream.io;
        let mut client = Tagged::new(
            session::TrackedStream::new(client, active.clone(), manager),
            Side::Client,
        );
        let mut upstream = Tagged::new(upstream, Side::Outbound);
        upstream.write_all(prefix).await?;
        active.record_upload(prefix, manager);
        let size = buffer.unwrap_or(session::relay::RELAY_BUFFER);
        let result = outbound::relay::copy_bidirectional_until(
            &mut client,
            &mut upstream,
            size,
            size,
            outbound::relay::HALF_CLOSE_IDLE,
            |_, _| false,
        )
        .await?;
        if matches!(result, outbound::relay::RelayOutcome::Complete(_)) {
            active.mark_flow_complete();
        }
        Ok(())
    };
    let result = tokio::select! {
        _ = active.cancelled() => { conn.guard.cancel(); return; }
        result = session::relay::relay_with_confirmation(remote_confirm,started+connect_timeout,relayed,||{connection.connected(started.elapsed());manager.mark_connected(active.id);}) => result,
    };
    match result {
        Ok(()) => conn.guard.finish("Closed"),
        Err(session::relay::PendingRelayError::Confirm(error)) => {
            if error.kind() == io::ErrorKind::TimedOut {
                connection.connect_timed_out(connect_timeout);
                conn.guard.fail("Outbound timed out", error.to_string());
            } else {
                connection.connect_failed(&outbound::Error::Connect(io::Error::new(
                    error.kind(),
                    error.to_string(),
                )));
                conn.guard.fail("Outbound failed", error.to_string());
            }
        }
        Err(session::relay::PendingRelayError::Transfer(error)) => {
            connection.relay_failed(&error);
            conn.guard.fail("Transfer interrupted", error.to_string());
        }
    }
}

fn selected_outbound(selected: engine::Selected<'_>) -> session::SelectedOutbound<'_> {
    session::SelectedOutbound {
        name: selected.name,
        proxied: selected.proxied,
        quality: selected.quality,
        outbound: selected.outbound,
    }
}

/// Transparent inbound labels the destination by its identified domain alongside the original destination address.
fn describe(
    flow: &FlowDescriptor,
    peer: SocketAddr,
    destination: SocketAddr,
    inbound: &InboundConfig,
    selected: Option<&engine::Selected>,
    rule: Option<&str>,
) -> ConnectionLog {
    ConnectionLog {
        transport: match flow.transport {
            Transport::Tcp => "TCP",
            Transport::Udp => "UDP",
        },
        source: peer,
        host: flow
            .domain
            .clone()
            .unwrap_or_else(|| destination.ip().to_string()),
        address: Some(destination.ip()),
        process: connection::process(flow.application.as_ref()),
        port: destination.port(),
        inbound: inbound.name.clone(),
        rule: rule.map(str::to_owned),
        outbound: selected
            .map_or("REJECT", |selected| selected.name)
            .to_owned(),
    }
}

// Word-align the control buffer so cmsghdr traversal is properly aligned.
fn receive(socket: &UdpSocket, payload: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    // SAFETY: Zero-initialized sockaddr_storage and msghdr are valid initial states.
    let mut source = SockAddrStorage::zeroed();
    let mut control = [0usize; 32];
    let mut vector = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_name = (&mut source as *mut SockAddrStorage).cast();
    message.msg_namelen = mem::size_of_val(&source) as _;
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = mem::size_of_val(&control) as _;
    // SAFETY: All buffers are valid and exclusively borrowed; the kernel will not write past the supplied lengths.
    let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_DONTWAIT) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(invalid("Datagram truncated"));
    }
    // SAFETY: The kernel populated sockaddr_storage with an address of length msg_namelen.
    let peer = unsafe { SockAddr::new(source, message.msg_namelen) }
        .as_socket()
        .ok_or_else(|| invalid("Invalid source address"))?;
    // SAFETY: The control buffer was populated by the kernel and CMSG macros bound traversal.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let (level, kind) = ((*header).cmsg_level, (*header).cmsg_type);
            let size = if level == libc::SOL_IP && kind == libc::IP_ORIGDSTADDR {
                mem::size_of::<libc::sockaddr_in>()
            } else if level == libc::SOL_IPV6 && kind == libc::IPV6_ORIGDSTADDR {
                mem::size_of::<libc::sockaddr_in6>()
            } else {
                header = libc::CMSG_NXTHDR(&message, header);
                continue;
            };
            if (*header).cmsg_len < libc::CMSG_LEN(size as _) as _ {
                return Err(invalid("Invalid destination address"));
            }
            let mut destination = SockAddrStorage::zeroed();
            std::ptr::copy_nonoverlapping(
                libc::CMSG_DATA(header),
                (&mut destination as *mut SockAddrStorage).cast(),
                size,
            );
            let destination = SockAddr::new(destination, size as _)
                .as_socket()
                .ok_or_else(|| invalid("Invalid destination address"))?;
            return Ok((count as usize, peer, destination));
        }
    }
    Err(invalid("Missing original destination address"))
}

async fn recv(
    socket: &UdpSocket,
    payload: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    loop {
        socket.readable().await?;
        match socket.try_io(tokio::io::Interest::READABLE, || receive(socket, payload)) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

use outbound::relay::Activity;

struct UdpFlow {
    sender: mpsc::Sender<Vec<u8>>,
    activity: Arc<Activity>,
    task: tokio::task::AbortHandle,
}

type UdpKey = (SocketAddr, SocketAddr);

/// Evicts the least recently active session when the table is full. Gateways often see bursts of short flows
/// (DNS, P2P) that would otherwise keep the table full; dropping new flows instead would fail all subsequent UDP traffic (including QUIC) until old sessions time out.
fn evict_idlest(sessions: &mut HashMap<UdpKey, UdpFlow>) {
    let Some(key) = sessions
        .iter()
        .min_by_key(|(_, flow)| flow.activity.last())
        .map(|(key, _)| *key)
    else {
        return;
    };
    if let Some(flow) = sessions.remove(&key) {
        flow.task.abort();
    }
}

pub async fn udp(
    socket: UdpSocket,
    inbound: InboundConfig,
    engine: engine::LiveEngine,
    context: Arc<Context>,
) -> io::Result<()> {
    let mut sessions = HashMap::<UdpKey, UdpFlow>::new();
    let mut workers = tokio::task::JoinSet::new();
    let mut buffer = vec![0u8; 65_535];
    loop {
        let (count, peer, destination) = tokio::select! {
            completed = workers.join_next_with_id(), if !workers.is_empty() => {
                match completed {
                    // The same key may already belong to a newer session; remove only if it matches this task.
                    Some(Ok((id, key))) => {
                        if sessions.get(&key).is_some_and(|flow| flow.task.id() == id) {
                            sessions.remove(&key);
                        }
                    }
                    Some(Err(error)) if error.is_panic() => {
                        sessions.retain(|_, flow| flow.task.id() != error.id());
                    }
                    _ => {}
                }
                continue;
            }
            result = recv(&socket, &mut buffer) => match result {
                Ok(packet) => packet,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                Err(error) => return Err(error),
            }
        };
        let key = (peer, destination);
        let mut first = buffer[..count].to_vec();
        if let Some(flow) = sessions.get(&key) {
            match flow.sender.try_send(first) {
                Ok(()) | Err(TrySendError::Full(_)) => continue,
                // Session ended before reaping ran; recreate the session starting with this datagram.
                Err(TrySendError::Closed(payload)) => {
                    sessions.remove(&key);
                    first = payload;
                }
            }
        }
        if sessions.len() >= MAX_SESSIONS {
            evict_idlest(&mut sessions);
        }
        let (sender, receiver) = mpsc::channel(64);
        let activity = Arc::new(Activity::new());
        let inbound = inbound.clone();
        let engine = engine.snapshot().engine;
        let context = context.clone();
        let flow_activity = activity.clone();
        let task = workers.spawn(async move {
            let mut receiver = receiver;
            let descriptor = flow(&inbound, peer, destination, Transport::Udp);
            let manager = session::SessionManager::global();
            let mut conn =
                session::Connection::admit(manager, session::Backend::LinuxTransparent, descriptor);
            let original_interface = context.enrich(&mut conn, peer, destination);
            let (inspection, initial) =
                if destination.port() == 443 || engine.depends_on_protocol(conn.descriptor()) {
                    let span = conn.timing().span("stream-inspect");
                    let cancel = conn.cancellation();
                    let inspected = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return key,
                        result = inspect_quic(&mut receiver, first) => result,
                    };
                    span.complete();
                    inspected
                } else {
                    (None, vec![first])
                };
            if let Some(inspection) = inspection {
                apply(conn.descriptor_mut(), inspection);
            }
            let span = conn.timing().span("rule");
            let (route, rule) = decide(&engine, conn.descriptor_mut());
            let selected = engine.select(route);
            let connection = describe(
                conn.descriptor(),
                peer,
                destination,
                &inbound,
                selected.as_ref(),
                rule,
            );
            let identity = engine.hinted_rule_identity(conn.descriptor(), rule);
            span.complete();
            let Some(selected) = selected else {
                if route == Route::Block {
                    connection.rejected();
                    conn.reject(rule, identity);
                } else {
                    conn.fail(rule, identity, "Outbound failed", "Outbound does not exist".into());
                }
                return key;
            };
            let target = Target {
                host: destination.ip().to_string(),
                port: destination.port(),
            };
            let Some(conn) = conn.forward(rule, identity, selected_outbound(selected), target)
            else {
                return key;
            };
            udp_session(
                &connection,
                conn,
                manager,
                key,
                &inbound,
                receiver,
                initial,
                original_interface,
                engine.tweak(),
                &flow_activity,
            )
            .await;
            key
        });
        sessions.insert(
            key,
            UdpFlow {
                sender,
                activity,
                task,
            },
        );
    }
}

/// Sniffed domains take precedence; otherwise apply DNS hints only when all candidates agree on the routing decision.
fn decide<'a>(engine: &'a Engine, flow: &mut FlowDescriptor) -> (Route, Option<&'a str>) {
    if let Some((hinted, route, rule)) = engine.hinted(flow) {
        *flow = hinted;
        return (route, rule);
    }
    engine.decide_with_metadata(flow)
}

/// DNS hints are used only for routing and display; proxies must not re-resolve them and alter the actual destination.
fn target_host(flow: &FlowDescriptor, address: IpAddr, route: Route) -> String {
    match (route, &flow.domain) {
        (Route::Proxy(_), Some(domain)) if flow.domain_source != Some(DomainSource::Dns) => {
            domain.clone()
        }
        _ => address.to_string(),
    }
}

/// Records the detected protocol and fills in the flow's domain from the detected host name.
fn apply(flow: &mut FlowDescriptor, inspection: Inspection) {
    flow.protocol = Some(inspection.protocol);
    if let Some(host) = inspection.host {
        flow.domain = Some(host);
        flow.domain_source = Some(match inspection.protocol {
            AppProtocol::Http => DomainSource::Http,
            _ => DomainSource::Sni,
        });
    }
}

async fn inspect_quic(
    receiver: &mut mpsc::Receiver<Vec<u8>>,
    first: Vec<u8>,
) -> (Option<Inspection>, Vec<Vec<u8>>) {
    let mut inspector = DatagramInspector::new();
    let mut outcome = inspector.push(&first);
    let mut bytes = first.len();
    let mut datagrams = vec![first];
    let deadline = Instant::now() + QUIC_INSPECT_TIMEOUT;
    while outcome == Outcome::Incomplete
        && datagrams.len() < MAX_QUIC_DATAGRAMS
        && bytes < MAX_QUIC_BYTES
    {
        let Ok(Some(next)) = tokio::time::timeout_at(deadline, receiver.recv()).await else {
            break;
        };
        outcome = inspector.push(&next);
        bytes = bytes.saturating_add(next.len());
        datagrams.push(next);
    }
    let inspection = match outcome {
        Outcome::Done(inspection) => Some(inspection),
        // Client Initial was decrypted, only ClientHello is incomplete: protocol is still known, so route as QUIC.
        Outcome::Incomplete => Some(Inspection {
            protocol: AppProtocol::Quic,
            host: None,
        }),
        Outcome::Unknown => None,
    };
    (inspection, datagrams)
}

/// Logs outbound dial failures directly and returns; tags relay errors with their side.
/// Relays uplink and downlink concurrently so upstream send stalls (e.g., underlying TCP backpressure) do not block replies.
#[allow(clippy::too_many_arguments)]
async fn udp_session(
    connection: &ConnectionLog,
    conn: session::ForwardingConnection<'_>,
    manager: &session::SessionManager,
    key: UdpKey,
    inbound: &InboundConfig,
    receiver: mpsc::Receiver<Vec<u8>>,
    initial: Vec<Vec<u8>>,
    original_interface: Option<u32>,
    tweak: &engine::Tweak,
    activity: &Activity,
) {
    let (peer, destination) = key;
    let active = &conn.guard.connection;
    let started = Instant::now();
    let connect_timeout = tweak.connect_timeout();
    let idle = if destination.port() == 53 {
        DNS_IDLE
    } else {
        tweak.udp_idle_timeout(UDP_IDLE)
    };
    let exit = Exit {
        interface_index: original_interface,
        ..exit(inbound)
    };
    let mut receiver = receiver;
    let mut initial = initial;
    if initial.is_empty() && let Ok(packet) = receiver.try_recv() {
        initial.push(packet);
    }
    let upstream = tokio::select! {
        biased;
        _ = active.cancelled() => { conn.guard.cancel(); return; }
        result = session::relay::connect_udp_with_initial(
            active, &*conn.outbound, &conn.target, exit, connect_timeout, initial.first().map(Vec::as_slice),
        ) => result,
    };
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(session::relay::ConnectError::Outbound(error)) => {
            connection.connect_failed(&error);
            conn.guard.fail("Outbound failed", error.to_string());
            return;
        }
        Err(session::relay::ConnectError::Timeout) => {
            connection.connect_timed_out(connect_timeout);
            conn.guard.fail(
                "Outbound timed out",
                format!("Outbound connection timed out after {}s", connect_timeout.as_secs_f64()),
            );
            return;
        }
    };
    if upstream.info.initial_upload_consumed() && !initial.is_empty() {
        active.record_upload(&initial.remove(0), manager);
    }
    let upstream = upstream.io;
    connection.connected(started.elapsed());
    manager.mark_connected(active.id);
    let transfer = async {
        // Replies originate from the original destination. A connected socket may also receive subsequent inbound datagrams for this flow.
        let reply = socket(destination, false, inbound.bypass_mark)?;
        reply.connect(&peer.into())?;
        let reply = UdpSocket::from_std(reply.into())?;
        udp_transfer(
            &*upstream,
            &conn,
            manager,
            destination,
            reply,
            receiver,
            initial,
            idle,
            activity,
        )
        .await
    };
    let result = tokio::select! {
        biased;
        _ = active.cancelled() => { conn.guard.cancel(); return; }
        result = transfer => result,
    };
    match result {
        Ok(()) => conn.guard.finish("Closed"),
        Err(error) => {
            connection.relay_failed(&error);
            conn.guard.fail("Transfer interrupted", error.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn udp_transfer(
    upstream: &dyn outbound::Datagrams,
    conn: &session::ForwardingConnection<'_>,
    manager: &session::SessionManager,
    destination: SocketAddr,
    reply: UdpSocket,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    initial: Vec<Vec<u8>>,
    idle: Duration,
    activity: &Activity,
) -> io::Result<()> {
    let active = &conn.guard.connection;
    let target = &conn.target;
    let outbound_error = |error| connection::tag(error, Side::Outbound);
    let client_error = |error| connection::tag(error, Side::Client);
    activity.touch();
    let upload = async {
        for datagram in initial {
            upstream.send_to(target, &datagram).await.map_err(outbound_error)?;
            active.record_upload(&datagram, manager);
            activity.touch();
        }
        loop {
            let payload = tokio::select! {
                payload = receiver.recv() => match payload {
                    Some(payload) => payload,
                    None => return Ok(()),
                },
                received = outbound::recv_udp(&reply) => received.map_err(client_error)?.0,
            };
            activity.touch();
            upstream
                .send_to(target, &payload)
                .await
                .map_err(outbound_error)?;
            active.record_upload(&payload, manager);
        }
    };
    let download = async {
        loop {
            let (source, payload) = upstream.recv_from().await.map_err(outbound_error)?;
            // Each session maps to one destination; do not spoof other sources as this destination.
            if source.host.parse::<IpAddr>().ok() == Some(destination.ip())
                && source.port == destination.port()
            {
                activity.touch();
                reply.send(&payload).await.map_err(client_error)?;
                active.record_download(payload.len(), manager);
            }
        }
    };
    let expiry = async {
        loop {
            tokio::time::sleep_until(activity.last() + idle).await;
            if activity.last() + idle <= Instant::now() {
                return Ok(());
            }
        }
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
        result = expiry => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transparent_udp_counts_successful_upload_and_download() {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        let destination = remote.local_addr().unwrap();
        reply.connect(peer).await.unwrap();
        let config = hint_config();
        let manager = session::SessionManager::default();
        let descriptor = flow(&config.inbounds[0], peer, destination, Transport::Udp);
        let conn =
            session::Connection::admit(&manager, session::Backend::LinuxTransparent, descriptor);
        let conn = conn
            .forward(
                None,
                None,
                session::SelectedOutbound {
                    name: "DIRECT",
                    proxied: false,
                    quality: None,
                    outbound: Arc::new(outbound::Direct),
                },
                Target {
                    host: destination.ip().to_string(),
                    port: destination.port(),
                },
            )
            .unwrap();
        let upstream = conn.outbound.udp_session(Exit::default()).await.unwrap();
        let (sender, receiver) = mpsc::channel(1);
        let activity = Activity::new();
        let transfer = udp_transfer(
            &*upstream,
            &conn,
            &manager,
            destination,
            reply,
            receiver,
            vec![b"ping".to_vec()],
            UDP_IDLE,
            &activity,
        );
        let exchange = async {
            let mut buffer = [0; 16];
            let (count, from) = remote.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..count], b"ping");
            remote.send_to(b"pong", from).await.unwrap();
            let (count, _) = client.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..count], b"pong");
            drop(sender);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(transfer, exchange)
        })
        .await
        .unwrap();
        result.unwrap();
        conn.guard.finish("Closed");
        let snapshot = manager.snapshot();
        let [closed] = snapshot.closed.as_slice() else {
            panic!("expected exactly one closed connection");
        };
        assert_eq!((closed.upload_bytes, closed.download_bytes), (4, 4));
    }

    fn hint(name: &str, address: [u8; 4]) {
        let mut response = vec![0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        for label in name.split('.') {
            response.push(label.len() as u8);
            response.extend_from_slice(label.as_bytes());
        }
        response.extend_from_slice(&[0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
        response.extend_from_slice(&address);
        dns::Hints::global().ingest(&response);
    }

    fn hint_config() -> ProxyConfig {
        serde_json::from_value(serde_json::json!({"rules":["DOMAIN-SUFFIX,linux-hints.test,proxy","MATCH,DIRECT"],"proxies":[{"name":"proxy","type":"socks5","server":"127.0.0.1","port":1080}],"inbounds":[{"name":"linux","type":"transparent","listen":"127.0.0.1:12345","bypassMark":1}]}))
        .unwrap()
    }

    #[test]
    fn tcp_and_udp_dns_candidates_must_agree_and_preserve_original_target() {
        let config = hint_config();
        let engine = Engine::new(&config).unwrap();
        hint("single.linux-hints.test", [198, 18, 47, 1]);
        hint("first.linux-hints.test", [198, 18, 47, 2]);
        hint("second.linux-hints.test", [198, 18, 47, 2]);
        hint("proxy.linux-hints.test", [198, 18, 47, 3]);
        hint("direct.other.test", [198, 18, 47, 3]);
        for transport in [Transport::Tcp, Transport::Udp] {
            for (last, expected) in [
                (1, Route::Proxy(0)),
                (2, Route::Proxy(0)),
                (3, Route::Direct),
                (4, Route::Direct),
            ] {
                let destination = SocketAddr::from(([198, 18, 47, last], 443));
                let mut descriptor = flow(
                    &config.inbounds[0],
                    "127.0.0.1:23456".parse().unwrap(),
                    destination,
                    transport,
                );
                let (route, _) = decide(&engine, &mut descriptor);
                assert_eq!(route, expected);
                assert_eq!(
                    descriptor.domain_source,
                    (last == 1).then_some(DomainSource::Dns)
                );
                assert_eq!(
                    target_host(&descriptor, destination.ip(), route),
                    destination.ip().to_string()
                );
            }
        }
    }

    #[test]
    fn sniffed_host_overrides_dns_and_dns_hijack_keeps_priority() {
        let mut config = hint_config();
        config.dns = Some(
            serde_json::from_value(serde_json::json!({
                "upstream": [{"name":"local", "type":"udp", "server":"192.0.2.53"}],
                "hijack": ["udp:53", "tcp:53"]
            }))
            .unwrap(),
        );
        let engine = Engine::new(&config).unwrap();
        hint("blocked.linux-hints.test", [198, 18, 48, 1]);
        let destination = SocketAddr::from(([198, 18, 48, 1], 443));
        let mut descriptor = flow(
            &config.inbounds[0],
            "127.0.0.1:23456".parse().unwrap(),
            destination,
            Transport::Tcp,
        );
        apply(
            &mut descriptor,
            Inspection {
                protocol: AppProtocol::Http,
                host: Some("direct.other.test".into()),
            },
        );
        assert_eq!(decide(&engine, &mut descriptor).0, Route::Direct);
        apply(
            &mut descriptor,
            Inspection {
                protocol: AppProtocol::Tls,
                host: Some("visible.linux-hints.test".into()),
            },
        );
        let route = decide(&engine, &mut descriptor).0;
        assert_eq!(route, Route::Proxy(0));
        assert_eq!(
            target_host(&descriptor, destination.ip(), route),
            "visible.linux-hints.test"
        );
        for transport in [Transport::Tcp, Transport::Udp] {
            let mut descriptor = flow(
                &config.inbounds[0],
                "127.0.0.1:23456".parse().unwrap(),
                SocketAddr::new(destination.ip(), 53),
                transport,
            );
            assert_eq!(
                decide(&engine, &mut descriptor),
                (Route::Direct, Some("DNS"))
            );
        }
    }

    #[tokio::test]
    async fn transparent_tcp_routes_by_dns_without_sending_hint_to_proxy() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let listener = TcpListener::bind("127.0.0.47:0").await.unwrap();
            let destination = listener.local_addr().unwrap();
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["DOMAIN,connection.linux-hints.test,proxy","MATCH,REJECT"],"proxies":[{"name":"proxy","type":"http","server":"127.0.0.1","port":proxy.local_addr().unwrap().port()}],"inbounds":[{"name":"linux","type":"transparent","listen":destination.to_string(),"bypassMark":1}]})).unwrap();
            let engine = Engine::new(&config).unwrap();
            // This local integration test exercises routing, not the privileged SO_MARK path.
            config.inbounds[0].bypass_mark=None;
            hint("connection.linux-hints.test", [127, 0, 0, 47]);
            let mut client = TcpStream::connect(destination).await.unwrap();
            client.write_all(b"opaque payload").await.unwrap();
            client.shutdown().await.unwrap();
            let (incoming, peer) = listener.accept().await.unwrap();
            let relay = tokio::spawn(async move { tcp(incoming, peer, &config.inbounds[0], &engine, &Context::default()).await });
            let (mut upstream, _) = proxy.accept().await.unwrap();
            let request = http_proxy::server::accept(&mut upstream).await.unwrap();
            assert_eq!(request.target.host, destination.ip().to_string());
            assert_eq!(request.target.port, destination.port());
            upstream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.unwrap();
            let mut payload = Vec::new();
            upstream.read_to_end(&mut payload).await.unwrap();
            assert_eq!(payload, b"opaque payload");
            upstream.write_all(b"reply").await.unwrap();
            upstream.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"reply");
            relay.await.unwrap();
        }).await.unwrap();
    }

    #[tokio::test]
    async fn non_quic_datagram_is_forwarded_without_inspection_delay() {
        let (_sender, mut receiver) = mpsc::channel(1);
        let first = b"ordinary UDP payload".to_vec();

        let (inspection, initial) = inspect_quic(&mut receiver, first.clone()).await;

        assert_eq!(inspection, None);
        assert_eq!(initial, [first]);
    }

    #[tokio::test]
    async fn incomplete_quic_initial_still_routes_as_quic() {
        let (sender, mut receiver) = mpsc::channel(1);
        drop(sender);
        // ClientHello spans two Initial packets; only the first is received here.
        let first = include_bytes!(
            "../../../platform/windows-capture/src/netfilter/udp-fixtures/initial-1.bin"
        )
        .to_vec();

        let (inspection, initial) = inspect_quic(&mut receiver, first.clone()).await;

        assert_eq!(
            inspection,
            Some(Inspection {
                protocol: AppProtocol::Quic,
                host: None
            })
        );
        assert_eq!(initial, [first]);
    }

    #[tokio::test]
    async fn full_session_table_evicts_the_longest_idle_flow() {
        let mut workers = tokio::task::JoinSet::new();
        let mut sessions = HashMap::new();
        let mut activities = Vec::new();
        for port in [1u16, 2, 3] {
            let activity = Arc::new(Activity::new());
            activities.push((port, activity.clone()));
            let key: UdpKey = (
                SocketAddr::from(([192, 0, 2, 1], port)),
                SocketAddr::from(([198, 51, 100, 1], 443)),
            );
            sessions.insert(
                key,
                UdpFlow {
                    sender: mpsc::channel(1).0,
                    activity,
                    task: workers.spawn(std::future::pending::<UdpKey>()),
                },
            );
        }
        // Port 2 was active earliest, port 1 second, and port 3 most recently.
        for port in [2u16, 1, 3] {
            tokio::time::sleep(Duration::from_millis(15)).await;
            activities
                .iter()
                .find(|(p, _)| *p == port)
                .unwrap()
                .1
                .touch();
        }

        evict_idlest(&mut sessions);

        let mut remaining: Vec<_> = sessions.keys().map(|key| key.0.port()).collect();
        remaining.sort();
        assert_eq!(remaining, [1, 3]);
        let aborted = workers.join_next().await.unwrap().unwrap_err();
        assert!(aborted.is_cancelled());
    }

    async fn original_destination(ipv6: bool) {
        let bind = if ipv6 { "[::1]:0" } else { "127.0.0.1:0" };
        let listener = UdpSocket::bind(bind).await.unwrap();
        option(
            listener.as_raw_fd(),
            if ipv6 { libc::SOL_IPV6 } else { libc::SOL_IP },
            if ipv6 {
                libc::IPV6_RECVORIGDSTADDR
            } else {
                libc::IP_RECVORIGDSTADDR
            },
        )
        .unwrap();
        let client = UdpSocket::bind(bind).await.unwrap();
        let destination = listener.local_addr().unwrap();
        let mut buffer = [0u8; 32];
        // Zero-length datagrams are valid and must not be mistaken for connection closure.
        for payload in [b"hello".as_slice(), b""] {
            client.send_to(payload, destination).await.unwrap();
            let (count, peer, target) =
                tokio::time::timeout(Duration::from_secs(2), recv(&listener, &mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(target, destination);
            assert_eq!(&buffer[..count], payload);
        }
        client.send_to(&[1u8; 64], destination).await.unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), recv(&listener, &mut buffer))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // Truncation affects only the current datagram and must not break the listener.
        client.send_to(b"next", destination).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), recv(&listener, &mut buffer))
                .await
                .unwrap()
                .unwrap()
                .0,
            4
        );
    }

    #[tokio::test]
    async fn ipv4_original_destination_and_truncation() {
        original_destination(false).await;
    }

    #[tokio::test]
    async fn ipv6_original_destination_and_truncation() {
        original_destination(true).await;
    }

    #[tokio::test]
    async fn missing_original_destination_is_rejected() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(b"hello", listener.local_addr().unwrap())
            .await
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), recv(&listener, &mut [0u8; 32]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
