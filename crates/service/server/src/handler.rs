//! Common handling for explicit proxy requests: handshake, rule evaluation, outbound dialing, and TCP/UDP relay.
use super::flow_admission::{FlowAdmission, FlowPermit};
use super::*;
use outbound::link::Event as LinkEvent;
fn link_error(stage: &str, error: &outbound::Error) -> LinkEvent {
    match error {
        outbound::Error::Connect(error) => LinkEvent::failure(stage, error),
        _ => LinkEvent::failure(stage, &io::Error::other(error.to_string())),
    }
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_IDLE: Duration = Duration::from_secs(120);
const DNS_IDLE: Duration = Duration::from_secs(5);
const MAX_UDP_SESSIONS: usize = 128;

#[cfg(test)]
pub(crate) async fn handle(
    client: TcpStream,
    peer: SocketAddr,
    inbound: &InboundConfig,
    engine: &Engine,
    listeners: &[SocketAddr],
) -> io::Result<()> {
    handle_inner(client, peer, inbound, engine, listeners, None).await
}

pub(crate) async fn handle_inner(
    client: TcpStream,
    peer: SocketAddr,
    inbound: &InboundConfig,
    engine: &Engine,
    listeners: &[SocketAddr],
    live: Option<LiveEngine>,
) -> io::Result<()> {
    outbound::timing::Trace::default()
        .scope(handle_inner_traced(
            client, peer, inbound, engine, listeners, live,
        ))
        .await
}

async fn handle_inner_traced(
    client: TcpStream,
    peer: SocketAddr,
    inbound: &InboundConfig,
    engine: &Engine,
    listeners: &[SocketAddr],
    live: Option<LiveEngine>,
) -> io::Result<()> {
    // Small packets (handshake replies, interactive requests) should not wait for Nagle coalescing; enable keepalive to clear dead peers.
    let _ = outbound::configure_tcp_with_override(&client, engine.tweak().tcp_not_sent_lowat());
    let local = client.local_addr()?;
    let mut client: outbound::BoxStream = Box::new(client);
    let (client, request) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
        let request =
            outbound::timing::measure("inbound-handshake", read_request(&mut client)).await?;
        Ok::<_, io::Error>((client, request))
    })
    .await
    {
        Ok(Ok(request)) => request,
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "Proxy request timed out")),
    };
    handle_request(
        client, peer, local, inbound, engine, listeners, live, request, None, None,
    )
    .await
}

/// Common session handling after protocol decoding; the byte stream may come from TCP, QUIC, or a platform adapter.
pub(crate) async fn handle_request(
    client: outbound::BoxStream,
    peer: SocketAddr,
    local: SocketAddr,
    inbound: &InboundConfig,
    engine: &Engine,
    listeners: &[SocketAddr],
    live: Option<LiveEngine>,
    request: Request,
    telemetry: Option<&Arc<node_telemetry::Telemetry>>,
    admission: Option<&Arc<FlowAdmission>>,
) -> io::Result<()> {
    // A retained listener must also reject loops to ports added after startup.
    let current = live.as_ref().and_then(LiveEngine::listener_addresses);
    let listeners = current.as_deref().map_or(listeners, Vec::as_slice);
    let authorization = request.authorization.clone();
    // Take the reservation before polling cancellation. If the carrier
    // already reclaimed it, cancellation wins before any fallback admission.
    let reserved = request.responder.take_flow_admission();
    let opening = request.responder.take_opening_cancellation();
    tokio::select! {
        biased;
        Ok(()) = async {
            match opening {
                Some(cancel) => cancel.await,
                None => std::future::pending().await,
            }
        } => Ok(()),
        _ = async { match &authorization { Some(token) => token.cancelled().await, None => std::future::pending::<()>().await } } => Ok(()),
        result = outbound::tcp_tuning::scope_value(engine.tweak().tcp_not_sent_lowat(), Box::pin(
            handle_authorized_request(
                client, peer, local, inbound, engine, listeners, live, request, telemetry,
                admission, reserved,
            ),
        )) => result,
    }
}

async fn handle_authorized_request(
    mut client: outbound::BoxStream,
    peer: SocketAddr,
    local: SocketAddr,
    inbound: &InboundConfig,
    engine: &Engine,
    listeners: &[SocketAddr],
    live: Option<LiveEngine>,
    request: Request,
    telemetry: Option<&Arc<node_telemetry::Telemetry>>,
    admission: Option<&Arc<FlowAdmission>>,
    reserved: Option<Box<dyn std::any::Any + Send>>,
) -> io::Result<()> {
    let mut permit = if let Some(reserved) = reserved {
        Some(
            *reserved
                .downcast::<FlowPermit>()
                .map_err(|_| io::Error::other("invalid pre-admitted flow token"))?,
        )
    } else if let Some(admission) = admission {
        admission.admit(request.user_id.as_deref(), request.authorization.as_ref())
    } else {
        None
    };
    if let Some(admission) = admission {
        let is_cable = request.protocol == inbound::InboundProtocol::CageCable;
        if is_cable || permit.is_some() {
            let hint = if is_cable {
                admission.current_load_hint()
            } else {
                admission.load_hint()
            };
            request.responder.report_load_hint(hint);
        }
        if permit.is_none() {
            return tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                request.responder.reject_overload(&mut *client),
            )
            .await?;
        }
    }
    let exit = live
        .as_ref()
        .map_or_else(Exit::default, LiveEngine::inbound_exit);
    let bind = matches!(&request.kind, Kind::Bind);
    let mut fixed_udp = None;
    let (initial_upload, completion) = match request.kind {
        Kind::Datagrams(acceptor) if acceptor.bind_before_open() => {
            fixed_udp = Some(acceptor);
            (Vec::new(), Completion::Bidirectional)
        }
        Kind::Datagrams(acceptor) => {
            return Box::pin(handle_udp(
                client,
                peer,
                local,
                inbound,
                engine,
                listeners,
                acceptor,
                request.protocol,
                request.user_id,
                live,
                telemetry,
                permit.as_mut(),
            ))
            .await;
        }
        Kind::Tcp {
            initial_upload,
            completion,
        } => (initial_upload, completion),
        Kind::Bind => (Vec::new(), Completion::Bidirectional),
    };
    if is_local_listener(&request.target, listeners) {
        reject(&mut client, &*request.responder, true).await?;
        return Ok(());
    }
    let domain = request
        .target
        .host
        .parse::<IpAddr>()
        .is_err()
        .then(|| request.target.host.clone());
    let flow = FlowDescriptor {
        source_mac: None,
        route_trace: None,
        id: 0,
        transport: if fixed_udp.is_some() {
            Transport::Udp
        } else {
            Transport::Tcp
        },
        source: Some(Endpoint {
            host: peer.ip().to_string(),
            port: peer.port(),
        }),
        destination: Endpoint {
            host: request.target.host.clone(),
            port: request.target.port,
        },
        domain_source: domain.as_ref().map(|_| DomainSource::Inbound),
        query_domain: None,
        tags: Default::default(),
        protocol: None,
        domain,
        application: None,
        network: NetworkContext {
            interface: None,
            interface_type: None,
            service: None,
            is_bound: None,
        },
        inbound: Some(InboundContext {
            user_id: request.user_id.clone(),
            name: inbound.name.clone(),
            proto: request.protocol,
            port: inbound
                .listen
                .first()
                .map_or(local.port(), SocketAddr::port),
        }),
    };
    let manager = session::SessionManager::global();
    let mut conn = session::Connection::admit(manager, session::Backend::Mixed, flow);
    let span = conn.timing().span("rule");
    let (route, rule) = engine.decide_with_metadata(conn.descriptor_mut());
    let identity = engine.rule_identity(rule);
    span.complete();
    let mut connection = ConnectionLog {
        transport: if fixed_udp.is_some() { "UDP" } else { "TCP" },
        source: peer,
        host: request.target.host.clone(),
        address: None,
        process: None,
        port: request.target.port,
        inbound: inbound.name.clone(),
        rule: rule.map(str::to_owned),
        outbound: "REJECT".into(),
    };
    if route == Route::Block {
        connection.rejected();
        conn.reject(rule, identity);
        reject(&mut client, &*request.responder, true).await?;
        return Ok(());
    }
    if bind && !matches!(route, Route::Direct | Route::Pass) {
        conn.reject(rule, identity);
        return request
            .responder
            .connect_failed(&mut client, io::ErrorKind::Unsupported)
            .await;
    }
    let bind_flow = bind.then(|| conn.descriptor().clone());
    // Explicit proxies cannot hand PASS back to the OS, so this inbound connects directly to the target.
    let Some(engine::Selected {
        quality,
        outbound,
        name: outbound_name,
        proxied,
    }) = engine.select(route)
    else {
        conn.fail(rule, identity, "Outbound failed", "Proxy not found".into());
        request
            .responder
            .report(LinkEvent::failure(
                "route",
                &io::Error::new(io::ErrorKind::NotFound, "Proxy not found"),
            ))
            .await?;
        return request
            .responder
            .proxy_unavailable(&mut client)
            .await;
    };
    connection.outbound = outbound_name.to_owned();
    let Some(conn) = conn.forward(
        rule,
        identity,
        session::SelectedOutbound {
            name: outbound_name,
            proxied,
            quality,
            outbound: user_limited_outbound(outbound, request.user_id.as_deref()),
        },
        request.target,
    ) else {
        return Ok(());
    };
    if let Some(open) = fixed_udp {
        let idle = engine.tweak().udp_idle_timeout(UDP_IDLE);
        return relay_fixed_udp(
            conn,
            &mut connection,
            client,
            &*request.responder,
            open,
            inbound::DatagramContext { listen: inbound.listen.first().copied().unwrap_or(local), peer, local },
            exit,
            engine.tweak().connect_timeout(),
            idle,
            listeners,
            telemetry,
            permit.as_mut(),
        )
        .await;
    }
    let active = &conn.guard.connection;
    let endpoint = format!("{}:{}", conn.target.host, conn.target.port);
    let connect_started = tokio::time::Instant::now();
    let connect_timeout = engine.tweak().connect_timeout();
    let mut dial = permit.as_ref().map(FlowPermit::begin_dial);
    let mut bound_peer = None;
    // Cable exposes validated application bytes before confirmation. Other
    // inbounds may still have protocol framing in their pending read buffer.
    let pipeline_upload = request.protocol == InboundProtocol::CageCable;
    // Opt-in early CONNECT reply for explicit proxy tunnels; keeps
    // ConfirmBeforeSuccess by default and never affects direct or chain hops.
    let optimistic_connect = inbound.optimistic_connect.unwrap_or(false)
        && proxied
        && !bind
        && completion == Completion::Bidirectional
        && matches!(
            request.protocol,
            InboundProtocol::Socks5 | InboundProtocol::Http
        );
    let pending_limit = request.responder.pending_upload_limit();
    let mut pending_upload = Vec::new();
    let upstream = if let Some(flow) = bind_flow {
        let result = tokio::select! {
            biased;
            _ = active.cancelled() => {
                conn.guard.cancel();
                return Ok(());
            }
            result = accept_bind(&mut client, local, &conn.target, connect_timeout, |peer| {
                let target = Target { host: peer.ip().to_canonical().to_string(), port: peer.port() };
                if is_local_listener(&target, listeners) {
                    return false;
                }
                let mut flow = flow.clone();
                flow.destination = Endpoint { host: target.host, port: target.port };
                matches!(engine.decide_with_metadata(&mut flow).0, Route::Direct | Route::Pass)
            }) => result,
        };
        match result {
            Ok((stream, peer)) => {
                bound_peer = Some(peer);
                let stream: outbound::BoxStream = Box::new(stream);
                let stream = match request
                    .user_id
                    .as_deref()
                    .and_then(inbound::users::rate_limiter)
                {
                    Some(limiter) => limiter.stream(stream),
                    None => stream,
                };
                Ok(outbound::Connected {
                    io: stream,
                    info: Default::default(),
                })
            }
            Err(error) => Err(session::relay::ConnectError::Outbound(
                outbound::Error::Connect(error),
            )),
        }
    } else {
        let connect = async {
            if pipeline_upload || optimistic_connect {
                session::relay::connect_tcp_pending_with_initial(
                    active,
                    &*conn.outbound,
                    &conn.target,
                    exit,
                    &initial_upload,
                    connect_timeout,
                )
                .await
            } else {
                session::relay::connect_tcp_with_initial(
                    active,
                    &*conn.outbound,
                    &conn.target,
                    exit,
                    &initial_upload,
                    connect_timeout,
                )
                .await
            }
        };
        tokio::select! {
            biased;
            _ = active.cancelled() => {
                drop(dial);
                conn.guard.cancel();
                reject(&mut client, &*request.responder, false).await?;
                return Ok(());
            }
            error = read_pending_upload(&mut client, &mut pending_upload, initial_upload.len(), &*request.responder) => {
                return finish_pending_upload_error(&mut client, &*request.responder, error).await;
            }
            result = connect => result,
        }
    };
    let mut dial_report = inbound::TcpDialReport::default();
    let measure_dial = request.responder.wants_tcp_dial_report() && !proxied;
    if measure_dial {
        let snapshot = active.timing.snapshot();
        dial_report.dns = resolve_duration(&snapshot);
        if snapshot
            .stages
            .iter()
            .any(|stage| stage.name == "tcp-connect")
            || dial_report.dns.is_none()
        {
            dial_report.connect = Some(connect_started.elapsed().saturating_sub(dial_report.dns.unwrap_or_default()));
        }
        dial_report.peer = upstream.as_ref().ok().and_then(|up| up.info.peer_addr());
        request.responder.tcp_dial_report(dial_report);
    }
    let upstream = match upstream {
        Ok(upstream) => upstream,
        failure => {
            drop(dial);
            let (reason, error, event, kind) = match failure {
                Err(session::relay::ConnectError::Outbound(error)) => {
                    connection.connect_failed(&error);
                    (
                        "Outbound failed",
                        format!("TCP outbound initialization failed for {endpoint} (outbound {outbound_name}): {error}"),
                        link_error("connect", &error),
                        match error {
                            outbound::Error::Connect(error) => error.kind(),
                            outbound::Error::InvalidTarget => io::ErrorKind::InvalidInput,
                            outbound::Error::Unsupported => io::ErrorKind::Unsupported,
                            _ => io::ErrorKind::Other,
                        },
                    )
                }
                _ => {
                    connection.connect_timed_out(connect_timeout);
                    (
                        "Outbound timed out",
                        format!(
                            "TCP outbound initialization timed out for {endpoint} (outbound {outbound_name}): after {}s",
                            connect_timeout.as_secs_f64()
                        ),
                        LinkEvent::failure(
                            "connect",
                            &io::Error::new(io::ErrorKind::TimedOut, "Target connection timed out"),
                        ),
                        io::ErrorKind::TimedOut,
                    )
                }
            };
            conn.guard.fail(reason, error);
            request.responder.report(event).await?;
            if !bind || kind != io::ErrorKind::UnexpectedEof {
                request.responder.connect_failed(&mut client, kind).await?;
            }
            return Ok(());
        }
    };
    if pending_limit.is_some() && is_listener_peer(upstream.info.peer_addr(), listeners) {
        conn.guard.fail("Blocked", "Connecting to local listener port is not allowed");
        return reject(&mut client, &*request.responder, true).await;
    }
    if pending_limit.is_some()
        && let Some(tcp) = (&*upstream.io as &dyn std::any::Any).downcast_ref::<TcpStream>()
    {
        let _ =
            outbound::configure_tcp_relay_with_override(tcp, engine.tweak().tcp_not_sent_lowat());
    }
    let bound = bound_peer.or_else(|| upstream.info.local_addr());
    let remote_confirm = upstream.info.take_remote_confirm();
    let (sync_confirm, deferred_confirm) = if optimistic_connect {
        (None, remote_confirm)
    } else {
        (remote_confirm, None)
    };
    let initial_consumed = upstream.info.initial_upload_consumed();
    let relay_buffer = request
        .responder
        .relay_buffer_size()
        .or(upstream.info.relay_buffer_size());
    active.set_connection_info(upstream.info);
    let mut upstream = Tagged::new(upstream.io, Side::Outbound);
    let mut initial_written = if initial_consumed {
        initial_upload.len()
    } else {
        0
    };
    if initial_consumed && !initial_upload.is_empty() {
        active.record_upload(&initial_upload, manager);
    }
    // Initial payload not yet submitted during stream setup can be written before awaiting next-hop confirmation.
    if initial_written < initial_upload.len() && sync_confirm.is_some() {
        if let Err(error) = upstream.write_all(&initial_upload).await {
            drop(dial);
            let err = outbound::Error::Connect(error);
            connection.connect_failed(&err);
            conn.guard.fail(
                "Outbound failed",
                format!("TCP first-packet pipelined write failed for {endpoint} (outbound {outbound_name}): {err}"),
            );
            request
                .responder
                .report(link_error("connect", &err))
                .await?;
            reject(&mut client, &*request.responder, false).await?;
            return Ok(());
        }
        active.record_upload(&initial_upload, manager);
        initial_written = initial_upload.len();
    }
    // Keep the inbound success response gated on the next hop, even when its
    // transport accepts early application bytes, unless optimisticConnect was
    // explicitly enabled for this local/explicit CONNECT inbound.
    if let Some(confirm) = sync_confirm {
        let confirmed = tokio::select! {
            biased;
            _ = active.cancelled() => {
                drop(dial);
                conn.guard.cancel();
                reject(&mut client, &*request.responder, false).await?;
                return Ok(());
            }
            error = async {
                if pipeline_upload {
                    forward_cable_upload(&mut *client, &mut upstream, &mut pending_upload, |bytes| {
                        active.record_upload(bytes, manager);
                    }).await
                } else {
                    read_pending_upload(&mut *client, &mut pending_upload, initial_upload.len(), &*request.responder).await
                }
            } => {
                if connection::side(&error) == Some(Side::Outbound) {
                    Ok(Ok(Err(error)))
                } else {
                    return finish_pending_upload_error(&mut client, &*request.responder, error).await;
                }
            }
            res = tokio::time::timeout(connect_timeout, confirm) => res,
        };
        if measure_dial {
            dial_report.connect = Some(connect_started.elapsed().saturating_sub(dial_report.dns.unwrap_or_default()));
            request.responder.tcp_dial_report(dial_report);
        }
        match confirmed {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(io_err))) => {
                drop(dial);
                let kind = io_err.kind();
                let err = outbound::Error::Connect(io_err);
                connection.connect_failed(&err);
                conn.guard.fail(
                    "Outbound failed",
                    format!("TCP remote target connect failed for {endpoint} (outbound {outbound_name}): {err}"),
                );
                request
                    .responder
                    .report(link_error("connect", &err))
                    .await?;
                if pending_limit.is_some() {
                    request.responder.connect_failed(&mut client, kind).await?;
                } else {
                    reject(&mut client, &*request.responder, false).await?;
                }
                return Ok(());
            }
            Ok(Err(_)) => {
                drop(dial);
                let err = outbound::Error::Connect(io::Error::from(io::ErrorKind::UnexpectedEof));
                connection.connect_failed(&err);
                conn.guard.fail(
                    "Outbound failed",
                    format!("TCP remote connect interrupted for {endpoint} (outbound {outbound_name})"),
                );
                request
                    .responder
                    .report(link_error("connect", &err))
                    .await?;
                if pending_limit.is_some() {
                    request
                        .responder
                        .connect_failed(&mut client, io::ErrorKind::UnexpectedEof)
                        .await?;
                } else {
                    reject(&mut client, &*request.responder, false).await?;
                }
                return Ok(());
            }
            Err(_) => {
                drop(dial);
                connection.connect_timed_out(connect_timeout);
                conn.guard.fail(
                    "Outbound timed out",
                    format!("TCP remote target connect timed out for {endpoint} (outbound {outbound_name})"),
                );
                request
                    .responder
                    .report(LinkEvent::failure(
                        "connect",
                        &io::Error::new(io::ErrorKind::TimedOut, "Target connection timed out"),
                    ))
                    .await?;
                if pending_limit.is_some() {
                    request
                        .responder
                        .connect_failed(&mut client, io::ErrorKind::TimedOut)
                        .await?;
                } else {
                    reject(&mut client, &*request.responder, false).await?;
                }
                return Ok(());
            }
        }
    }
    if deferred_confirm.is_none() {
        drop(dial.take());
        connection.connected(connect_started.elapsed());
        manager.mark_connected(active.id);
    }
    let _telemetry = telemetry.map(|telemetry| telemetry.track(active.clone(), peer.ip()));
    let responded = async {
        let initial_download = if request.responder.supports_first_packet() {
            use std::pin::Pin;
            use std::task::Poll;
            use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
            if initial_written < initial_upload.len() {
                let n = std::future::poll_fn(|cx| {
                    Poll::Ready(
                        match Pin::new(&mut upstream)
                            .poll_write(cx, &initial_upload[initial_written..])
                        {
                            Poll::Ready(res) => res,
                            Poll::Pending => Ok(0),
                        },
                    )
                })
                .await?;
                active.record_upload(
                    &initial_upload[initial_written..initial_written + n],
                    manager,
                );
                initial_written += n;
            }
            // A single nonblocking read; never delay OPEN_OK waiting for an upstream banner.
            let mut buf = [0u8; 16 * 1024];
            let mut read = ReadBuf::new(&mut buf);
            std::future::poll_fn(|cx| {
                Poll::Ready(match Pin::new(&mut upstream).poll_read(cx, &mut read) {
                    Poll::Ready(result) => result,
                    Poll::Pending => Ok(()),
                })
            })
            .await?;
            let banner = read.filled().to_vec();
            let banner_len = banner.len();
            request
                .responder
                .connected_with_initial_download(&mut client, bound, banner)
                .await
                .map_err(|error| connection::tag(error, Side::Client))?;
            banner_len
        } else {
            request
                .responder
                .connected_with_upstream(&mut *client, bound, &mut upstream)
                .await
                .map_err(|error| connection::tag(error, Side::Client))?
        };
        if initial_download != 0 {
            active.record_download(initial_download, manager);
        }
        Ok::<(), io::Error>(())
    };
    let respond_result = tokio::select! {
        biased;
        _ = active.cancelled() => {
            drop(dial);
            conn.guard.cancel();
            return Ok(());
        }
        result = responded => result,
    };
    if let Err(error) = respond_result {
        drop(dial);
        if connection::side(&error) == Some(Side::Outbound) {
            let _ = request
                .responder
                .report(LinkEvent::failure("transfer", &error))
                .await;
        }
        connection.relay_failed(&error);
        conn.guard.fail(
            "Transfer interrupted",
            format!("TCP relay failed for {endpoint} (outbound {outbound_name}): {error}"),
        );
        drop(upstream);
        drop(_telemetry);
        drop(permit);
        request.responder.flow_completed(false);
        return Ok(());
    }
    if deferred_confirm.is_none()
        && let Some(permit) = &mut permit
    {
        permit.activate();
    }
    let relayed = async {
        if initial_written < initial_upload.len() {
            upstream
                .write_all(&initial_upload[initial_written..])
                .await?;
            active.record_upload(&initial_upload[initial_written..], manager);
        }
        #[cfg(target_os = "linux")]
        if completion == Completion::Bidirectional {
            if let Some(pipe_size) = request.responder.kernel_tls_pipe_size() {
                transport::ktls::offload_with_tcp_lowat(
                    &mut client,
                    pipe_size,
                    request.responder.kernel_tls_tcp_not_sent_lowat(),
                )
                .await
                .map_err(|error| connection::tag(error, Side::Client))?;
            }
            if let Some(relay) = crate::splice::relay_tls(
                &*client,
                &**upstream.inner(),
                &pending_upload,
                active,
                manager,
            ) {
                relay.await?;
                return Ok(false);
            }
        }
        #[cfg(target_os = "linux")]
        let client = transport::ktls::with_read_prefix(client, pending_upload);
        #[cfg(not(target_os = "linux"))]
        let client = outbound::with_read_prefix(client, pending_upload);
        let mut client = request.responder.prepare_relay(client);
        #[cfg(target_os = "linux")]
        if completion == Completion::Bidirectional
            && (crate::splice::can_offload_shaped(&*client)
                || crate::splice::can_offload_shaped(&**upstream.inner()))
        {
            return crate::splice::relay_shaped(
                &mut client,
                upstream.inner_mut(),
                active,
                manager,
                relay_buffer,
            )
            .await;
        }
        let mut client = Tagged::new(
            session::TrackedStream::new(&mut client, active.clone(), manager),
            Side::Client,
        );
        if completion == Completion::Response {
            inbound::relay_response(
                client,
                &mut upstream,
                request.responder.download_buffer_size(),
            )
            .await?;
            Ok(false)
        } else {
            let size = relay_buffer.unwrap_or(session::relay::RELAY_BUFFER);
            let result = outbound::relay::copy_bidirectional_until(
                &mut client,
                &mut upstream,
                size,
                size,
                outbound::relay::HALF_CLOSE_IDLE,
                |_, _| false,
            )
            .await?;
            Ok::<bool, io::Error>(matches!(result, outbound::relay::RelayOutcome::Complete(_)))
        }
    };
    let result = if let Some(confirm) = deferred_confirm {
        tokio::select! {
            biased;
            _ = active.cancelled() => {
                drop(dial);
                conn.guard.cancel();
                return Ok(());
            }
            result = session::relay::relay_with_confirmation(
                Some(confirm),
                connect_started + connect_timeout,
                relayed,
                || {
                    drop(dial.take());
                    if let Some(permit) = &mut permit {
                        permit.activate();
                    }
                    connection.connected(connect_started.elapsed());
                    manager.mark_connected(active.id);
                },
            ) => result,
        }
    } else {
        tokio::select! {
            biased;
            _ = active.cancelled() => {
                conn.guard.cancel();
                return Ok(());
            }
            result = relayed => result.map_err(session::relay::PendingRelayError::Transfer),
        }
    };
    drop(dial);
    let clean = matches!(result, Ok(true));
    let completion_owner = active.clone();
    match result {
        Ok(_) => conn.guard.finish("Closed"),
        Err(session::relay::PendingRelayError::Confirm(error)) => {
            if error.kind() == io::ErrorKind::TimedOut {
                connection.connect_timed_out(connect_timeout);
                conn.guard.fail(
                    "Outbound timed out",
                    format!(
                        "TCP remote target connect timed out for {endpoint} (outbound {outbound_name})"
                    ),
                );
                let _ = request
                    .responder
                    .report(LinkEvent::failure(
                        "connect",
                        &io::Error::new(io::ErrorKind::TimedOut, "Target connection timed out"),
                    ))
                    .await;
            } else {
                let err = outbound::Error::Connect(error);
                connection.connect_failed(&err);
                conn.guard.fail(
                    "Outbound failed",
                    format!(
                        "TCP remote target connect failed for {endpoint} (outbound {outbound_name}): {err}"
                    ),
                );
                let _ = request.responder.report(link_error("connect", &err)).await;
            }
        }
        Err(session::relay::PendingRelayError::Transfer(error)) => {
            if connection::side(&error) == Some(Side::Outbound) {
                let _ = request
                    .responder
                    .report(LinkEvent::failure("transfer", &error))
                    .await;
            }
            connection.relay_failed(&error);
            conn.guard.fail(
                "Transfer interrupted",
                format!("TCP relay failed for {endpoint} (outbound {outbound_name}): {error}"),
            );
        }
    }
    drop(upstream);
    drop(_telemetry);
    drop(permit);
    if clean {
        completion_owner.mark_flow_complete();
    }
    request.responder.flow_completed(clean);
    Ok(())
}

fn resolve_duration(snapshot: &outbound::timing::Snapshot) -> Option<Duration> {
    let dns_ms = snapshot
        .stages
        .iter()
        .filter(|stage| stage.name == "resolve")
        .map(|stage| stage.duration_ms)
        .reduce(|a, b| a + b)?;
    Some(Duration::from_secs_f64(dns_ms / 1000.0))
}

fn is_listener_peer(peer: Option<SocketAddr>, listeners: &[SocketAddr]) -> bool {
    peer.is_some_and(|peer| {
        is_local_listener(
            &Target {
                host: peer.ip().to_canonical().to_string(),
                port: peer.port(),
            },
            listeners,
        )
    })
}

#[allow(clippy::too_many_arguments)]
async fn relay_fixed_udp(
    conn: session::ForwardingConnection<'_>,
    log: &mut ConnectionLog,
    mut client: outbound::BoxStream,
    responder: &dyn inbound::Responder,
    acceptor: Box<dyn inbound::DatagramAcceptor>,
    context: inbound::DatagramContext,
    exit: Exit,
    connect_timeout: Duration,
    idle: Duration,
    listeners: &[SocketAddr],
    telemetry: Option<&Arc<node_telemetry::Telemetry>>,
    permit: Option<&mut FlowPermit>,
) -> io::Result<()> {
    let active = &conn.guard.connection;
    let started = std::time::Instant::now();
    let dial = permit.as_deref().map(FlowPermit::begin_dial);
    // Take only bytes immediately available with OPEN. A sender that waits
    // for admission before sending its first packet must never block setup.
    let mut prefix = Vec::new();
    tokio::select! {
        biased;
        _ = active.cancelled() => { conn.guard.cancel(); return Ok(()); }
        error = read_pending_upload(&mut client, &mut prefix, 0, responder) => {
            return finish_pending_upload_error(&mut client, responder, error).await;
        }
        _ = std::future::ready(()) => {}
    }
    let first = match acceptor.initial_datagram(&prefix) {
        Ok(first) => first,
        Err(error) => return finish_pending_upload_error(&mut client, responder, error).await,
    };
    let initial_payload = first.as_ref().map(|d| prefix[d.payload.clone()].to_vec());
    let setup = match &initial_payload {
        Some(payload) => conn.outbound.connect_udp_with_initial(
            outbound::UdpAssociation::Fixed, &conn.target, exit, payload,
        ),
        None => conn.outbound.connect_udp_target(&conn.target, exit),
    };
    let upstream = tokio::select! {
        biased;
        _ = active.cancelled() => { conn.guard.cancel(); return Ok(()); }
        error = read_pending_upload(&mut client, &mut prefix, 0, responder) => {
            return finish_pending_upload_error(&mut client, responder, error).await;
        }
        result = session::relay::connect_udp(active, connect_timeout, setup) => result,
    };
    drop(dial);
    let report = inbound::TcpDialReport {
        dns: resolve_duration(&active.timing.snapshot()),
        peer: upstream
            .as_ref()
            .ok()
            .and_then(|result| result.info.peer_addr()),
        ..Default::default()
    };
    responder.tcp_dial_report(report);
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(session::relay::ConnectError::Outbound(error)) => {
            log.connect_failed(&error);
            let kind = match &error {
                outbound::Error::Connect(error) => error.kind(),
                outbound::Error::Unsupported => io::ErrorKind::Unsupported,
                outbound::Error::InvalidTarget => io::ErrorKind::InvalidInput,
                _ => io::ErrorKind::Other,
            };
            conn.guard.fail("Outbound failed", error.to_string());
            responder.report(link_error("connect", &error)).await?;
            return responder.connect_failed(&mut client, kind).await;
        }
        Err(session::relay::ConnectError::Timeout) => {
            log.connect_timed_out(connect_timeout);
            conn.guard.fail("Outbound timed out", "UDP association timed out");
            return responder
                .connect_failed(&mut client, io::ErrorKind::TimedOut)
                .await;
        }
    };
    if is_listener_peer(report.peer, listeners) {
        conn.guard.fail("Blocked", "Connecting to local listener port is not allowed");
        return reject(&mut client, responder, true).await;
    }
    let manager = session::SessionManager::global();
    log.connected(started.elapsed());
    if upstream.info.initial_upload_consumed() && let Some(first) = first {
        active.record_upload(&prefix[first.payload], manager);
        prefix.drain(..first.frame_end);
        acceptor.consume_initial_datagram();
    }
    active.set_connection_info(upstream.info);
    manager.mark_connected(active.id);
    let _telemetry = telemetry.map(|telemetry| telemetry.track(active.clone(), log.source.ip()));
    let downstream = acceptor.open(outbound::with_read_prefix(client, prefix), context).await?;
    if let Some(permit) = permit {
        permit.activate();
    }
    let upstream = upstream.io;
    let activity = outbound::relay::Activity::new();
    let upload = async {
        loop {
            let (_, payload) = match downstream.recv_from().await {
                Err(error) if downstream.supports_half_close() && error.kind() == io::ErrorKind::UnexpectedEof => {
                    // The peer finished uploading. Its last datagrams can still receive replies.
                    return std::future::pending::<io::Result<()>>().await;
                }
                result => result?,
            };
            upstream.send_to(&conn.target, &payload).await?;
            active.record_upload(&payload, manager);
            activity.touch();
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };
    let download = async {
        loop {
            let (_, payload) = upstream.recv_from().await?;
            downstream.send_to(&conn.target, &payload).await?;
            active.record_download(payload.len(), manager);
            activity.touch();
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };
    let result = tokio::select! {
        biased;
        _ = active.cancelled() => { conn.guard.cancel(); return Ok(()); }
        result = upload => result,
        result = download => result,
        _ = activity.wait_idle(idle) => Ok(()),
    };
    if result.is_ok() {
        downstream.shutdown_send().await?;
    }
    match result {
        Ok(()) => conn.guard.finish("Closed"),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => conn.guard.finish("Closed"),
        Err(error) => {
            log.relay_failed(&error);
            conn.guard.fail("Transfer interrupted", error.to_string());
        }
    }
    Ok(())
}

// Cable supplies validated application bytes even while its OPEN is pending.
// The next hop enforces its own byte and unit limits through write backpressure.
// Confirmation can cancel either await. Only the unwritten suffix must enter
// the normal relay via with_read_prefix, where it is accounted exactly once.
async fn forward_cable_upload(
    client: &mut dyn outbound::Stream,
    upstream: &mut (impl tokio::io::AsyncWrite + Unpin),
    pending: &mut Vec<u8>,
    mut record: impl FnMut(&[u8]),
) -> io::Error {
    let result: io::Result<()> = async {
        pending.reserve(8192);
        while client.read_buf(pending).await? != 0 {
            while !pending.is_empty() {
                let n = upstream.write(pending).await?;
                if n == 0 {
                    return Err(connection::tag(
                        io::ErrorKind::WriteZero.into(),
                        Side::Outbound,
                    ));
                }
                record(&pending[..n]);
                pending.drain(..n);
            }
            // A pending Wire flow can accept a record before its socket drains.
            // Make progress even if the caller waits for a reply after this chunk.
            upstream.flush().await?;
        }
        upstream.shutdown().await
    }
    .await;
    match result {
        Err(error) => error,
        Ok(()) => std::future::pending().await,
    }
}

// Read through the budget plus one byte so an overrun fails while dialing.
async fn read_pending_upload(
    stream: &mut dyn outbound::Stream,
    pending: &mut Vec<u8>,
    initial_len: usize,
    responder: &dyn inbound::Responder,
) -> io::Error {
    if let Some(limit) = responder.pending_upload_limit() {
        let mut buf = [0; 8192];
        loop {
            let Some(available) = limit.checked_sub(initial_len + pending.len()) else {
                return io::Error::new(io::ErrorKind::InvalidData, "Pre-dial payload exceeded limit");
            };
            let read_len = buf.len().min(available + 1);
            match stream.read(&mut buf[..read_len]).await {
                Ok(0) => break,
                Ok(len) if len <= available => {
                    let required = pending.len() + len;
                    if pending.capacity() < required {
                        let capacity = (pending.capacity() * 2)
                            .max(required)
                            .min(limit - initial_len);
                        pending.reserve_exact(capacity - pending.len());
                    }
                    pending.extend_from_slice(&buf[..len]);
                    if let Err(error) = responder.validate_pending_upload(pending) {
                        return error;
                    }
                }
                Ok(_) => return io::Error::new(io::ErrorKind::InvalidData, "Pre-dial payload exceeded limit"),
                Err(error) => return error,
            }
        }
    }
    std::future::pending().await
}

async fn finish_pending_upload_error(
    client: &mut dyn outbound::Stream,
    responder: &dyn inbound::Responder,
    error: io::Error,
) -> io::Result<()> {
    if error.kind() == io::ErrorKind::InvalidData {
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            responder.connect_failed(client, error.kind()),
        )
        .await??;
    }
    Err(error)
}

async fn accept_bind(
    client: &mut outbound::BoxStream,
    local: SocketAddr,
    target: &Target,
    connect_timeout: Duration,
    allowed: impl Fn(SocketAddr) -> bool,
) -> io::Result<(TcpStream, SocketAddr)> {
    use tokio::io::AsyncReadExt;

    let listener = tokio::time::timeout(
        connect_timeout,
        socks5::server::BindListener::listen(local, target),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)??;
    socks5::server::reply(
        client,
        socks5::server::Reply::Succeeded,
        Some(listener.local_addr()?),
    )
    .await?;
    let mut byte = [0];
    tokio::select! {
        biased;
        read = client.read(&mut byte) => {
            let error = if read? == 0 { io::ErrorKind::UnexpectedEof } else { io::ErrorKind::InvalidData };
            Err(error.into())
        }
        result = tokio::time::timeout(Duration::from_secs(60), listener.accept(allowed)) => {
            result.map_err(|_| io::ErrorKind::TimedOut)?
        }
    }
}

async fn handle_udp(
    control: outbound::BoxStream,
    peer: SocketAddr,
    local: SocketAddr,
    inbound: &InboundConfig,
    engine: &Engine,
    listeners: &[SocketAddr],
    acceptor: Box<dyn inbound::DatagramAcceptor>,
    protocol: InboundProtocol,
    user_id: Option<String>,
    live: Option<LiveEngine>,
    telemetry: Option<&Arc<node_telemetry::Telemetry>>,
    mut permit: Option<&mut FlowPermit>,
) -> io::Result<()> {
    let mut listen = inbound.listen.first().copied().unwrap_or(local);
    listen.set_port(0);
    let relay = acceptor
        .open(
            control,
            inbound::DatagramContext {
                listen,
                peer,
                local,
            },
        )
        .await?;
    let relay_addr = relay.local_addr()?;
    if let Some(permit) = &mut permit {
        permit.activate();
    }
    let manager = session::SessionManager::global();
    let mut sessions: HashMap<UdpSessionKey, UdpEntry> = HashMap::new();
    let mut receivers = tokio::task::JoinSet::new();
    let mut upload_closed = false;
    while !upload_closed || !sessions.is_empty() {
        let next_expiry = next_udp_expiry(&sessions);
        let received = tokio::select! {
            biased;
            completed = receivers.join_next(), if !receivers.is_empty() => {
                if let Some(Ok(key)) = completed { sessions.remove(&key); }
                continue;
            }
            _ = async {
                if let Some(deadline) = next_expiry {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if next_expiry.is_some() => {
                evict_expired_udp(&mut sessions, manager);
                continue;
            }
            result = relay.recv_from(), if !upload_closed => match result {
                Ok(received) => received,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    if !relay.supports_half_close() { break; }
                    upload_closed = true;
                    continue;
                }
                Err(error) => return Err(error),
            },
        };
        let (target, payload) = received;
        let source = relay.source_addr().expect("valid datagram must have client source address");
        if is_local_listener(&target, listeners) || is_local_listener(&target, &[relay_addr]) {
            if relay.wants_timing() {
                let trace = outbound::timing::current().unwrap_or_default();
                let _ = trace
                    .scope(outbound::timing::measure("outbound", async {
                        Err::<(), _>(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Connecting to local listener port is not allowed",
                        ))
                    }))
                    .await;
                trace.finish();
                let _ = relay.report_timing(&target, &trace, true).await;
            }
            relay
                .report(
                    &target,
                    LinkEvent::failure(
                        "policy",
                        &io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Connecting to local listener port is not allowed",
                        ),
                    ),
                )
                .await?;
            continue;
        }
        // Subsequent datagrams to the same target only look up the session; flow metadata is built only when creating a session.
        let key = target;
        let target = &key;
        let mut initial_consumed = false;
        if !sessions.contains_key(target) {
            evict_expired_udp(&mut sessions, manager);
            while sessions.len() >= MAX_UDP_SESSIONS {
                if !evict_idlest_udp(&mut sessions, manager) {
                    break;
                }
            }
            let domain = target
                .host
                .parse::<IpAddr>()
                .is_err()
                .then(|| target.host.clone());
            let flow = FlowDescriptor {
                source_mac: None,
                route_trace: None,
                id: 0,
                transport: Transport::Udp,
                source: Some(Endpoint {
                    host: peer.ip().to_string(),
                    port: source.port(),
                }),
                destination: Endpoint {
                    host: target.host.clone(),
                    port: target.port,
                },
                domain_source: domain.as_ref().map(|_| DomainSource::Inbound),
                query_domain: None,
                tags: Default::default(),
                protocol: None,
                domain,
                application: None,
                network: NetworkContext {
                    interface: None,
                    interface_type: None,
                    service: None,
                    is_bound: None,
                },
                inbound: Some(InboundContext {
                    user_id: user_id.clone(),
                    name: inbound.name.clone(),
                    proto: protocol,
                    port: inbound
                        .listen
                        .first()
                        .map_or(local.port(), SocketAddr::port),
                }),
            };
            let current = live.as_ref().map(|live| live.snapshot().engine);
            let engine = current.as_deref().unwrap_or(engine);
            let mut conn = session::Connection::admit(manager, session::Backend::Mixed, flow);
            let span = conn.timing().span("rule");
            let (route, rule) = engine.decide_with_metadata(conn.descriptor_mut());
            let identity = engine.rule_identity(rule);
            span.complete();
            let mut connection = ConnectionLog {
                transport: "UDP",
                source,
                host: target.host.clone(),
                address: None,
                process: None,
                port: target.port,
                inbound: inbound.name.clone(),
                rule: rule.map(str::to_owned),
                outbound: "REJECT".into(),
            };
            let connect_timeout = engine.tweak().connect_timeout();
            let base_idle = engine.tweak().udp_idle_timeout(UDP_IDLE);
            let idle = if target.port == 53 {
                DNS_IDLE.min(base_idle)
            } else {
                base_idle
            };
            let Some(engine::Selected {
                quality,
                outbound,
                name: outbound_name,
                proxied,
            }) = engine.select(route)
            else {
                let trace = conn.timing().clone();
                let policy_error =
                    io::Error::new(io::ErrorKind::PermissionDenied, "UDP request rejected");
                if relay.wants_timing() {
                    // Remote measurement reports policy rejection as an outbound setup failure, preserving existing protocol semantics.
                    let _ = trace
                        .scope(outbound::timing::measure("outbound", async {
                            Err::<(), _>(&policy_error)
                        }))
                        .await;
                }
                if route == Route::Block {
                    connection.rejected();
                    conn.reject(rule, identity);
                } else {
                    conn.fail(rule, identity, "Outbound failed", "Proxy not found".into());
                }
                if relay.wants_timing() {
                    let _ = relay.report_timing(target, &trace, true).await;
                }
                relay
                    .report(target, LinkEvent::failure("policy", &policy_error))
                    .await?;
                continue;
            };
            // The receive task runs outside the engine snapshot, so it must own the outbound name.
            let outbound_name = outbound_name.to_owned();
            connection.outbound = outbound_name.clone();
            let Some(session::ForwardingConnection {
                guard,
                outbound,
                target: report_target,
            }) = conn.forward(
                rule,
                identity,
                session::SelectedOutbound {
                    name: &outbound_name,
                    proxied,
                    quality,
                    outbound: user_limited_outbound(outbound, user_id.as_deref()),
                },
                target.clone(),
            )
            else {
                continue;
            };
            let active = guard.connection.clone();
            let endpoint = format!("{}:{}", target.host, target.port);
            let started = std::time::Instant::now();
            let dial = permit.as_deref().map(FlowPermit::begin_dial);
            let bind_peer = relay.requires_bound_peer();
            let exit = live.as_ref().map_or_else(Exit::default, LiveEngine::inbound_exit);
            let setup = session::relay::connect_udp(&active, connect_timeout, async {
                if bind_peer {
                    // A domain may need a post-resolution listener check before sending.
                    let connected = if target.host.parse::<IpAddr>().is_ok() {
                        outbound.connect_udp_with_initial(outbound::UdpAssociation::Fixed, target, exit, &payload).await?
                    } else {
                        outbound.connect_udp_target(target, exit).await?
                    };
                    let peer = connected.info.peer_addr().or_else(|| {
                        Some(SocketAddr::new(target.host.parse().ok()?, target.port))
                    }).ok_or(outbound::Error::Unsupported)?;
                    if is_listener_peer(Some(peer), listeners) {
                        return Err(outbound::Error::InvalidTarget);
                    }
                    Ok((connected, Some(Target { host: peer.ip().to_canonical().to_string(), port: peer.port() })))
                } else {
                    let connected = outbound.connect_udp_with_initial(outbound::UdpAssociation::Multi, target, exit, &payload).await?;
                    Ok((connected, None))
                }
            });
            let result = tokio::select! {
                biased;
                _ = active.cancelled() => { guard.cancel(); continue; }
                result = setup => result,
            };
            drop(dial);
            let (session, bound_peer) = match result {
                Ok(session) => session,
                Err(session::relay::ConnectError::Outbound(error)) => {
                    connection.connect_failed(&error);
                    guard.fail(
                        "Outbound failed",
                        format!("UDP outbound initialization failed for {endpoint} (outbound {outbound_name}): {error}"),
                    );
                    if relay.wants_timing() {
                        let _ = relay.report_timing(target, &active.timing, true).await;
                    }
                    relay
                        .report(target, link_error("associate", &error))
                        .await?;
                    continue;
                }
                Err(session::relay::ConnectError::Timeout) => {
                    connection.connect_timed_out(connect_timeout);
                    guard.fail(
                        "Outbound timed out",
                        format!(
                            "UDP outbound initialization timed out for {endpoint} (outbound {outbound_name}): after {}s",
                            connect_timeout.as_secs_f64()
                        ),
                    );
                    if relay.wants_timing() {
                        let _ = relay.report_timing(target, &active.timing, true).await;
                    }
                    relay
                        .report(
                            target,
                            LinkEvent::failure(
                                "associate",
                                &io::Error::new(io::ErrorKind::TimedOut, "UDP association timed out"),
                            ),
                        )
                        .await?;
                    continue;
                }
            };
            relay.report(target, LinkEvent::Associated).await?;
            if relay.wants_timing() {
                let _ = relay.report_timing(target, &active.timing, false).await;
            }
            connection.connected(started.elapsed());
            manager.mark_connected(active.id);
            let telemetry_session =
                telemetry.map(|telemetry| telemetry.track(active.clone(), peer.ip()));
            let receiver_telemetry = telemetry_session.clone();
            initial_consumed = session.info.initial_upload_consumed();
            let session: Arc<dyn Datagrams> = Arc::from(session.io);
            let receiving = session.clone();
            let relay = relay.clone();
            let session_key = key.clone();
            let receiver_active = active.clone();
            let activity = Arc::new(outbound::relay::Activity::new());
            let receiver_activity = activity.clone();
            // The receive task owns the session handle; aborting it on control close or idle expiry closes the session.
            let receiver = receivers.spawn(async move {
                // Settle final traffic deltas only after both send and receive tasks finish.
                let _telemetry = receiver_telemetry;
                let active = receiver_active;
                let mut replied = false;
                let failure = loop {
                    let (from, payload) = tokio::select! {
                        biased;
                        _ = active.cancelled() => break None,
                        received = active.timing.scope(receiving.recv_from()) => match received {
                            Ok(received) => received,
                            Err(error) => break Some(error),
                        },
                    };
                    // A connected outbound can report the original domain instead of its bound IP.
                    let from = if let Some(peer) = &bound_peer {
                        if from != report_target && from != *peer {
                            continue;
                        }
                        peer
                    } else {
                        &from
                    };
                    receiver_activity.touch();
                    if !replied {
                        let _ = relay.report(&report_target, LinkEvent::Replied).await;
                        replied = true;
                    }
                    let _ = send_udp_reply(&*relay, from, &report_target, &payload, &active, manager)
                        .await;
                };
                match failure {
                    None => guard.cancel(),
                    Some(error) => {
                        guard.fail(
                            "Transfer interrupted",
                            format!("UDP outbound receive failed for {endpoint} (outbound {outbound_name}): {error}"),
                        );
                        if relay.wants_timing() {
                            let _ = relay
                                .report_timing(&report_target, &active.timing, true)
                                .await;
                        }
                        let _ = relay
                            .report(&report_target, LinkEvent::failure("receive", &error))
                            .await;
                        connection.relay_failed(&connection::tag(error, Side::Outbound));
                    }
                }
                if relay.wants_timing() {
                    let _ = relay
                        .report_timing(&report_target, &active.timing, true)
                        .await;
                }
                session_key
            });
            sessions.insert(
                key.clone(),
                UdpEntry {
                    datagrams: session,
                    active,
                    activity,
                    idle,
                    receiver,
                    sent_reported: false,
                    _telemetry: telemetry_session,
                },
            );
        }
        if let Some(entry) = sessions.get_mut(&key) {
            entry.activity.touch();
            let sent = if initial_consumed {
                Ok(())
            } else {
                tokio::time::timeout(
                    engine.tweak().connect_timeout(),
                    entry.active.timing.scope(entry.datagrams.send_to(target, &payload)),
                )
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "UDP send timed out")))
            };
            match sent {
                Ok(()) => {
                    if !entry.sent_reported {
                        relay.report(target, LinkEvent::Sent).await?;
                        entry.sent_reported = true;
                    }
                    entry.active.record_upload(&payload, manager);
                    if relay.wants_timing() {
                        let _ = relay
                            .report_timing(target, &entry.active.timing, false)
                            .await;
                    }
                }
                Err(error) => {
                    let entry = sessions.remove(&key).unwrap();
                    manager.fail_active(
                        entry.active.id,
                        "Transfer interrupted",
                        format!("UDP send failed for {}:{}: {error}", target.host, target.port),
                    );
                    entry.receiver.abort();
                    if relay.wants_timing() {
                        let _ = relay
                            .report_timing(target, &entry.active.timing, true)
                            .await;
                    }
                    relay
                        .report(target, LinkEvent::failure("send", &error))
                        .await?;
                }
            }
        }
    }
    sessions.clear();
    receivers.abort_all();
    while receivers.join_next().await.is_some() {}
    relay.shutdown_send().await
}

async fn send_udp_reply(
    relay: &dyn inbound::DatagramIngress,
    from: &Target,
    report_target: &Target,
    payload: &[u8],
    active: &session::Connection,
    manager: &session::SessionManager,
) -> io::Result<()> {
    relay.send_to(from, payload).await?;
    active.record_download(payload.len(), manager);
    if relay.wants_timing() {
        let _ = relay
            .report_timing(report_target, &active.timing, false)
            .await;
    }
    Ok(())
}

type UdpSessionKey = Target;

/// Outbound session for a single target in a datagram inbound.
struct UdpEntry {
    datagrams: Arc<dyn Datagrams>,
    active: Arc<session::Connection>,
    activity: Arc<outbound::relay::Activity>,
    idle: Duration,
    receiver: tokio::task::AbortHandle,
    sent_reported: bool,
    _telemetry: Option<Arc<node_telemetry::TrackedSession>>,
}

fn next_udp_expiry(sessions: &HashMap<UdpSessionKey, UdpEntry>) -> Option<tokio::time::Instant> {
    sessions
        .values()
        .map(|entry| entry.activity.last() + entry.idle)
        .min()
}

fn close_udp_entry(entry: UdpEntry, manager: &session::SessionManager, reason: &str) {
    manager.close_active(entry.active.id, reason);
    entry.receiver.abort();
}

fn evict_expired_udp(
    sessions: &mut HashMap<UdpSessionKey, UdpEntry>,
    manager: &session::SessionManager,
) {
    let now = tokio::time::Instant::now();
    let expired: Vec<UdpSessionKey> = sessions
        .iter()
        .filter(|(_, entry)| entry.activity.last() + entry.idle <= now)
        .map(|(key, _)| key.clone())
        .collect();
    for key in expired {
        if let Some(entry) = sessions.remove(&key) {
            close_udp_entry(entry, manager, "Closed");
        }
    }
}

fn evict_idlest_udp(
    sessions: &mut HashMap<UdpSessionKey, UdpEntry>,
    manager: &session::SessionManager,
) -> bool {
    let Some(key) = sessions
        .iter()
        .min_by_key(|(_, entry)| entry.activity.last())
        .map(|(key, _)| key.clone())
    else {
        return false;
    };
    if let Some(entry) = sessions.remove(&key) {
        close_udp_entry(entry, manager, "Evicted over limit");
        return true;
    }
    false
}

fn is_local_listener(target: &Target, listeners: &[SocketAddr]) -> bool {
    if target
        .host
        .trim_end_matches('.')
        .eq_ignore_ascii_case("localhost")
    {
        return listeners
            .iter()
            .any(|listener| listener.port() == target.port);
    }
    let Ok(ip) = target.host.parse::<IpAddr>() else {
        return false;
    };
    listeners.iter().any(|listener| {
        listener.port() == target.port
            && (listener.ip() == ip
                || ip.is_loopback() && listener.ip().is_loopback()
                || listener.ip().is_unspecified() && is_local_address(ip))
    })
}

/// When listening on a wildcard address, only local host addresses point to this listener; remote addresses on the same port are forwarded normally. Any bindable address is treated as local.
fn is_local_address(ip: IpAddr) -> bool {
    ip.is_unspecified()
        || ip.is_loopback()
        || std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

#[cfg(test)]
mod local_listener_tests {
    use super::*;

    #[test]
    fn wildcard_listener_matches_only_local_addresses() {
        let listeners = ["0.0.0.0:443".parse().unwrap(), "[::]:443".parse().unwrap()];
        let target = |host: &str, port| Target {
            host: host.into(),
            port,
        };
        for host in ["127.0.0.1", "0.0.0.0", "::1", "localhost"] {
            assert!(is_local_listener(&target(host, 443), &listeners), "{host}");
        }
        for host in ["142.251.150.119", "2001:db8::1", "www.google.com"] {
            assert!(!is_local_listener(&target(host, 443), &listeners), "{host}");
        }
        assert!(!is_local_listener(&target("127.0.0.1", 8443), &listeners));
    }
}

#[cfg(test)]
mod udp_lifecycle_tests {
    use super::*;
    use tokio::sync::mpsc;

    struct DummyDatagrams;
    impl Datagrams for DummyDatagrams {
        fn send_to<'a>(&'a self, _: &'a Target, _: &'a [u8]) -> outbound::Io<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn recv_from(&self) -> outbound::Io<'_, (Target, Vec<u8>)> {
            Box::pin(std::future::pending())
        }
    }

    struct MockIngress {
        local: SocketAddr,
        peer: SocketAddr,
        incoming: tokio::sync::Mutex<mpsc::Receiver<(Target, Vec<u8>)>>,
        replies: mpsc::UnboundedSender<(Target, Vec<u8>)>,
        timing_enabled: bool,
        timing_reports: std::sync::Mutex<Vec<(Target, bool)>>,
    }

    impl inbound::DatagramIngress for MockIngress {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }
        fn source_addr(&self) -> Option<SocketAddr> {
            Some(self.peer)
        }
        fn wants_timing(&self) -> bool {
            self.timing_enabled
        }
        fn report_timing<'a>(
            &'a self,
            target: &'a Target,
            trace: &'a outbound::timing::Trace,
            final_record: bool,
        ) -> outbound::Io<'a, ()> {
            Box::pin(async move {
                assert!(!final_record);
                let first_download = trace
                    .snapshot()
                    .stages
                    .iter()
                    .any(|stage| stage.name == "first-download");
                self.timing_reports
                    .lock()
                    .unwrap()
                    .push((target.clone(), first_download));
                Ok(())
            })
        }
    }

    impl Datagrams for MockIngress {
        fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> outbound::Io<'a, ()> {
            Box::pin(async move {
                self.replies
                    .send((target.clone(), payload.to_vec()))
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
            })
        }
        fn recv_from(&self) -> outbound::Io<'_, (Target, Vec<u8>)> {
            Box::pin(async move {
                self.incoming
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))
            })
        }
    }

    struct MockAcceptor(Arc<MockIngress>);
    impl inbound::DatagramAcceptor for MockAcceptor {
        fn open(
            self: Box<Self>,
            _: outbound::BoxStream,
            _: inbound::DatagramContext,
        ) -> outbound::Io<'static, Arc<dyn inbound::DatagramIngress>> {
            Box::pin(async move { Ok(self.0 as Arc<dyn inbound::DatagramIngress>) })
        }
    }

    struct DummyResponder;
    impl inbound::Responder for DummyResponder {
        fn respond<'a>(
            &'a self,
            _: &'a mut dyn outbound::Stream,
            _: Outcome,
        ) -> outbound::Io<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn udp_reply_records_download_only_after_successful_send() {
        let target = Target {
            host: "192.0.2.1".into(),
            port: 443,
        };
        let from = Target {
            host: "192.0.2.2".into(),
            port: 443,
        };
        let manager = session::SessionManager::default();
        let active = manager.create_active(
            flow::Transport::Udp,
            session::ConnectionMeta::default(),
            "DIRECT",
            false,
        );
        let (_, incoming) = mpsc::channel(1);
        let (replies, receiver) = mpsc::unbounded_channel();
        drop(receiver);
        let mut ingress = MockIngress {
            local: "127.0.0.1:10809".parse().unwrap(),
            peer: "127.0.0.1:50001".parse().unwrap(),
            incoming: tokio::sync::Mutex::new(incoming),
            replies,
            timing_enabled: true,
            timing_reports: std::sync::Mutex::default(),
        };

        let error = send_udp_reply(&ingress, &from, &target, b"reply", &active, &manager)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(active.download_bytes(), 0);
        assert!(ingress.timing_reports.lock().unwrap().is_empty());
        assert!(
            !active
                .timing
                .snapshot()
                .stages
                .iter()
                .any(|stage| stage.name == "first-download")
        );

        let (replies, mut receiver) = mpsc::unbounded_channel();
        ingress.replies = replies;
        send_udp_reply(&ingress, &from, &target, b"timed", &active, &manager)
            .await
            .unwrap();
        assert_eq!(
            receiver.try_recv().unwrap(),
            (from.clone(), b"timed".to_vec())
        );
        assert_eq!(active.download_bytes(), 5);
        assert_eq!(
            *ingress.timing_reports.lock().unwrap(),
            vec![(target.clone(), true)]
        );

        ingress.timing_reports.lock().unwrap().clear();
        ingress.timing_enabled = false;
        send_udp_reply(&ingress, &from, &target, b"plain", &active, &manager)
            .await
            .unwrap();
        assert_eq!(receiver.try_recv().unwrap(), (from, b"plain".to_vec()));
        assert_eq!(active.download_bytes(), 10);
        assert!(ingress.timing_reports.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn handle_udp_expires_idle_target_and_reopens_on_new_packet() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let (n, src) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], src).await.unwrap();
            }
        });

        let cfg: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"tweak":{"connection":{"udpIdleTimeoutMs":1000}},"inbounds":[{"name":"mixed-udp","type":"mixed","listen":"127.0.0.1:10809"}]}))
        .unwrap();
        cfg.validate().unwrap();
        let inbound_cfg = cfg.inbounds[0].clone();
        let engine = Arc::new(Engine::new(&cfg).unwrap());

        let (incoming_tx, incoming_rx) = mpsc::channel(8);
        let (replies_tx, mut replies_rx) = mpsc::unbounded_channel();
        let peer: SocketAddr = "8.8.8.8:50001".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:10809".parse().unwrap();
        let ingress = Arc::new(MockIngress {
            local,
            peer,
            incoming: tokio::sync::Mutex::new(incoming_rx),
            replies: replies_tx,
            timing_enabled: false,
            timing_reports: std::sync::Mutex::default(),
        });
        let request = Request {
            authorization: None,
            user_id: None,
            target: Target {
                host: "0.0.0.0".into(),
                port: 0,
            },
            protocol: InboundProtocol::Socks5,
            kind: Kind::Datagrams(Box::new(MockAcceptor(ingress))),
            responder: Box::new(DummyResponder),
        };
        let (control, _client) = tokio::io::duplex(16);
        let telemetry = Arc::new(node_telemetry::Telemetry::new());
        let handler_telemetry = telemetry.clone();
        let task = tokio::spawn(async move {
            handle_request(
                Box::new(control),
                peer,
                local,
                &inbound_cfg,
                &engine,
                &[],
                None,
                request,
                Some(&handler_telemetry),
                None,
            )
            .await
        });

        let target = Target {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        };
        incoming_tx
            .send((target.clone(), b"ping".to_vec()))
            .await
            .unwrap();
        let (_, reply) = tokio::time::timeout(Duration::from_secs(2), replies_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"ping");
        let has_geoip = geo::IpLookup::regions().is_ok();
        let initial = serde_json::to_value(telemetry.metrics()).unwrap();
        assert_eq!(initial["activeUdpSessions"], 1);
        assert_eq!(initial["activeTcpSessions"], 0);
        if has_geoip {
            assert_eq!(
                serde_json::to_value(telemetry.take_source_traffic()).unwrap(),
                serde_json::json!([{"country": "US", "connections": 1, "rxBytes": 4, "txBytes": 4}]),
            );
        } else {
            assert!(telemetry.take_source_traffic().is_none());
        }

        let active_ids = || {
            session::SessionManager::global()
                .snapshot()
                .active
                .into_iter()
                .filter(|s| {
                    s.flow.target_port == echo_addr.port()
                        && s.flow
                            .source
                            .as_ref()
                            .is_some_and(|source| source.port == peer.port())
                })
                .map(|s| s.id)
                .collect::<Vec<_>>()
        };
        let first = active_ids();
        assert_eq!(first.len(), 1);
        incoming_tx
            .send((target.clone(), b"same".to_vec()))
            .await
            .unwrap();
        let (_, reply) = tokio::time::timeout(Duration::from_secs(2), replies_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"same");
        assert_eq!(active_ids(), first);

        // After exceeding the 1s idle threshold, the target session should be reaped and removed from the active table.
        tokio::time::sleep(Duration::from_millis(1250)).await;
        assert!(active_ids().is_empty());
        assert_eq!(
            serde_json::to_value(telemetry.metrics()).unwrap()["activeUdpSessions"],
            0
        );
        if has_geoip {
            assert_eq!(
                serde_json::to_value(telemetry.take_source_traffic()).unwrap(),
                serde_json::json!([{"country": "US", "connections": 0, "rxBytes": 4, "txBytes": 4}]),
            );
        } else {
            assert!(telemetry.take_source_traffic().is_none());
        }

        // The association itself remains valid, so subsequent datagrams to the same target seamlessly recreate the session.
        incoming_tx.send((target, b"pong".to_vec())).await.unwrap();
        let (_, reply) = tokio::time::timeout(Duration::from_secs(2), replies_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"pong");
        let next = active_ids();
        assert_eq!(next.len(), 1);
        assert_ne!(next, first);

        drop(incoming_tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if has_geoip {
            assert_eq!(
                serde_json::to_value(telemetry.take_source_traffic()).unwrap(),
                serde_json::json!([{"country": "US", "connections": 1, "rxBytes": 4, "txBytes": 4}]),
            );
        } else {
            assert!(telemetry.take_source_traffic().is_none());
        }
        echo_task.abort();
    }

    #[tokio::test]
    async fn evict_idlest_udp_removes_oldest_and_closes_active_session() {
        let manager = session::SessionManager::default();
        let mut receivers = tokio::task::JoinSet::new();
        let mut sessions = HashMap::new();
        let mut activities = Vec::new();
        let mut ids = Vec::new();
        for port in [1u16, 2, 3] {
            let active = manager.create_active(
                flow::Transport::Udp,
                session::ConnectionMeta::default(),
                "DIRECT",
                false,
            );
            let id = active.id;
            ids.push((port, id));
            let activity = Arc::new(outbound::relay::Activity::new());
            activities.push((port, activity.clone()));
            let key: UdpSessionKey = Target {
                host: "198.51.100.1".into(),
                port,
            };
            sessions.insert(
                key.clone(),
                UdpEntry {
                    datagrams: Arc::new(DummyDatagrams),
                    active,
                    activity,
                    idle: Duration::from_secs(120),
                    receiver: receivers.spawn(async move {
                        std::future::pending::<()>().await;
                        key
                    }),
                    sent_reported: false,
                    _telemetry: None,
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

        assert!(evict_idlest_udp(&mut sessions, &manager));

        let mut remaining: Vec<u16> = sessions.keys().map(|target| target.port).collect();
        remaining.sort();
        assert_eq!(remaining, [1, 3]);

        let snapshot = manager.snapshot();
        let evicted_id = ids.iter().find(|(p, _)| *p == 2).unwrap().1.to_string();
        assert!(!snapshot.active.iter().any(|s| s.id == evicted_id));
        assert!(
            receivers
                .join_next()
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
    }
}

async fn reject(
    client: &mut dyn outbound::Stream,
    responder: &dyn inbound::Responder,
    blocked: bool,
) -> io::Result<()> {
    responder
        .respond(
            client,
            if blocked {
                Outcome::Rejected
            } else {
                Outcome::Failed
            },
        )
        .await
}

pub(crate) async fn read_request<S: outbound::Stream>(client: &mut S) -> io::Result<Request> {
    let mut first = [0u8; 1];
    client.read_exact(&mut first).await?;
    if first[0] == 5 {
        read_socks5(client).await
    } else if first[0].is_ascii_uppercase() {
        read_http(client, first[0]).await
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported inbound protocol",
        ))
    }
}

async fn read_socks5<S: outbound::Stream>(client: &mut S) -> io::Result<Request> {
    Ok(socks5::server::accept_after_version(client)
        .await?
        .into_inbound())
}

async fn read_http<S: outbound::Stream>(client: &mut S, first: u8) -> io::Result<Request> {
    http_proxy::server::accept_after_first(client, first).await
}

fn user_limited_outbound(
    outbound: Arc<dyn outbound::Outbound>,
    user_id: Option<&str>,
) -> Arc<dyn outbound::Outbound> {
    match user_id.and_then(inbound::users::rate_limiter) {
        Some(limiter) => Arc::new(outbound::rate_limit::Limited::with_limiter(
            outbound, limiter,
        )),
        None => outbound,
    }
}

#[cfg(test)]
mod pending_upload_tests {
    use super::*;

    #[tokio::test]
    async fn cable_confirmation_during_short_write_preserves_only_unwritten_bytes() {
        let (mut sender, mut input) = tokio::io::duplex(32);
        let (mut output, mut receiver) = tokio::io::duplex(3);
        let mut pending = Vec::new();
        let mut counted = Vec::new();
        sender.write_all(b"abcdef").await.unwrap();
        {
            let mut upload = std::pin::pin!(forward_cable_upload(
                &mut input,
                &mut output,
                &mut pending,
                |bytes| counted.extend_from_slice(bytes),
            ));
            // Confirmation wins while the three-byte next-hop window is full.
            assert!(futures_util::poll!(&mut upload).is_pending());
        }
        assert_eq!(counted, b"abc");
        let mut first = [0; 3];
        receiver.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"abc");
        sender.write_all(b"ghi").await.unwrap();
        sender.shutdown().await.unwrap();
        let mut stream = outbound::with_read_prefix(Box::new(input), pending);
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"defghi");
    }

    #[tokio::test]
    async fn wire_pending_upload_keeps_one_prefix_across_udp_setup() {
        struct Prefix(Vec<u8>);
        impl inbound::Responder for Prefix {
            fn pending_upload_limit(&self) -> Option<usize> { Some(65536) }
            fn validate_pending_upload(&self, bytes: &[u8]) -> io::Result<()> {
                assert!(self.0.starts_with(bytes));
                Ok(())
            }
            fn respond<'a>(&'a self, _: &'a mut dyn outbound::Stream, _: inbound::Outcome) -> outbound::Io<'a, ()> {
                unreachable!()
            }
        }
        // Padded datagram followed by an ordinary datagram. Split the sentinel,
        // lengths, payload, padding and second length across the two polls.
        let mut bytes = vec![0xff, 0xfe, 0, 3, 0x24, 0x00];
        bytes.extend_from_slice(&[0x61; 0x2400]);
        bytes.extend_from_slice(&[0xcc; 3]);
        bytes.extend_from_slice(&[0, 1, 0x62]);
        let expected = Prefix(bytes);
        for cut in [1, 3, 5, 8193, 0x2407, 0x240a] {
            let (mut writer, mut reader) = tokio::io::duplex(16384);
            let mut pending = Vec::new();
            for part in [&expected.0[..cut], &expected.0[cut..]] {
                writer.write_all(part).await.unwrap();
                let mut read = std::pin::pin!(read_pending_upload(&mut reader, &mut pending, 0, &expected));
                assert!(futures_util::poll!(&mut read).is_pending());
            }
            assert_eq!(pending, expected.0);
        }
    }

    #[tokio::test]
    async fn wire_pending_upload_limits_bytes_across_multiple_reads() {
        let (mut writer, reader) = tokio::io::duplex(64 * 1024 + 1);
        let mut reader: outbound::BoxStream = Box::new(reader);
        struct Limited(usize);
        impl inbound::Responder for Limited {
            fn pending_upload_limit(&self) -> Option<usize> { Some(self.0) }
            fn respond<'a>(&'a self, _: &'a mut dyn outbound::Stream, _: inbound::Outcome) -> outbound::Io<'a, ()> {
                unreachable!()
            }
        }
        let limit = 64 * 1024;
        let responder = Limited(limit);
        let data = vec![0x63; limit];
        writer.write_all(&data).await.unwrap();
        let mut pending = Vec::new();
        {
            let mut read = std::pin::pin!(read_pending_upload(
                &mut *reader,
                &mut pending,
                0,
                &responder
            ));
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut read)
                    .await
                    .is_err()
            );
            writer.write_all(b"x").await.unwrap();
            assert_eq!(read.await.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(pending, data);
    }
}
