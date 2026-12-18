//! macOS transparent proxy connection context. Swift holds the handle, while rule evaluation and outbound dialing share the same engine snapshot.
use crate::session_manager::{
    ApplicationDisplay, Backend, Connection, FlowMetadata, PreparationGuard, SessionManager,
    Unforwarded,
};
use engine::{Engine, Route, Selected};
use flow::{ApplicationIdentity, Endpoint, FlowDescriptor, NetworkContext, Transport};
use std::ffi::{c_char, c_void};
use std::sync::Arc;

pub(crate) struct MacConnection {
    pub engine: Arc<Engine>,
    conn: Option<PreparationGuard<'static>>,
    decision: Option<Route>,
    needs_interface_service: bool,
    inspection: Option<outbound::timing::Span>,
    inspection_done: Option<tokio::sync::oneshot::Sender<()>>,
}

impl MacConnection {
    /// The caller must operate on a given connection serially and hold the handle for the duration of the call.
    pub(crate) unsafe fn from_handle<'a>(handle: *mut c_void) -> Option<&'a mut Self> {
        unsafe { handle.cast::<Self>().as_mut() }
    }

    fn finish(&mut self, outcome: Unforwarded) -> bool {
        self.inspection_done.take();
        self.conn.take().is_some_and(|conn| conn.record(outcome))
    }

    pub(crate) fn select(
        &mut self,
        transport: Transport,
    ) -> Option<(PreparationGuard<'static>, Selected<'_>, Route)> {
        let decision = self.decision.unwrap_or(Route::Pass);
        if self.conn.as_ref()?.descriptor().transport != transport || decision == Route::Block {
            return None;
        }
        let conn = self.conn.take()?;
        let route = if decision == Route::Pass {
            Route::Direct
        } else {
            decision
        };
        let Some(selected) = self.engine.select(route) else {
            conn.record(Unforwarded::Failed {
                reason: "Outbound failed",
                error: "Outbound does not exist".into(),
            });
            return None;
        };
        Some((conn, selected, route))
    }
}

/// `engine` must be held by the caller, and inputs as well as `id` must remain valid for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connection_create(
    engine: *const c_void,
    metadata: *const FlowMetadata,
    udp: u8,
    interface: *const u8,
    interface_length: usize,
    interface_type: u8,
    process: *const u8,
    process_length: usize,
    id: *mut u64,
) -> *mut c_void {
    let create = || {
        if engine.is_null() || id.is_null() {
            return None;
        }
        let raw = unsafe { metadata.as_ref()? };
        let app = unsafe { raw.parse()? };
        if app.target_host.is_empty() || app.target_port == 0 {
            return None;
        }
        let interface = crate::utf8(interface, interface_length)?;
        let process = crate::utf8(process, process_length)?;
        let engine_ptr = engine.cast::<Engine>();
        let engine = unsafe {
            Arc::increment_strong_count(engine_ptr);
            Arc::from_raw(engine_ptr)
        };
        let application = app
            .application
            .clone()
            .or_else(|| {
                (!process.is_empty() || !app.app_ancestors.is_empty()).then(|| {
                    ApplicationIdentity {
                        bundle_id: None,
                        executable: None,
                        signing_id: None,
                        pid: None,
                        uid: None,
                        ancestors: Vec::new(),
                        owner_bundle_id: None,
                    }
                })
            })
            .map(|mut application| {
                application.bundle_id = application.signing_id.clone();
                application.executable = application
                    .executable
                    .or_else(|| (!process.is_empty()).then_some(process));
                application.ancestors = app.app_ancestors.clone();
                application
            });
        let needs_interface_service = !interface.is_empty() && engine.uses_interface();
        let (domain, domain_source, _) = crate::domain_of(
            app.target_port,
            app.domain.unwrap_or_default(),
            raw.domain_source,
        );
        let flow = FlowDescriptor {
            source_mac: None,
            route_trace: None,
            tags: Default::default(),
            id: 0,
            transport: if udp == 1 {
                Transport::Udp
            } else {
                Transport::Tcp
            },
            source: None,
            destination: Endpoint {
                host: app.target_host,
                port: app.target_port,
            },
            // Rule evaluation fills in the domain from the latest sniffing result; preserve the system hint here in case the flow ends before evaluation.
            domain,
            domain_source,
            query_domain: app.query_domain,
            protocol: crate::protocol_of(raw.app_protocol),
            application,
            network: NetworkContext {
                interface: (!interface.is_empty()).then_some(interface),
                interface_type: crate::interface_type(interface_type),
                service: None,
                is_bound: None,
            },
            inbound: None,
        };
        let conn = Connection::admit_with_application(
            SessionManager::global(),
            Backend::MacosFlow,
            flow,
            Some(ApplicationDisplay {
                name: app.app_name,
                identifier: app.app_identifier,
                path: app.app_path,
                application: app.application,
            }),
        );
        unsafe { *id = conn.descriptor().id };
        Some(Box::new(MacConnection {
            engine,
            conn: Some(conn),
            decision: None,
            needs_interface_service,
            inspection: None,
            inspection_done: None,
        }))
    };
    create().map_or(std::ptr::null_mut(), |conn| Box::into_raw(conn).cast())
}

#[repr(C)]
pub struct ConnectionDecision {
    pub protocol_dependent: u8,
    pub named_direct: u8,
    pub dns: u8,
    pub domain: *mut c_char,
}

/// State: 0 starts inspection, 1 completes inspection, 2 cancels inspection. Any active stage ends automatically when the connection closes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connection_inspection(handle: *mut c_void, state: u8) {
    let Some(context) = (unsafe { MacConnection::from_handle(handle) }) else {
        return;
    };
    match state {
        0 => {
            if let (None, Some(conn)) = (&context.inspection, &context.conn) {
                conn.publish_metadata();
                context.inspection = Some(conn.timing().span("stream-inspect"));
            }
        }
        1 => {
            context.inspection_done.take();
            if let Some(span) = context.inspection.take() {
                span.complete();
            }
        }
        2 => {
            context.inspection_done.take();
            context.inspection.take();
        }
        _ => {}
    }
}

/// Swift transfers ownership of a one-shot callback to this function; it is returned exactly once when inspection finishes or the connection is closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connection_watch_inspection(
    handle: *mut c_void,
    context: *mut c_void,
    done: extern "C" fn(*mut c_void, u8),
) {
    let Some(connection) = (unsafe { MacConnection::from_handle(handle) }) else {
        done(context, 0);
        return;
    };
    let Some(conn) = &connection.conn else {
        done(context, 0);
        return;
    };
    let cancel = conn.cancellation();
    let (finished, wait) = tokio::sync::oneshot::channel();
    connection.inspection_done = Some(finished);
    let context = context as usize;
    crate::session::runtime().spawn(async move {
        let cancelled = tokio::select! {
            biased;
            _ = cancel.cancelled() => true,
            _ = wait => false,
        };
        done(context as *mut c_void, u8::from(cancelled));
    });
}

/// `output` is valid only for the duration of the call; any returned domain string must be freed by the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connection_decide(
    handle: *mut c_void,
    domain: *const u8,
    length: usize,
    source: u8,
    protocol: u8,
    hinted: u8,
    inspect: u8,
    output: *mut ConnectionDecision,
) -> i32 {
    let Some(output) = (unsafe { output.as_mut() }) else {
        return -1;
    };
    *output = ConnectionDecision {
        protocol_dependent: 0,
        named_direct: 0,
        dns: 0,
        domain: std::ptr::null_mut(),
    };
    let Some(context) = (unsafe { MacConnection::from_handle(handle) }) else {
        return -1;
    };
    let Some(conn) = context.conn.as_mut() else {
        return -1;
    };
    let span = conn.timing().span("rule");
    if std::mem::take(&mut context.needs_interface_service)
        && let Some(interface) = conn.descriptor().network.interface.as_deref()
    {
        conn.descriptor_mut().network.service = outbound::interfaces::service_of(interface);
    }
    let Some(domain) = crate::utf8(domain, length) else {
        return -1;
    };
    let (domain, source, query) =
        crate::domain_of(conn.descriptor().destination.port, domain, source);
    conn.descriptor_mut().domain = domain;
    conn.descriptor_mut().domain_source = source;
    conn.descriptor_mut().query_domain = query;
    conn.descriptor_mut().protocol = crate::protocol_of(protocol);

    let (route, rule) = if hinted != 0 {
        let Some((flow, route, rule)) = context.engine.hinted(conn.descriptor()) else {
            span.complete();
            return -1;
        };
        *conn.descriptor_mut() = flow;
        unsafe { crate::emit(&mut output.domain, conn.descriptor().domain.as_deref()) };
        (route, rule)
    } else {
        if inspect != 0 && context.engine.depends_on_protocol(conn.descriptor()) {
            output.protocol_dependent = 1;
            span.complete();
            return -1;
        }
        let (route, rule) = context.engine.decide_with_metadata(conn.descriptor_mut());
        (route, Some(rule.unwrap_or("Default direct")))
    };
    output.dns = u8::from(rule == Some("DNS"));
    output.named_direct =
        u8::from(matches!(route, Route::Proxy(index) if context.engine.proxy_is_direct(index)));
    let identity = if hinted != 0 {
        context.engine.hinted_rule_identity(conn.descriptor(), rule)
    } else {
        context.engine.rule_identity(rule)
    };
    conn.set_rule(rule, identity);
    context.decision = Some(route);
    span.complete();
    crate::route_code(route)
}

/// 1 = blocked, 2 = bypassed to system, 3 = rule evaluation failed, 4 = unable to establish forwarding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connection_finish(handle: *mut c_void, outcome: u8) -> u8 {
    let Some(conn) = (unsafe { MacConnection::from_handle(handle) }) else {
        return 0;
    };
    let outcome = match outcome {
        1 => Unforwarded::Blocked,
        2 => Unforwarded::Bypassed,
        3 => Unforwarded::Failed {
            reason: "Rule evaluation failed",
            error: "Rule evaluation failed".into(),
        },
        4 => Unforwarded::Failed {
            reason: "Outbound failed",
            error: "Unable to establish forwarding".into(),
        },
        _ => Unforwarded::Cancelled,
    };
    u8::from(conn.finish(outcome))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn connection_release(handle: *mut c_void) {
    if !handle.is_null() {
        let mut conn = unsafe { Box::from_raw(handle.cast::<MacConnection>()) };
        conn.finish(Unforwarded::Cancelled);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp::{UdpCallbacks, connection_open_udp, udp_cancel, udp_release};
    use std::sync::mpsc;
    use std::time::Duration;

    fn engine(config: &[u8]) -> *mut c_void {
        let result = crate::engine_create(config.as_ptr(), config.len());
        assert!(!result.is_null());
        result
    }

    unsafe fn begin(engine: *const c_void, udp: u8, port: u16) -> (*mut c_void, u64) {
        let host = b"127.0.0.1";
        let metadata = FlowMetadata {
            target_host: host.as_ptr(),
            target_host_length: host.len(),
            target_port: port,
            ..unsafe { std::mem::zeroed() }
        };
        let mut id = 0;
        let conn = unsafe {
            connection_create(
                engine,
                &metadata,
                udp,
                std::ptr::null(),
                0,
                0,
                std::ptr::null(),
                0,
                &mut id,
            )
        };
        assert!(!conn.is_null());
        (conn, id)
    }

    unsafe fn decide(conn: *mut c_void) -> i32 {
        let mut output = ConnectionDecision {
            protocol_dependent: 0,
            named_direct: 0,
            dns: 0,
            domain: std::ptr::null_mut(),
        };
        unsafe { connection_decide(conn, std::ptr::null(), 0, 0, 0, 0, 0, &mut output) }
    }

    #[test]
    fn udp_open_uses_the_admitted_engine_after_proxy_indices_reorder() {
        extern "C" fn noop(_: *mut c_void) {}
        extern "C" fn datagram(
            _: *mut c_void,
            _: *const u8,
            _: usize,
            _: u16,
            _: *const u8,
            _: usize,
        ) {
        }
        extern "C" fn closed(context: *mut c_void, reason: u8) {
            let tx = unsafe { &*context.cast::<mpsc::Sender<u8>>() };
            let _ = tx.send(reason);
        }
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        first.set_nonblocking(true).unwrap();
        second.set_nonblocking(true).unwrap();
        let port = |name| {
            (if name == "old" { &first } else { &second })
                .local_addr()
                .unwrap()
                .port()
        };
        let config = |one, two| {
            serde_json::json!({"rules":[format!("MATCH,{one}")],"proxies":[{"name":one,"type":"socks5","server":"127.0.0.1","port":port(one)},{"name":two,"type":"socks5","server":"127.0.0.1","port":port(two)}]})
            .to_string()
        };
        let old = engine(config("old", "new").as_bytes());
        let (old_conn, old_id) = unsafe { begin(old, 1, 8443) };
        assert_eq!(unsafe { decide(old_conn) }, 2);
        // After the update, the old engine is held only by already-admitted connections.
        unsafe { crate::engine_destroy(old) };
        let new = engine(config("new", "old").as_bytes());
        let (new_conn, new_id) = unsafe { begin(new, 1, 8443) };
        assert_eq!(unsafe { decide(new_conn) }, 2);
        unsafe { crate::engine_destroy(new) };

        for (conn, id, expected, listener) in [
            (old_conn, old_id, "old", &first),
            (new_conn, new_id, "new", &second),
        ] {
            let (tx, rx) = mpsc::channel::<u8>();
            let callbacks = UdpCallbacks {
                context: (&raw const tx).cast_mut().cast(),
                on_ready: noop,
                on_datagram: datagram,
                on_closed: closed,
            };
            let udp = unsafe { connection_open_udp(conn, 0, callbacks) };
            assert!(!udp.is_null());
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let _control = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "{expected} did not receive an outbound connection"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            unsafe {
                connection_release(conn);
                udp_cancel(udp);
            }
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(3)).unwrap(),
                crate::session::REASON_CANCELLED
            );
            unsafe { udp_release(udp) };
            let snapshot = SessionManager::global().snapshot();
            let item = snapshot
                .closed
                .iter()
                .find(|item| item.id == id.to_string())
                .unwrap();
            assert_eq!(item.flow.outbound_name.as_deref(), Some(expected));
            assert_eq!(item.transport, "UDP");
        }
    }

    #[test]
    fn udp_retains_its_identity_and_transport_on_block_and_system_pass() {
        for (target, code, outcome, status) in
            [("REJECT", 1, 1, "closed"), ("PASS", 0, 2, "observed")]
        {
            let config = format!(r#"{{"rules":["MATCH,{target}"]}}"#);
            let engine = engine(config.as_bytes());
            let (conn, id) = unsafe { begin(engine, 1, 8443) };
            assert_eq!(unsafe { decide(conn) }, code);
            unsafe {
                connection_finish(conn, outcome);
                connection_release(conn);
                crate::engine_destroy(engine);
            }
            let snapshot = SessionManager::global().snapshot();
            let id = id.to_string();
            let mut items = snapshot.closed.iter().filter(|item| item.id == id);
            let item = items.next().unwrap();
            assert!(items.next().is_none());
            assert_eq!(item.status, status);
            assert_eq!(item.transport, "UDP");
        }
    }

    #[test]
    fn cancelling_inspection_notifies_the_owner_and_prevents_system_pass() {
        extern "C" fn done(context: *mut c_void, cancelled: u8) {
            let sender = unsafe { Box::from_raw(context.cast::<mpsc::Sender<u8>>()) };
            let _ = sender.send(cancelled);
        }
        let engine = engine(br#"{"rules":["MATCH,PASS"]}"#);
        let (conn, id) = unsafe { begin(engine, 0, 443) };
        let (tx, rx) = mpsc::channel::<u8>();
        unsafe {
            connection_inspection(conn, 0);
            connection_watch_inspection(conn, Box::into_raw(Box::new(tx)).cast(), done);
        }
        assert!(SessionManager::global().abort(id));
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
        unsafe {
            assert_eq!(connection_finish(conn, 2), 0);
            connection_release(conn);
            crate::engine_destroy(engine);
        }
        let snapshot = SessionManager::global().snapshot();
        let rows: Vec<_> = snapshot
            .closed
            .iter()
            .filter(|row| row.id == id.to_string())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status_text, "Disconnected");
    }

    #[test]
    fn sniffed_tcp_can_hand_its_connection_to_the_relay() {
        use crate::session::{
            SessionCallbacks, connection_open_tcp, session_cancel, session_release,
        };
        extern "C" fn notify(context: *mut c_void, event: u8) {
            let tx = unsafe { &*context.cast::<mpsc::Sender<u8>>() };
            let _ = tx.send(event);
        }
        extern "C" fn ready(context: *mut c_void) {
            notify(context, u8::MAX);
        }
        extern "C" fn noop(_: *mut c_void) {}
        extern "C" fn data(_: *mut c_void, bytes: *mut u8, _: usize, capacity: usize) {
            unsafe { crate::session::session_buffer_free(bytes, capacity) };
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let engine = engine(br#"{"rules":["PROTOCOL,HTTP,DIRECT","MATCH,REJECT"]}"#);
        let (conn, id) = unsafe { begin(engine, 0, listener.local_addr().unwrap().port()) };
        unsafe { crate::engine_destroy(engine) };
        let mut output = ConnectionDecision {
            protocol_dependent: 0,
            named_direct: 0,
            dns: 0,
            domain: std::ptr::null_mut(),
        };
        let decision = |protocol, inspect, output| unsafe {
            connection_decide(conn, std::ptr::null(), 0, 0, protocol, 0, inspect, output)
        };
        assert_eq!(decision(0, 1, &mut output), -1);
        assert_eq!(output.protocol_dependent, 1);
        unsafe {
            connection_inspection(conn, 0);
            connection_inspection(conn, 1);
        }
        let http = crate::protocol_code(flow::AppProtocol::Http);
        assert_eq!(decision(http, 0, &mut output), -2);
        let (tx, rx) = mpsc::channel::<u8>();
        let callbacks = SessionCallbacks {
            context: (&raw const tx).cast_mut().cast(),
            on_connected: ready,
            on_data: data,
            on_eof: noop,
            on_write_done: noop,
            on_closed: notify,
        };
        let tcp = unsafe { connection_open_tcp(conn, 0, std::ptr::null(), 0, callbacks) };
        assert!(!tcp.is_null());
        unsafe { connection_release(conn) };
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), u8::MAX);
        unsafe { session_cancel(tcp) };
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            crate::session::REASON_CANCELLED
        );
        unsafe { session_release(tcp) };
        let snapshot = SessionManager::global().snapshot();
        let item = snapshot
            .closed
            .iter()
            .find(|item| item.id == id.to_string())
            .unwrap();
        assert_eq!(
            item.flow.matched_rule.as_deref(),
            Some("PROTOCOL,HTTP,DIRECT")
        );
        assert_eq!(item.transport, "TCP");
        let timing = item.timing.as_ref().unwrap();
        for name in ["stream-inspect", "rule", "outbound"] {
            assert!(
                timing
                    .stages
                    .iter()
                    .any(|stage| stage.name == name && stage.status == "completed")
            );
        }
    }
}
