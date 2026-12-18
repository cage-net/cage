//! UDP session: Rust sends and receives datagrams over an outbound while Swift only handles reading from and writing to the application's `NEAppProxyUDPFlow`.
//!
//! Calling contract:
//! - All callbacks are invoked from the same task, so `on_closed` fires exactly once and no further callbacks occur afterward.
//! - `on_ready` signals that the upstream session is established; datagrams passed to `udp_send` beforehand are dropped, so callers should open and read the app flow afterward.
//! - UDP permits packet loss without per-packet acks: neither the send queue nor receive callbacks block, and `udp_send` drops datagrams when the queue is full.
//! - `udp_release` and freeing the callback context are only valid after `on_closed`.

use crate::session::{
    REASON_CANCELLED, REASON_CONNECT, REASON_DONE, REASON_HANDSHAKE, REASON_TARGET, REASON_TIMEOUT,
    REASON_TRANSFER, REASON_UNSUPPORTED, diagnostic, failure_reason, runtime,
};
use crate::session_manager::{Connection, FlowMetadata, SessionManager};
use ::session::{SessionGuard, relay::{ConnectError, connect_udp}};
use engine::{Engine, Route, Selected};
use outbound::{Datagrams, Exit, Outbound, Target};
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;

/// Idle duration with no datagrams in either direction before closing the session.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const QUEUE: usize = 512;
/// Maximum payload size of a single datagram.
const MAX_DATAGRAM: usize = 64 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UdpCallbacks {
    pub context: *mut c_void,
    pub on_ready: extern "C" fn(*mut c_void),
    /// Parameters: source host (UTF-8) and byte length, source port, payload pointer and byte length.
    pub on_datagram: extern "C" fn(*mut c_void, *const u8, usize, u16, *const u8, usize),
    pub on_closed: extern "C" fn(*mut c_void, u8),
}

// SAFETY: The caller guarantees callbacks and `context` may be invoked from any thread.
unsafe impl Send for UdpCallbacks {}
unsafe impl Sync for UdpCallbacks {}

// Invoked via methods so async blocks capture `UdpCallbacks` as a whole rather than its raw pointer fields.
impl UdpCallbacks {
    fn ready(&self) {
        (self.on_ready)(self.context);
    }
    fn datagram(&self, source: &Target, payload: &[u8]) {
        (self.on_datagram)(
            self.context,
            source.host.as_ptr(),
            source.host.len(),
            source.port,
            payload.as_ptr(),
            payload.len(),
        );
    }
    fn closed(&self, reason: u8) {
        (self.on_closed)(self.context, reason);
    }
}

struct Packet {
    target: Target,
    payload: Vec<u8>,
}

pub struct UdpSession {
    packets: mpsc::Sender<Packet>,
    ready: AtomicBool,
    pub(crate) active_session: Arc<Connection>,
}

async fn run(
    session: Arc<UdpSession>,
    guard: SessionGuard<'static>,
    outbound: Arc<dyn Outbound>,
    exit: Exit,
    mut packets: mpsc::Receiver<Packet>,
    callbacks: UdpCallbacks,
    setup: Duration,
    idle: Duration,
) {
    let reason = tokio::select! {
        biased;
        _ = session.active_session.cancelled() => REASON_CANCELLED,
        reason = transfer(&session, &*outbound, exit, &mut packets, callbacks, setup, idle) => reason,
    };
    let reason_text = match reason {
        REASON_DONE => "Closed",
        REASON_TIMEOUT => "Timed out",
        REASON_CONNECT => "Upstream session failed",
        REASON_HANDSHAKE => "Handshake failed",
        REASON_TARGET => "Invalid target",
        REASON_TRANSFER => "Transfer interrupted",
        REASON_CANCELLED => "Disconnected",
        REASON_UNSUPPORTED => "Unsupported",
        _ => "Closed",
    };
    crate::session::close(guard, reason, reason_text);
    callbacks.closed(reason);
}

async fn transfer(
    session: &UdpSession,
    outbound: &dyn Outbound,
    exit: Exit,
    packets: &mut mpsc::Receiver<Packet>,
    callbacks: UdpCallbacks,
    setup: Duration,
    idle: Duration,
) -> u8 {
    let connected =
        match connect_udp(&session.active_session, setup, outbound.udp_session_with_info(exit)).await {
            Err(ConnectError::Timeout) => {
                session.active_session.set_error(format!(
                    "UDP outbound initialization timed out: exceeded {}s",
                    setup.as_secs_f64()
                ));
                return REASON_TIMEOUT;
            }
            Err(ConnectError::Outbound(error)) => {
                let reason = failure_reason(&error);
                let error = format!("UDP outbound initialization failed: {error:?}");
                diagnostic(&error);
                session.active_session.set_error(error);
                return reason;
            }
            Ok(datagrams) => datagrams,
        };
    session.active_session.set_connection_info(connected.info);
    let datagrams: Box<dyn Datagrams> = connected.io;
    session.ready.store(true, Ordering::Release);
    SessionManager::global().mark_connected(session.active_session.id);
    callbacks.ready();

    let manager = SessionManager::global();
    let last = std::sync::Mutex::new(Instant::now());
    let touch = || *last.lock().unwrap() = Instant::now();
    let upload = async {
        while let Some(Packet { target, payload }) = packets.recv().await {
            touch();
            session.active_session.record_upload(&payload, manager);
            if let Err(error) = datagrams.send_to(&target, &payload).await {
                session.active_session.set_error(format!(
                    "UDP send failed for {}:{}: {error}",
                    target.host, target.port
                ));
                return REASON_TRANSFER;
            }
        }
        REASON_DONE
    };
    let download = async {
        loop {
            match datagrams.recv_from().await {
                Ok((source, payload)) => {
                    touch();
                    session
                        .active_session
                        .record_download(payload.len(), manager);
                    callbacks.datagram(&source, &payload);
                }
                Err(error) => {
                    session
                        .active_session
                        .set_error(format!("UDP receive failed: {error}"));
                    return REASON_TRANSFER;
                }
            }
        }
    };
    let watchdog = async {
        loop {
            let deadline = *last.lock().unwrap() + idle;
            tokio::time::sleep_until(deadline).await;
            if *last.lock().unwrap() + idle <= Instant::now() {
                return REASON_DONE;
            }
        }
    };
    tokio::select! {
        reason = upload => reason,
        reason = download => reason,
        reason = watchdog => reason,
    }
}

fn start(
    outbound: Arc<dyn Outbound>,
    exit: Exit,
    callbacks: UdpCallbacks,
    setup: Duration,
    idle: Duration,
    active_session: Arc<Connection>,
) -> Arc<UdpSession> {
    let (packets, receiver) = mpsc::channel(QUEUE);
    let session = Arc::new(UdpSession {
        packets,
        ready: AtomicBool::new(false),
        active_session,
    });
    runtime().spawn(run(
        session.clone(),
        SessionGuard::new(SessionManager::global(), session.active_session.clone()),
        outbound,
        exit,
        receiver,
        callbacks,
        setup,
        idle,
    ));
    session
}

/// Creates a UDP session and starts establishing upstream. Negative `proxy` selects direct egress; otherwise it is a proxy index.
/// `interface_index` is the original egress interface, bound only for direct connections (0 means unbound).
/// Returns null if the index is invalid; otherwise the returned handle must be freed with `udp_release` after `on_closed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn udp_open(
    engine: *const c_void,
    proxy: i32,
    metadata: *const FlowMetadata,
    interface_index: u32,
    callbacks: UdpCallbacks,
) -> *mut c_void {
    if engine.is_null() || metadata.is_null() {
        return std::ptr::null_mut();
    }
    let Some(mut parsed) = (unsafe { (*metadata).parse() }) else {
        return std::ptr::null_mut();
    };
    // SAFETY: The caller holds the engine until this call returns.
    let engine = unsafe { &*engine.cast::<Engine>() };
    // The original egress interface applies only to direct connections; proxies and named direct outbounds choose their own underlying egress (the proxy server may reside locally or inside a TUN).
    let (route, exit) = match usize::try_from(proxy) {
        Ok(index) => (Route::Proxy(index), Exit::default()),
        Err(_) => (
            Route::Direct,
            Exit::bound((interface_index != 0).then_some(interface_index)),
        ),
    };
    let Some(Selected {
        quality,
        outbound,
        name,
        proxied: is_proxy,
    }) = engine.select(route)
    else {
        return std::ptr::null_mut();
    };
    if parsed.rule_identity.is_none() && unsafe { (*metadata).rule_identity_length } == 0 { parsed.rule_identity = engine.rule_identity(parsed.matched_rule.as_deref()); }
    parsed.quality = quality;
    engine.finalize_route_trace(&mut parsed.route_trace, route);
    let active_session = SessionManager::global().create_active(flow::Transport::Udp, parsed, name, is_proxy);
    let tweak = engine.tweak();
    let session = start(
        outbound,
        exit,
        callbacks,
        tweak.connect_timeout(),
        tweak.udp_idle_timeout(IDLE_TIMEOUT),
        active_session,
    );
    Arc::into_raw(session).cast_mut().cast()
}

/// # Safety
/// `connection` must be a valid connection handle and must not have been released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connection_open_udp(
    connection: *mut c_void,
    interface_index: u32,
    callbacks: UdpCallbacks,
) -> *mut c_void {
    let Some(connection) = (unsafe { crate::connection::MacConnection::from_handle(connection) }) else {
        return std::ptr::null_mut();
    };
    let tweak = connection.engine.tweak();
    let (setup, idle) = (tweak.connect_timeout(), tweak.udp_idle_timeout(IDLE_TIMEOUT));
    let Some((conn, selected, route)) = connection.select(flow::Transport::Udp) else {
        return std::ptr::null_mut();
    };
    let exit = if route == Route::Direct {
        Exit::bound((interface_index != 0).then_some(interface_index))
    } else {
        Exit::default()
    };
    let Some(active) = conn.register(selected.name, selected.proxied, selected.quality) else {
        return std::ptr::null_mut();
    };
    Arc::into_raw(start(selected.outbound, exit, callbacks, setup, idle, active)).cast_mut().cast()
}

/// # Safety
/// `handle` must come from a UDP session creation entry point and must not have been released.
unsafe fn session<'a>(handle: *const c_void) -> Option<&'a UdpSession> {
    // SAFETY: Guaranteed by caller.
    (!handle.is_null()).then(|| unsafe { &*handle.cast::<UdpSession>() })
}

/// Sends a datagram to `host:port`; the payload is copied during the call.
/// Returns 1 if enqueued, or 0 if dropped (not ready, queue full, or invalid target/payload).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn udp_send(
    handle: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    payload: *const u8,
    payload_length: usize,
) -> i32 {
    let Some(session) = (unsafe { session(handle) }) else {
        return 0;
    };
    if !session.ready.load(Ordering::Acquire)
        || port == 0
        || host.is_null()
        || host_length == 0
        || payload.is_null()
        || payload_length == 0
        || payload_length > MAX_DATAGRAM
    {
        return 0;
    }
    let Some(host) = crate::utf8(host, host_length) else {
        return 0;
    };
    // SAFETY: The caller guarantees this buffer remains readable for the call.
    let payload = unsafe { std::slice::from_raw_parts(payload, payload_length) }.to_vec();
    let packet = Packet {
        target: Target { host, port },
        payload,
    };
    i32::from(session.packets.try_send(packet).is_ok())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn udp_cancel(handle: *const c_void) {
    if let Some(session) = unsafe { session(handle) } {
        session.active_session.request_cancel();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn udp_release(handle: *mut c_void) {
    if !handle.is_null() {
        drop(unsafe { Arc::from_raw(handle.cast::<UdpSession>()) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::REASON_CONNECT;
    use crate::session_manager::ConnectionMeta;
    use std::net::UdpSocket;
    use std::sync::mpsc::{Receiver, Sender, channel};

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Ready,
        Datagram(String, u16, Vec<u8>),
        Closed(u8),
    }

    fn sender<'a>(context: *mut c_void) -> &'a Sender<Event> {
        // SAFETY: Test context points to a live Sender.
        unsafe { &*context.cast::<Sender<Event>>() }
    }
    extern "C" fn ready(context: *mut c_void) {
        sender(context).send(Event::Ready).unwrap();
    }
    extern "C" fn datagram(
        context: *mut c_void,
        host: *const u8,
        host_length: usize,
        port: u16,
        bytes: *const u8,
        length: usize,
    ) {
        let host =
            String::from_utf8(unsafe { std::slice::from_raw_parts(host, host_length) }.to_vec())
                .unwrap();
        let payload = unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec();
        sender(context)
            .send(Event::Datagram(host, port, payload))
            .unwrap();
    }
    extern "C" fn closed(context: *mut c_void, reason: u8) {
        sender(context).send(Event::Closed(reason)).unwrap();
    }

    struct Harness {
        engine: *mut c_void,
        // Must stay alive until the session finishes.
        _sender: Box<Sender<Event>>,
        events: Receiver<Event>,
        callbacks: UdpCallbacks,
    }

    impl Harness {
        fn new(config: &[u8]) -> Self {
            let engine = crate::engine_create(config.as_ptr(), config.len());
            assert!(!engine.is_null());
            let (tx, events) = channel();
            let mut tx = Box::new(tx);
            let callbacks = UdpCallbacks {
                context: (&mut *tx as *mut Sender<Event>).cast(),
                on_ready: ready,
                on_datagram: datagram,
                on_closed: closed,
            };
            Self {
                engine,
                _sender: tx,
                events,
                callbacks,
            }
        }

        fn next(&self) -> Event {
            self.events
                .recv_timeout(Duration::from_secs(5))
                .expect("timed out waiting for callback")
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            unsafe { crate::engine_destroy(self.engine) };
        }
    }

    fn send(handle: *const c_void, port: u16, payload: &[u8]) -> i32 {
        unsafe {
            udp_send(
                handle,
                b"127.0.0.1".as_ptr(),
                9,
                port,
                payload.as_ptr(),
                payload.len(),
            )
        }
    }

    fn echo() -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            while let Ok((count, peer)) = socket.recv_from(&mut buffer) {
                let _ = socket.send_to(&buffer[..count], peer);
            }
        });
        port
    }

    #[test]
    fn relays_datagrams_to_several_targets_and_closes_on_cancel() {
        let (first, second) = (echo(), echo());
        let harness = Harness::new(br#"{"rules":[]}"#);
        let meta = FlowMetadata {
            target_host: b"127.0.0.1".as_ptr(),
            target_host_length: 9,
            target_port: first,
            domain: std::ptr::null(),
            domain_length: 0,
            domain_source: 0,
            app_protocol: 0,
            app_name: std::ptr::null(),
            app_name_length: 0,
            app_identifier: std::ptr::null(),
            app_identifier_length: 0,
            app_path: std::ptr::null(),
            app_path_length: 0,
            app_ancestors: std::ptr::null(),
            app_ancestors_length: 0,
            app_signing_id: std::ptr::null(),
            app_signing_id_length: 0,
            app_executable: std::ptr::null(),
            app_executable_length: 0,
            app_owner_bundle_id: std::ptr::null(),
            app_owner_bundle_id_length: 0,
            matched_rule: std::ptr::null(),
            matched_rule_length: 0,
            rule_identity: std::ptr::null(),
            rule_identity_length: 0,
            tags: std::ptr::null(),
            tags_length: 0,
            route_trace: std::ptr::null(),
            route_trace_length: 0,
        };
        let handle = unsafe { udp_open(harness.engine, -1, &meta, 0, harness.callbacks) };
        assert!(!handle.is_null());
        assert_eq!(harness.next(), Event::Ready);
        assert_eq!(send(handle, first, b"one"), 1);
        assert_eq!(send(handle, second, b"two"), 1);
        let mut received = vec![harness.next(), harness.next()];
        received.sort_by_key(|event| format!("{event:?}"));
        assert_eq!(received, {
            let mut expected = vec![
                Event::Datagram("127.0.0.1".into(), first, b"one".to_vec()),
                Event::Datagram("127.0.0.1".into(), second, b"two".to_vec()),
            ];
            expected.sort_by_key(|event| format!("{event:?}"));
            expected
        });
        // Invalid datagrams are rejected without affecting the session.
        assert_eq!(send(handle, 0, b"x"), 0);
        unsafe { udp_cancel(handle) };
        assert_eq!(harness.next(), Event::Closed(REASON_CANCELLED));
        unsafe { udp_release(handle) };
        assert!(
            harness
                .events
                .recv_timeout(Duration::from_millis(100))
                .is_err()
        );
    }

    #[test]
    fn drops_datagrams_before_ready_and_when_the_queue_is_full() {
        let harness = Harness::new(br#"{"rules":[]}"#);
        let (tx, _rx) = mpsc::channel(1);
        let active_session = SessionManager::global().create_active(
            flow::Transport::Udp,
            ConnectionMeta {
                target_host: "127.0.0.1".into(),
                target_port: 9,
                ..ConnectionMeta::default()
            },
            "DIRECT",
            false,
        );
        let session = UdpSession {
            packets: tx,
            ready: AtomicBool::new(false),
            active_session,
        };
        let handle = (&session as *const UdpSession).cast::<c_void>();
        assert_eq!(send(handle, 9, b"early"), 0);
        session.ready.store(true, Ordering::Release);
        assert_eq!(send(handle, 9, b"a"), 1);
        assert_eq!(send(handle, 9, b"b"), 0, "should drop when queue is full");
        drop(harness);
    }

    #[test]
    fn closes_after_the_idle_period() {
        let harness = Harness::new(br#"{"rules":[]}"#);
        let engine = unsafe { &*harness.engine.cast::<Engine>() };
        let active_session = SessionManager::global().create_active(
            flow::Transport::Udp,
            ConnectionMeta {
                target_host: "127.0.0.1".into(),
                target_port: 53,
                ..ConnectionMeta::default()
            },
            "DIRECT",
            false,
        );
        let session = start(
            engine.direct(),
            Exit::default(),
            harness.callbacks,
            Duration::from_secs(15),
            Duration::from_millis(300),
            active_session,
        );
        assert_eq!(harness.next(), Event::Ready);
        assert_eq!(harness.next(), Event::Closed(REASON_DONE));
        drop(session);
    }

    #[test]
    fn reports_a_setup_failure_with_a_reason() {
        // Unbound SOCKS5 server: control connection is refused.
        let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = unused.local_addr().unwrap().port();
        drop(unused);
        let config = format!(
            r#"{{"proxies":[{{"name":"p","type":"socks5","server":"127.0.0.1","port":{port}}}],"rules":[]}}"#
        );
        let harness = Harness::new(config.as_bytes());
        let meta = FlowMetadata {
            target_host: b"127.0.0.1".as_ptr(),
            target_host_length: 9,
            target_port: port,
            domain: std::ptr::null(),
            domain_length: 0,
            domain_source: 0,
            app_protocol: 0,
            app_name: std::ptr::null(),
            app_name_length: 0,
            app_identifier: std::ptr::null(),
            app_identifier_length: 0,
            app_path: std::ptr::null(),
            app_path_length: 0,
            app_ancestors: std::ptr::null(),
            app_ancestors_length: 0,
            app_signing_id: std::ptr::null(),
            app_signing_id_length: 0,
            app_executable: std::ptr::null(),
            app_executable_length: 0,
            app_owner_bundle_id: std::ptr::null(),
            app_owner_bundle_id_length: 0,
            matched_rule: std::ptr::null(),
            matched_rule_length: 0,
            rule_identity: std::ptr::null(),
            rule_identity_length: 0,
            tags: std::ptr::null(),
            tags_length: 0,
            route_trace: std::ptr::null(),
            route_trace_length: 0,
        };
        let handle = unsafe { udp_open(harness.engine, 0, &meta, 0, harness.callbacks) };
        assert_eq!(harness.next(), Event::Closed(REASON_CONNECT));
        unsafe { udp_release(handle) };
        assert_eq!(
            unsafe { udp_open(harness.engine, 5, &meta, 0, harness.callbacks) },
            std::ptr::null_mut()
        );
    }
}
