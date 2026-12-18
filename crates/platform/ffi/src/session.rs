//! TCP session: Rust establishes the upstream connection and relays data, while Swift only handles reading from and writing to the application flow.
//!
//! Calling contract:
//! - All callbacks are invoked from the same task, so `on_closed` fires exactly once and no further callbacks occur afterward.
//! - After `on_connected`, the caller opens the application flow and calls `session_start`; no data is forwarded before then.
//! - App to upstream: at most one `session_write` may be in flight at a time, until `on_write_done` fires.
//!   That callback signals that the session has accepted the segment, though the previous segment may still be flushing upstream.
//!   Data is not copied; the caller must keep the buffer readable until the next `on_write_done` (when the prior segment has been written) or `on_closed`.
//!   After writing each segment, flushing is deferred if another segment is already queued so they are sent together; otherwise it flushes immediately so the final segment of interactive traffic is not delayed.
//! - Upstream to app: `on_data` transfers buffer ownership to the caller, which must free it with `session_buffer_free`;
//!   the caller must acknowledge bytes via `session_ack` once written to the application flow;
//!   upstream reads pause when unacknowledged bytes reach `DOWNLOAD_WINDOW`.
//! - `session_release` and freeing the callback context are only valid after `on_closed`.

use crate::session_manager::{Connection, FlowMetadata, SessionManager};
use ::session::fallback::{Alternate, ReplayBuffer, proxy_domain};
use engine::{Engine, Route, Selected};
use outbound::{BoxStream, Connected, Error, Exit, Outbound, Target};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::{Notify, mpsc};

/// Flushes the underlying buffer after writing, before letting the caller wait for a response or submit the next segment.
async fn write_flushed<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> std::io::Result<()> {
    writer.write_all(data).await?;
    writer.flush().await
}

/// Writes an upstream data segment. If the next message is already queued in the channel,
/// defer flushing and return it so both are flushed together; otherwise flush immediately
/// to avoid delaying the final segment of interactive traffic.
async fn write_segment<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    writes: &mut mpsc::Receiver<Write>,
) -> std::io::Result<Option<Write>> {
    writer.write_all(data).await?;
    match writes.try_recv() {
        Ok(next) => Ok(Some(next)),
        Err(_) => writer.flush().await.map(|()| None),
    }
}

use ::session::relay::ConnectError;
const READ_BUFFER: usize = 64 * 1024;
/// Hand over the read buffer directly when a downstream read is at least this large;
/// otherwise copy into a right-sized buffer so small reads do not pin full read buffers.
const HANDOVER: usize = 16 * 1024;
/// Upper bound on downstream bytes delivered to the app but not yet acknowledged.
const DOWNLOAD_WINDOW: usize = 512 * 1024;
const MAX_INITIAL: usize = 1 << 20;
/// Internal only: this attempt failed and may be retried over IPv4.
const REASON_RETRY: u8 = u8::MAX;

/// Reason code passed to `on_closed`.
pub(crate) const REASON_DONE: u8 = 0;
pub(crate) const REASON_TIMEOUT: u8 = 1;
pub(crate) const REASON_CONNECT: u8 = 2;
pub(crate) const REASON_HANDSHAKE: u8 = 3;
pub(crate) const REASON_TARGET: u8 = 4;
pub(crate) const REASON_TRANSFER: u8 = 5;
pub(crate) const REASON_CANCELLED: u8 = 6;
pub(crate) const REASON_UNSUPPORTED: u8 = 7;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SessionCallbacks {
    pub context: *mut c_void,
    pub on_connected: extern "C" fn(*mut c_void),
    /// Parameters: buffer pointer, data length in bytes, buffer capacity. Ownership transfers to the caller, who frees it via `session_buffer_free`.
    pub on_data: extern "C" fn(*mut c_void, *mut u8, usize, usize),
    pub on_eof: extern "C" fn(*mut c_void),
    pub on_write_done: extern "C" fn(*mut c_void),
    pub on_closed: extern "C" fn(*mut c_void, u8),
}

// SAFETY: The caller guarantees callbacks and `context` may be invoked from any thread.
unsafe impl Send for SessionCallbacks {}
unsafe impl Sync for SessionCallbacks {}

// Invoked via methods so async blocks capture `SessionCallbacks` as a whole (which is Send + Sync) rather than its raw pointer fields.
impl SessionCallbacks {
    fn connected(&self) {
        (self.on_connected)(self.context);
    }
    fn data(&self, buffer: Vec<u8>) {
        let mut buffer = std::mem::ManuallyDrop::new(buffer);
        (self.on_data)(self.context, buffer.as_mut_ptr(), buffer.len(), buffer.capacity());
    }
    fn eof(&self) {
        (self.on_eof)(self.context);
    }
    fn write_done(&self) {
        (self.on_write_done)(self.context);
    }
    fn closed(&self, reason: u8) {
        (self.on_closed)(self.context, reason);
    }
}

/// Caller-owned upstream payload that remains readable until the next `on_write_done` or `on_closed`.
struct Borrowed {
    pointer: *const u8,
    length: usize,
}

// SAFETY: The calling contract guarantees the buffer remains readable and unmodified while in use.
unsafe impl Send for Borrowed {}

impl Borrowed {
    fn as_slice(&self) -> &[u8] {
        if self.length == 0 {
            &[]
        } else {
            // SAFETY: See the type-level invariant.
            unsafe { std::slice::from_raw_parts(self.pointer, self.length) }
        }
    }
}

enum Write {
    Data(Borrowed),
    Shutdown,
}

pub struct Session {
    writes: mpsc::Sender<Write>,
    start: Notify,
    ack: Notify,
    /// Downstream bytes delivered to the app and not yet acknowledged.
    unacked: AtomicUsize,
    /// Both directions finished cleanly after the app half-closed its write side.
    transfer_complete: AtomicBool,
    /// Application has disconnected; stop delivering downstream data.
    cancelled: AtomicBool,
    pub(crate) active_session: Arc<Connection>,
}

impl Session {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.active_session.request_cancel();
    }
    /// Downstream reads do not yield when data is already buffered, so a cancel signal may arrive after a read completes; check again before delivery.
    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.active_session.is_cancelled()
    }
}

pub(crate) fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        // All connection relays and crypto share this runtime, sized to available CPU cores.
        let workers =
            std::thread::available_parallelism().map_or(2, |count| count.get().clamp(2, 8));
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name("cage-io")
            .enable_all()
            .build()
            .expect("failed to create async runtime")
    })
}

/// Logs diagnostics to the system log to aid troubleshooting upstream connect failures (omitting target addresses).
pub(crate) fn diagnostic(message: &str) {
    #[cfg(unix)]
    if let Ok(text) = std::ffi::CString::new(message) {
        // SAFETY: Both format string and argument are valid C strings.
        unsafe { libc::syslog(libc::LOG_NOTICE, c"Cage: %s".as_ptr(), text.as_ptr()) };
    }
    #[cfg(not(unix))]
    eprintln!("Cage: {message}");
}

pub(crate) fn failure_reason(error: &Error) -> u8 {
    match error {
        Error::InvalidTarget => REASON_TARGET,
        Error::Connect(_) => REASON_CONNECT,
        Error::Protocol(_) => REASON_HANDSHAKE,
        Error::Unsupported => REASON_UNSUPPORTED,
    }
}

/// Upstream connection parameters.
struct Upstream {
    outbound: Arc<dyn Outbound>,
    target: Target,
    alternate: Alternate,
    exit: Exit,
    timeout: Duration,
}

async fn run(
    session: Arc<Session>,
    guard: ::session::SessionGuard<'static>,
    upstream: Upstream,
    initial: Vec<u8>,
    mut writes: mpsc::Receiver<Write>,
    callbacks: SessionCallbacks,
) {
    let reason = tokio::select! {
        biased;
        _ = session.active_session.cancelled() => REASON_CANCELLED,
        reason = transfer(&session, &upstream, initial, &mut writes, callbacks) => reason,
    };
    let reason_text = match reason {
        REASON_DONE => "Closed",
        REASON_TIMEOUT => "Timed out",
        REASON_CONNECT => "Upstream connect failed",
        REASON_HANDSHAKE => "Handshake failed",
        REASON_TARGET => "Invalid target",
        REASON_TRANSFER => "Transfer interrupted",
        REASON_CANCELLED => "Disconnected",
        REASON_UNSUPPORTED => "Unsupported",
        _ => "Closed",
    };
    close(guard, reason, reason_text);
    callbacks.closed(reason);
}

/// Attaches any stashed error detail on abnormal termination; normal close and cancellation omit it.
pub(crate) fn close(guard: ::session::SessionGuard<'_>, reason: u8, reason_text: &str) {
    if reason == REASON_CANCELLED { guard.cancel(); return; }
    match guard.connection.take_error() {
        Some(error) if reason != REASON_DONE => guard.fail(reason_text, error),
        _ => guard.finish(reason_text),
    }
}

/// Dials the upstream and maps errors to a close reason code.
async fn connect(
    active: &Connection,
    outbound: &dyn Outbound,
    target: &Target,
    exit: Exit,
    timeout: Duration,
) -> Result<Connected<BoxStream>, u8> {
    let deadline=tokio::time::Instant::now()+timeout;
    let endpoint = format!("{}:{}", target.host, target.port);
    match ::session::relay::connect_tcp(active, outbound, target, exit, timeout).await {
        Err(ConnectError::Timeout) => {
            active.set_error(format!(
                "TCP outbound initialization timed out for {endpoint}: exceeded {}s",
                timeout.as_secs_f64()
            ));
            Err(REASON_TIMEOUT)
        }
        Err(ConnectError::Outbound(error)) => {
            let reason = failure_reason(&error);
            let error = format!("TCP outbound initialization failed for {endpoint}: {error:?}");
            diagnostic(&error);
            active.set_error(error);
            Err(reason)
        }
        Ok(stream) => {
            // The existing FFI callback gates application writes; until its
            // API exposes Pending explicitly it must wait for actual target
            // confirmation, including when using another pending protocol.
            if let Some(confirm)=stream.info.take_remote_confirm(){
                if let Err(error)=::session::relay::await_remote_confirm(confirm,deadline).await{
                    active.set_error(format!("TCP remote confirmation failed for {endpoint}: {error}"));
                    return Err(if error.kind()==std::io::ErrorKind::TimedOut{REASON_TIMEOUT}else{failure_reason(&::outbound::Error::Connect(error))});
                }
            }
            Ok(stream)
        },
    }
}

/// Data sent before the first upstream byte arrives. Proxy protocols such as TUIC report success
/// immediately and only surface upstream failure as an early stream close, so this data is retained
/// for replay against the fallback target.
struct Replay {
    /// Fallback still possible; disabled once upstream data arrives, the buffer overflows, or fallback occurs.
    buffer: ReplayBuffer,
    /// Application has half-closed its write side.
    shutdown: bool,
}

impl Replay {
    fn lock(cell: &Mutex<Replay>) -> std::sync::MutexGuard<'_, Replay> {
        cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Maps a transfer error to retry if fallback is still enabled, or transfer failure otherwise.
    fn failure(cell: &Mutex<Replay>) -> u8 {
        if Self::lock(cell).buffer.enabled() {
            REASON_RETRY
        } else {
            REASON_TRANSFER
        }
    }
}

async fn transfer(
    session: &Session,
    upstream: &Upstream,
    initial: Vec<u8>,
    writes: &mut mpsc::Receiver<Write>,
    callbacks: SessionCallbacks,
) -> u8 {
    let Upstream {
        outbound,
        target,
        alternate,
        exit,
        timeout,
    } = upstream;
    let (outbound, exit, timeout) = (&**outbound, *exit, *timeout);
    let endpoint = format!("{}:{}", target.host, target.port);
    let tracker = ::outbound::submission::Tracker::inherited();
    let mut can_fall_back = alternate.available();
    let connected = match tracker.scope(connect(&session.active_session, outbound, target, exit, timeout)).await {
        Ok(stream) => stream,
        Err(reason) => {
            let fallback = if can_fall_back && tracker.may_retry() {
                alternate.resolve(target).await
            } else {
                None
            };
            let Some(fallback) = fallback else {
                return reason;
            };
            can_fall_back = false;
            match tracker.scope(connect(&session.active_session, outbound, &fallback, exit, timeout)).await {
                Ok(stream) => stream,
                Err(reason) => return reason,
            }
        }
    };
    can_fall_back &= tracker.may_retry();
    session.active_session.set_connection_info(connected.info);
    let mut stream = connected.io;
    SessionManager::global().mark_connected(session.active_session.id);
    callbacks.connected();
    session.start.notified().await;

    let manager = SessionManager::global();
    if !initial.is_empty() {
        session.active_session.record_upload(&initial, manager);
    }
    let replay = Mutex::new(Replay {
        buffer: ReplayBuffer::new(can_fall_back, &initial),
        shutdown: false,
    });
    let mut head = initial;
    let mut resumed = false;
    loop {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let upload = async {
            if !head.is_empty() {
                write_flushed(&mut writer, &head).await.map_err(|e| {
                    session
                        .active_session
                        .set_error(format!("TCP upstream write failed for {endpoint}: {e}"));
                    Replay::failure(&replay)
                })?;
            }
            if resumed {
                if Replay::lock(&replay).shutdown {
                    let _ = writer.shutdown().await;
                    return Ok::<(), u8>(());
                }
            }
            let mut next = None;
            while let Some(message) = match next.take() {
                Some(message) => Some(message),
                None => writes.recv().await,
            } {
                match message {
                    Write::Data(data) => {
                        let data = data.as_slice();
                        {
                            let mut state = Replay::lock(&replay);
                            if state.buffer.enabled() {
                                state.buffer.record(data);
                            }
                        }
                        session.active_session.record_upload(data, manager);
                        // Acknowledge early so the app can read the next segment in parallel; retries resend this segment from the replay buffer.
                        callbacks.write_done();
                        next = write_segment(&mut writer, data, writes).await.map_err(|e| {
                            session
                                .active_session
                                .set_error(format!("TCP upstream write failed for {endpoint}: {e}"));
                            Replay::failure(&replay)
                        })?;
                    }
                    Write::Shutdown => {
                        Replay::lock(&replay).shutdown = true;
                        // Upstream may have already closed; ignoring half-close errors is safe.
                        let _ = writer.shutdown().await;
                        break;
                    }
                }
            }
            Ok(())
        };
        let download = async {
            let mut buffer = Vec::with_capacity(READ_BUFFER);
            let _buffer_memory = outbound::relay::BufferMemory::new(buffer.capacity());
            loop {
                let read = reader.read_buf(&mut buffer).await;
                if session.cancelled() {
                    return Err(REASON_CANCELLED);
                }
                match read {
                    Ok(0) => {
                        if Replay::lock(&replay).buffer.enabled() {
                            return Err(REASON_RETRY);
                        }
                        callbacks.eof();
                        return Ok::<(), u8>(());
                    }
                    Ok(count) => {
                        {
                            let mut state = Replay::lock(&replay);
                            state.buffer.disable();
                        }
                        session.active_session.record_download(count, manager);
                        // Account before delivery so acks cannot arrive ahead of the increment.
                        session.unacked.fetch_add(count, Ordering::AcqRel);
                        let delivered = if count >= HANDOVER {
                            std::mem::replace(&mut buffer, Vec::with_capacity(READ_BUFFER))
                        } else {
                            let copy = buffer.clone();
                            buffer.clear();
                            copy
                        };
                        callbacks.data(delivered);
                        while session.unacked.load(Ordering::Acquire) >= DOWNLOAD_WINDOW {
                            session.ack.notified().await;
                        }
                    }
                    Err(e) => {
                        session
                            .active_session
                            .set_error(format!("TCP downstream read failed for {endpoint}: {e}"));
                        return Err(Replay::failure(&replay));
                    }
                }
            }
        };
        match tokio::try_join!(upload, download) {
            Ok(_) => {
                if Replay::lock(&replay).shutdown {
                    session.transfer_complete.store(true, Ordering::SeqCst);
                    if session.unacked.load(Ordering::SeqCst) == 0 && !session.cancelled() {
                        session.active_session.mark_flow_complete();
                    }
                }
                return REASON_DONE;
            }
            Err(REASON_RETRY) => {
                session.transfer_complete.store(false, Ordering::SeqCst);
                head = {
                    let mut state = Replay::lock(&replay);
                    state.buffer.take_for_retry()
                };
                let Some(fallback) = alternate.resolve(target).await else {
                    session
                        .active_session
                        .set_error(format!("TCP upstream closed without sending data for {endpoint}"));
                    return REASON_TRANSFER;
                };
                stream = match tracker.scope(connect(&session.active_session, outbound, &fallback, exit, timeout)).await {
                    Ok(connected) => {
                        session.active_session.set_connection_info(connected.info);
                        connected.io
                    }
                    Err(reason) => return reason,
                };
                diagnostic("Primary target did not respond; switched to fallback target");
                resumed = true;
            }
            Err(reason) => return reason,
        }
    }
}

/// Creates a session and begins connecting. Negative `proxy` selects direct egress; otherwise it is a proxy index.
/// `interface_index` is the original egress interface, bound only for direct connections (0 means unbound).
/// Returns null for invalid arguments; otherwise the returned handle must be freed with `session_release` after `on_closed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_open(
    engine: *const c_void,
    proxy: i32,
    metadata: *const FlowMetadata,
    interface_index: u32,
    initial: *const u8,
    initial_length: usize,
    callbacks: SessionCallbacks,
) -> *mut c_void {
    if engine.is_null()
        || metadata.is_null()
        || (initial_length > 0 && initial.is_null())
        || initial_length > MAX_INITIAL
    {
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
    let domain = parsed.domain.as_deref().filter(|_| {
        matches!(parsed.domain_source.as_deref(), Some("sni" | "http" | "system" | "fakeIp"))
    });
    let (target, alternate) = tcp_targets(&parsed.target_host, parsed.target_port, domain, is_proxy);
    if parsed.rule_identity.is_none() && unsafe { (*metadata).rule_identity_length } == 0 { parsed.rule_identity = engine.rule_identity(parsed.matched_rule.as_deref()); }
    parsed.quality = quality;
    engine.finalize_route_trace(&mut parsed.route_trace, route);
    let active_session = SessionManager::global().create_active(flow::Transport::Tcp, parsed, name, is_proxy);
    let upstream = Upstream {
        outbound,
        target,
        alternate,
        exit,
        timeout: engine.tweak().connect_timeout(),
    };
    unsafe { start_session(active_session, upstream, initial, initial_length, callbacks) }
}

/// Hands a connection context off to the TCP relay task.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connection_open_tcp(
    connection: *mut c_void,
    interface_index: u32,
    initial: *const u8,
    initial_length: usize,
    callbacks: SessionCallbacks,
) -> *mut c_void {
    if (initial_length > 0 && initial.is_null()) || initial_length > MAX_INITIAL {
        return std::ptr::null_mut();
    }
    let Some(connection) = (unsafe { crate::connection::MacConnection::from_handle(connection) }) else {
        return std::ptr::null_mut();
    };
    let timeout = connection.engine.tweak().connect_timeout();
    let Some((conn, selected, route)) = connection.select(flow::Transport::Tcp) else {
        return std::ptr::null_mut();
    };
    let flow = conn.descriptor();
    let domain = flow.domain.as_deref().filter(|_| matches!(
        flow.domain_source,
        Some(flow::DomainSource::Sni | flow::DomainSource::Http | flow::DomainSource::System | flow::DomainSource::FakeIp)
    ));
    let (target, alternate) = tcp_targets(&flow.destination.host, flow.destination.port, domain, selected.proxied);
    let exit = if route == Route::Direct {
        Exit::bound((interface_index != 0).then_some(interface_index))
    } else {
        Exit::default()
    };
    let Some(active) = conn.register(selected.name, selected.proxied, selected.quality) else {
        return std::ptr::null_mut();
    };
    let upstream = Upstream { outbound: selected.outbound, target, alternate, exit, timeout };
    unsafe { start_session(active, upstream, initial, initial_length, callbacks) }
}

fn tcp_targets(host: &str, port: u16, reliable_domain: Option<&str>, is_proxy: bool) -> (Target, Alternate) {
    let ip_target = Target {
        host: host.to_owned(),
        port,
    };
    let reliable = reliable_domain.and_then(proxy_domain);
    let is_ip = ip_target.host.parse::<IpAddr>().is_ok();
    match reliable {
        Some(domain) if is_proxy && is_ip => (
            Target {
                host: domain,
                port,
            },
            Alternate::Target(ip_target),
        ),
        Some(domain) if !is_proxy && ip_target.host.parse::<Ipv6Addr>().is_ok() => {
            (ip_target, Alternate::Ipv4Lookup(domain))
        }
        _ => (ip_target, Alternate::None),
    }
}

unsafe fn start_session(
    active_session: Arc<Connection>,
    upstream: Upstream,
    initial: *const u8,
    initial_length: usize,
    callbacks: SessionCallbacks,
) -> *mut c_void {
    let initial = if initial_length == 0 {
        Vec::new()
    } else {
        // SAFETY: The caller guarantees this buffer remains readable for the call.
        unsafe { std::slice::from_raw_parts(initial, initial_length) }.to_vec()
    };
    let (writes, receiver) = mpsc::channel(2);
    let session = Arc::new(Session {
        writes,
        start: Notify::new(),
        ack: Notify::new(),
        unacked: AtomicUsize::new(0),
        transfer_complete: AtomicBool::new(false),
        cancelled: AtomicBool::new(false),
        active_session,
    });
    let guard = ::session::SessionGuard::new(SessionManager::global(), session.active_session.clone());
    runtime().spawn(run(session.clone(), guard, upstream, initial, receiver, callbacks));
    Arc::into_raw(session).cast_mut().cast()
}

/// # Safety
/// `handle` must come from `session_open` and must not have been released.
unsafe fn session<'a>(handle: *const c_void) -> Option<&'a Session> {
    // SAFETY: Guaranteed by caller.
    (!handle.is_null()).then(|| unsafe { &*handle.cast::<Session>() })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_start(handle: *const c_void) {
    if let Some(session) = unsafe { session(handle) } {
        session.start.notify_one();
    }
}

/// Acknowledges downstream bytes that have been written to the application flow.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_ack(handle: *const c_void, length: usize) {
    if let Some(session) = unsafe { session(handle) } {
        if let Ok(previous) =
            session
                .unacked
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |unacked| {
                    Some(unacked.saturating_sub(length))
                })
            && previous.saturating_sub(length) == 0
            && session.transfer_complete.load(Ordering::SeqCst)
            && !session.cancelled()
        {
            session.active_session.mark_flow_complete();
        }
        session.ack.notify_one();
    }
}

/// Writes application data upstream. Data is not copied and must remain readable until the next `on_write_done` or `on_closed`.
/// Fires `on_write_done` once accepted. Violating the one-in-flight contract or writing after close cancels the session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_write(
    handle: *const c_void,
    bytes: *const u8,
    length: usize,
) {
    let Some(session) = (unsafe { session(handle) }) else {
        return;
    };
    let data = Borrowed {
        pointer: bytes,
        length: if bytes.is_null() { 0 } else { length },
    };
    if session.writes.try_send(Write::Data(data)).is_err() {
        session.cancel();
    }
}

/// Frees a buffer transferred via `on_data`; `capacity` is the capacity passed to the callback. Callable from any thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_buffer_free(buffer: *mut u8, capacity: usize) {
    if !buffer.is_null() {
        // SAFETY: The buffer was transferred by `SessionCallbacks::data` and is freed at most once.
        drop(unsafe { Vec::from_raw_parts(buffer, 0, capacity) });
    }
}

/// Signals that the application has finished sending data and half-closes upstream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_close_write(handle: *const c_void) {
    if let Some(session) = unsafe { session(handle) }
        && session.writes.try_send(Write::Shutdown).is_err()
    {
        session.cancel();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_cancel(handle: *const c_void) {
    if let Some(session) = unsafe { session(handle) } {
        session.cancel();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_release(handle: *const c_void) {
    if !handle.is_null() {
        // SAFETY: Handle came from `Arc::into_raw` and is released at most once.
        drop(unsafe { Arc::from_raw(handle.cast::<Session>()) });
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn session_upload_flushes_buffer_before_waiting_for_response() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut client = tokio::io::BufStream::new(client);
        super::write_flushed(&mut client, b"request").await.unwrap();
        let mut request = [0; 7];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            server.read_exact(&mut request),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&request, b"request");
    }

    #[tokio::test]
    async fn upload_defers_the_flush_only_while_the_next_segment_waits() {
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let mut writer = tokio::io::BufWriter::new(client);
        let (tx, mut rx) = mpsc::channel(2);
        let segment = |data: &'static [u8]| Write::Data(Borrowed { pointer: data.as_ptr(), length: data.len() });
        let mut received = [0u8; 2];
        // Next segment is already queued: defer flushing this one.
        tx.try_send(segment(b"b")).unwrap();
        let next = super::write_segment(&mut writer, b"a", &mut rx).await.unwrap();
        let Some(Write::Data(next)) = next else { panic!("expected queued next segment") };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), server.read(&mut received))
                .await
                .is_err(),
            "peer should not receive data while flush is deferred"
        );
        // Final segment: flush immediately so both segments arrive together.
        assert!(super::write_segment(&mut writer, next.as_slice(), &mut rx).await.unwrap().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(1), server.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received, b"ab");
    }

    use super::*;
    use std::io::{Read, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc::{Receiver, Sender, channel};

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Connected,
        Data(Vec<u8>),
        Eof,
        WriteDone,
        Closed(u8),
    }

    fn sender<'a>(context: *mut c_void) -> &'a Sender<Event> {
        // SAFETY: Test context points to a live Sender.
        unsafe { &*context.cast::<Sender<Event>>() }
    }
    extern "C" fn connected(context: *mut c_void) {
        sender(context).send(Event::Connected).unwrap();
    }
    extern "C" fn data(context: *mut c_void, bytes: *mut u8, length: usize, capacity: usize) {
        let data = unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec();
        unsafe { session_buffer_free(bytes, capacity) };
        sender(context).send(Event::Data(data)).unwrap();
    }
    extern "C" fn eof(context: *mut c_void) {
        sender(context).send(Event::Eof).unwrap();
    }
    extern "C" fn write_done(context: *mut c_void) {
        sender(context).send(Event::WriteDone).unwrap();
    }
    extern "C" fn closed(context: *mut c_void, reason: u8) {
        sender(context).send(Event::Closed(reason)).unwrap();
    }

    struct Harness {
        engine: *mut c_void,
        // Must stay alive until the session finishes.
        _sender: Box<Sender<Event>>,
        events: Receiver<Event>,
        callbacks: SessionCallbacks,
    }

    impl Harness {
        fn new() -> Self {
            Self::with_config(r#"{"rules":[]}"#)
        }

        fn with_config(config: &str) -> Self {
            let engine = crate::engine_create(config.as_ptr(), config.len());
            assert!(!engine.is_null());
            let (tx, events) = channel();
            let mut tx = Box::new(tx);
            let callbacks = SessionCallbacks {
                context: (&mut *tx as *mut Sender<Event>).cast(),
                on_connected: connected,
                on_data: data,
                on_eof: eof,
                on_write_done: write_done,
                on_closed: closed,
            };
            Self {
                engine,
                _sender: tx,
                events,
                callbacks,
            }
        }

        fn open(&self, host: &str, port: u16, initial: &[u8]) -> *mut c_void {
            self.open_with_domain(host, port, "", initial)
        }

        fn open_with_domain(
            &self,
            host: &str,
            port: u16,
            domain: &str,
            initial: &[u8],
        ) -> *mut c_void {
            self.open_via(-1, host, port, (domain, 1), initial)
        }

        /// `domain` is `(name, source)`: 1 = system, 2 = SNI, 3 = DNS hint.
        fn open_via(
            &self,
            proxy: i32,
            host: &str,
            port: u16,
            domain: (&str, u8),
            initial: &[u8],
        ) -> *mut c_void {
            let (domain, source) = domain;
            let meta = FlowMetadata {
                target_host: host.as_ptr(),
                target_host_length: host.len(),
                target_port: port,
                domain: domain.as_ptr(),
                domain_length: domain.len(),
                domain_source: source,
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
            unsafe {
                session_open(
                    self.engine,
                    proxy,
                    &meta,
                    0,
                    initial.as_ptr(),
                    initial.len(),
                    self.callbacks,
                )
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

    fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    #[test]
    fn relays_both_directions_and_closes_after_both_halves_end() {
        let (listener, port) = listener();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 64];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => stream.write_all(&buffer[..count]).unwrap(),
                }
            }
        });
        let harness = Harness::new();
        let handle = harness.open("127.0.0.1", port, b"hello");
        assert!(!handle.is_null());
        assert_eq!(harness.next(), Event::Connected);
        unsafe { session_start(handle) };
        // Initial payload is sent with the session and delivered back via callback once echoed.
        assert_eq!(harness.next(), Event::Data(b"hello".to_vec()));
        unsafe { session_ack(handle, 5) };
        unsafe { session_write(handle, b"world".as_ptr(), 5) };
        assert_eq!(harness.next(), Event::WriteDone);
        assert_eq!(harness.next(), Event::Data(b"world".to_vec()));
        unsafe { session_ack(handle, 5) };
        // After the app half-closes, the server reads EOF and closes; the session finishes once both directions end.
        unsafe { session_close_write(handle) };
        assert_eq!(harness.next(), Event::Eof);
        assert_eq!(harness.next(), Event::Closed(REASON_DONE));
        unsafe { session_release(handle) };
    }

    #[test]
    fn stops_reading_when_the_window_is_full() {
        let (listener, port) = listener();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Far larger than socket buffers so an unthrottled reader would keep receiving chunks.
            let _ = stream.write_all(&vec![7u8; 8 << 20]);
        });
        let harness = Harness::new();
        let handle = harness.open("127.0.0.1", port, b"");
        assert_eq!(harness.next(), Event::Connected);
        unsafe { session_start(handle) };
        // Keep delivering without acks until the window fills and reading pauses.
        let mut delivered = 0;
        while let Ok(event) = harness.events.recv_timeout(Duration::from_millis(300)) {
            let Event::Data(data) = event else {
                panic!("unexpected event {event:?}")
            };
            delivered += data.len();
        }
        assert!(
            (DOWNLOAD_WINDOW..DOWNLOAD_WINDOW + READ_BUFFER).contains(&delivered),
            "{delivered}"
        );
        unsafe { session_ack(handle, delivered) };
        assert!(matches!(harness.next(), Event::Data(_)));
        unsafe { session_cancel(handle) };
        loop {
            match harness.next() {
                Event::Closed(reason) => {
                    assert_eq!(reason, REASON_CANCELLED);
                    break;
                }
                Event::Data(data) => unsafe { session_ack(handle, data.len()) },
                other => panic!("unexpected event {other:?}"),
            }
        }
        unsafe { session_release(handle) };
    }

    #[test]
    fn reports_failures_with_a_reason_and_no_other_callbacks() {
        let harness = Harness::new();
        // Unbound port.
        let (unused, port) = listener();
        drop(unused);
        let handle = harness.open("127.0.0.1", port, b"");
        assert_eq!(harness.next(), Event::Closed(REASON_CONNECT));
        unsafe { session_release(handle) };
        let handle = harness.open("", 80, b"");
        assert_eq!(harness.next(), Event::Closed(REASON_TARGET));
        unsafe { session_release(handle) };
        assert!(
            harness
                .events
                .recv_timeout(Duration::from_millis(100))
                .is_err()
        );
    }

    /// Listens on both IPv6 and IPv4 loopback on the same port; returns the IPv6 listener, IPv4 listener, and port.
    fn dual_listeners() -> (TcpListener, TcpListener, u16) {
        let v6 = TcpListener::bind("[::1]:0").unwrap();
        let port = v6.local_addr().unwrap().port();
        let v4 = TcpListener::bind(("127.0.0.1", port)).unwrap();
        (v6, v4, port)
    }

    #[test]
    fn falls_back_to_ipv4_when_the_ipv6_target_refuses() {
        let (v6, v4, port) = dual_listeners();
        drop(v6);
        std::thread::spawn(move || {
            let (mut stream, _) = v4.accept().unwrap();
            let mut buffer = [0u8; 16];
            let count = stream.read(&mut buffer).unwrap();
            stream.write_all(&buffer[..count]).unwrap();
        });
        let harness = Harness::new();
        let handle = harness.open_with_domain("::1", port, "localhost", b"hello");
        assert_eq!(harness.next(), Event::Connected);
        unsafe { session_start(handle) };
        assert_eq!(harness.next(), Event::Data(b"hello".to_vec()));
        unsafe { session_ack(handle, 5) };
        unsafe { session_close_write(handle) };
        assert_eq!(harness.next(), Event::Eof);
        assert_eq!(harness.next(), Event::Closed(REASON_DONE));
        unsafe { session_release(handle) };
    }

    #[test]
    fn replays_to_ipv4_when_the_ipv6_stream_ends_without_a_reply() {
        let (v6, v4, port) = dual_listeners();
        // Simulate an upstream that accepts the connection and then closes because IPv6 is unreachable.
        std::thread::spawn(move || drop(v6.accept().unwrap()));
        std::thread::spawn(move || {
            let (mut stream, _) = v4.accept().unwrap();
            let mut buffer = [0u8; 16];
            let mut received = Vec::new();
            while received.len() < 10 {
                let count = stream.read(&mut buffer).unwrap();
                assert_ne!(count, 0);
                received.extend_from_slice(&buffer[..count]);
            }
            stream.write_all(&received).unwrap();
        });
        let harness = Harness::new();
        let handle = harness.open_with_domain("::1", port, "localhost", b"hello");
        assert_eq!(harness.next(), Event::Connected);
        unsafe { session_start(handle) };
        unsafe { session_write(handle, b"world".as_ptr(), 5) };
        assert_eq!(harness.next(), Event::WriteDone);
        // Both the initial payload and subsequent data are replayed over IPv4 without disrupting the app.
        let mut echoed = Vec::new();
        while echoed.len() < 10 {
            match harness.next() {
                Event::Data(data) => {
                    echoed.extend_from_slice(&data);
                    unsafe { session_ack(handle, data.len()) };
                }
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert_eq!(echoed, b"helloworld");
        assert_eq!(harness.next(), Event::Eof);
        unsafe { session_cancel(handle) };
        assert_eq!(harness.next(), Event::Closed(REASON_CANCELLED));
        unsafe { session_release(handle) };
    }

    #[test]
    fn does_not_fall_back_without_a_domain() {
        let (v6, v4, port) = dual_listeners();
        drop(v6);
        let harness = Harness::new();
        let handle = harness.open("::1", port, b"");
        assert_eq!(harness.next(), Event::Closed(REASON_CONNECT));
        unsafe { session_release(handle) };
        assert!(v4.set_nonblocking(true).is_ok());
        assert!(v4.accept().is_err());
    }

    /// Answers one no-auth SOCKS5 `CONNECT` and returns the requested target (domain or IP string).
    /// When `refuse_domain` is true, rejects domain targets with "Host unreachable".
    fn socks_accept(listener: &TcpListener, refuse_domain: bool) -> (String, TcpStream) {
        let (mut stream, _) = listener.accept().unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[5, 0]).unwrap();
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).unwrap();
        let host = match header[3] {
            1 => {
                let mut octets = [0u8; 4];
                stream.read_exact(&mut octets).unwrap();
                std::net::Ipv4Addr::from(octets).to_string()
            }
            3 => {
                let mut length = [0u8; 1];
                stream.read_exact(&mut length).unwrap();
                let mut name = vec![0u8; usize::from(length[0])];
                stream.read_exact(&mut name).unwrap();
                String::from_utf8(name).unwrap()
            }
            other => panic!("unexpected address type: {other}"),
        };
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).unwrap();
        let refused = refuse_domain && header[3] == 3;
        stream
            .write_all(&[5, if refused { 4 } else { 0 }, 0, 1, 0, 0, 0, 0, 0, 0])
            .unwrap();
        (host, stream)
    }

    fn socks_harness() -> (Harness, TcpListener) {
        let (listener, port) = listener();
        let config = format!(
            r#"{{"proxies":[{{"name":"p","type":"socks5","server":"127.0.0.1","port":{port}}}],"rules":["MATCH,p"]}}"#
        );
        (Harness::with_config(&config), listener)
    }

    #[test]
    fn hands_reliable_domains_to_the_proxy_and_keeps_ips_otherwise() {
        let (harness, listener) = socks_harness();
        let (sender, received) = channel();
        std::thread::spawn(move || {
            for _ in 0..4 {
                let (host, stream) = socks_accept(&listener, false);
                sender.send(host).unwrap();
                drop(stream);
            }
        });
        // SNI and system-supplied domains are reliable; DNS hints, DNS-query flows, and empty domains fall back to IP; trailing dots are stripped.
        let cases = [
            (443, ("Example.test.", 2), "Example.test"),
            (443, ("example.test", 3), "203.0.113.7"),
            (53, ("example.test", 1), "203.0.113.7"),
            (443, ("", 0), "203.0.113.7"),
        ];
        for (port, domain, expected) in cases {
            let handle = harness.open_via(0, "203.0.113.7", port, domain, b"");
            assert_eq!(harness.next(), Event::Connected);
            assert_eq!(
                received.recv_timeout(Duration::from_secs(5)).unwrap(),
                expected
            );
            unsafe { session_cancel(handle) };
            assert_eq!(harness.next(), Event::Closed(REASON_CANCELLED));
            unsafe { session_release(handle) };
        }
    }

    #[test]
    fn uses_the_original_ip_when_the_proxy_refuses_the_domain() {
        let (harness, listener) = socks_harness();
        let (sender, received) = channel();
        std::thread::spawn(move || {
            let (host, _refused) = socks_accept(&listener, true);
            sender.send(host).unwrap();
            let (host, mut stream) = socks_accept(&listener, true);
            sender.send(host).unwrap();
            let mut buffer = [0u8; 16];
            let count = stream.read(&mut buffer).unwrap();
            stream.write_all(&buffer[..count]).unwrap();
        });
        let handle = harness.open_via(0, "203.0.113.7", 443, ("example.test", 2), b"hello");
        assert_eq!(harness.next(), Event::Connected);
        unsafe { session_start(handle) };
        assert_eq!(harness.next(), Event::Data(b"hello".to_vec()));
        assert_eq!(received.recv().unwrap(), "example.test");
        assert_eq!(received.recv().unwrap(), "203.0.113.7");
        unsafe { session_cancel(handle) };
        // Downstream reads continue without waiting for acks, so upstream EOF may arrive before cancel.
        let mut event = harness.next();
        if event == Event::Eof {
            event = harness.next();
        }
        assert_eq!(event, Event::Closed(REASON_CANCELLED));
        unsafe { session_release(handle) };
    }

    #[test]
    fn proxy_domain_accepts_hostnames_only() {
        assert_eq!(proxy_domain("Example.COM.").as_deref(), Some("Example.COM"));
        assert_eq!(proxy_domain("a_b-1.test").as_deref(), Some("a_b-1.test"));
        for invalid in [
            "",
            ".",
            "a..b",
            "1.2.3.4",
            "::1",
            "a b",
            "café.test",
            "a/b",
            "a:443",
        ] {
            assert_eq!(proxy_domain(invalid), None, "{invalid}");
        }
        assert_eq!(proxy_domain(&"a".repeat(64)), None);
    }

    #[test]
    fn cancel_before_start_closes_once() {
        let (listener, port) = listener();
        let harness = Harness::new();
        let handle = harness.open("127.0.0.1", port, b"");
        assert_eq!(harness.next(), Event::Connected);
        unsafe { session_cancel(handle) };
        assert_eq!(harness.next(), Event::Closed(REASON_CANCELLED));
        unsafe { session_release(handle) };
        assert!(
            harness
                .events
                .recv_timeout(Duration::from_millis(100))
                .is_err()
        );
        drop(listener);
    }

    #[test]
    fn async_session_ack_after_transfer_end_marks_flow_complete() {
        struct ReusableOutbound {
            port: u16,
            receipt: Arc<outbound::FlowCompletion>,
        }
        impl Outbound for ReusableOutbound {
            fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
                unreachable!()
            }
            fn connect_tcp_with_info<'a>(
                &'a self,
                _: &'a Target,
                _: Exit,
            ) -> outbound::ConnectingWithInfo<'a, BoxStream> {
                Box::pin(async move {
                    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", self.port))
                        .await
                        .map_err(Error::Connect)?;
                    Ok(Connected {
                        io: Box::new(tcp) as BoxStream,
                        info: outbound::ConnectionInfo::default()
                            .with_flow_completion(self.receipt.clone()),
                    })
                })
            }
        }

        let run_case = |ack_final_chunk: bool, cancel_before_ack: bool| {
            let (listener, port) = listener();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 16];
                let n = stream.read(&mut buf).unwrap();
                stream.write_all(&buf[..n]).unwrap();
                let _ = stream.read(&mut buf);
            });
            let receipt = Arc::new(outbound::FlowCompletion::default());
            let outbound: Arc<dyn Outbound> = Arc::new(ReusableOutbound {
                port,
                receipt: receipt.clone(),
            });
            let (tx, events) = channel();
            let mut tx = Box::new(tx);
            let callbacks = SessionCallbacks {
                context: (&mut *tx as *mut Sender<Event>).cast(),
                on_connected: connected,
                on_data: data,
                on_eof: eof,
                on_write_done: write_done,
                on_closed: closed,
            };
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
            let parsed = unsafe { meta.parse() }.unwrap();
            let active = SessionManager::global().create_active(
                flow::Transport::Tcp,
                parsed,
                "test",
                true,
            );
            let upstream = Upstream {
                outbound,
                target: Target {
                    host: "127.0.0.1".into(),
                    port,
                },
                alternate: Alternate::None,
                exit: Exit::default(),
                timeout: Duration::from_secs(5),
            };
            let handle =
                unsafe { start_session(active, upstream, b"ping".as_ptr(), 4, callbacks) };
            assert_eq!(
                events.recv_timeout(Duration::from_secs(5)).unwrap(),
                Event::Connected
            );
            unsafe { session_start(handle) };
            assert_eq!(
                events.recv_timeout(Duration::from_secs(5)).unwrap(),
                Event::Data(b"ping".to_vec())
            );
            // Half-close write BEFORE acknowledging the final downstream chunk so transfer finishes with `unacked == 4`.
            unsafe { session_close_write(handle) };
            assert_eq!(
                events.recv_timeout(Duration::from_secs(5)).unwrap(),
                Event::Eof
            );
            assert_eq!(
                events.recv_timeout(Duration::from_secs(5)).unwrap(),
                Event::Closed(REASON_DONE)
            );
            if cancel_before_ack {
                unsafe { session_cancel(handle) };
            }
            if ack_final_chunk {
                unsafe { session_ack(handle, 4) };
            }
            unsafe { session_release(handle) };
            drop(tx);
            runtime().block_on(receipt.wait())
        };

        assert!(run_case(true, false));
        assert!(!run_case(false, false));
        assert!(!run_case(true, true));
    }
}
