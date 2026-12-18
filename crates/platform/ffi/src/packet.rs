//! L3 entry point for callback-driven devices such as VPNs. Each instance owns an independent runtime, and stop waits for all callbacks to finish.
#[cfg(any(target_os = "android", target_os = "ios"))]
use crate::mobile_config::decode_mobile_config;
#[cfg(target_os = "android")]
use crate::mobile_config::mobile_engine;
use crate::write_error_buffer;
use engine::{Engine, LiveEngine, ProxyConfig};
use flow::InboundProtocol;
use outbound::Exit;
use std::{
    ffi::c_void,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
use tokio::sync::{mpsc as async_mpsc, oneshot};

type Output = extern "C" fn(*mut c_void, *const u8, usize) -> i32;
#[cfg(target_os = "android")]
mod android_connections;
mod route_analysis;
mod routes;
#[cfg(target_os = "android")]
use android_connections::{AndroidConnections, OwnerLookup};

struct Callback {
    context: *mut c_void,
    output: Output,
}
// SAFETY: The caller guarantees `context` can be accessed across threads and remains valid until stop returns.
unsafe impl Send for Callback {}
impl Callback {
    fn send(&self, packet: &[u8]) -> bool {
        (self.output)(self.context, packet.as_ptr(), packet.len()) == 1
    }
}

struct Status {
    running: AtomicBool,
    error: Mutex<String>,
    manager: Arc<::session::SessionManager>,
    #[cfg(target_os = "android")]
    diagnostics: std::sync::OnceLock<Box<dyn Fn() -> serde_json::Value + Send + Sync>>,
    #[cfg(target_os = "android")]
    connections: Option<Arc<AndroidConnections>>,
}
struct Handle {
    live: LiveEngine,
    network_changed: Arc<tokio::sync::Notify>,
    system_resolvers: Mutex<Option<engine::SystemResolvers>>,
    route_analysis: Mutex<route_analysis::Sampler>,
    #[cfg(any(target_os = "android", target_os = "ios"))]
    groups: Mutex<Option<runtime::group_health::MobileMonitor>>,
    input: async_mpsc::Sender<Vec<u8>>,
    mtu: usize,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
    status: Arc<Status>,
}

/// Returns a JSON memory snapshot of the active VPN core, or null if unavailable. Free the result with `free_string`.
///
/// # Safety
/// `handle` must be null or come from a start entry point, and must not be freed during the call.
#[cfg(any(target_os = "android", target_os = "ios"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memory_usage(handle: *const c_void) -> *mut std::ffi::c_char {
    let Some(handle) = (unsafe { handle.cast::<Handle>().as_ref() }) else {
        return std::ptr::null_mut();
    };
    let engine = handle.live.snapshot().engine;
    runtime::memory::sample(Some(&engine), 0, &handle.status.manager)
        .and_then(|snapshot| serde_json::to_vec(&snapshot).ok())
        .and_then(|json| std::ffi::CString::new(json).ok())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

struct PacketLimits {
    mtu: usize,
    #[cfg(target_os = "android")]
    send_capacity: usize,
    #[cfg(target_os = "android")]
    exit_signal: Option<std::os::fd::OwnedFd>,
    #[cfg(target_os = "android")]
    owner_lookup: Option<OwnerLookup>,
}

const STANDARD_PACKET_LIMITS: PacketLimits = PacketLimits {
    mtu: 1500,
    #[cfg(target_os = "android")]
    send_capacity: 256 << 10,
    #[cfg(target_os = "android")]
    exit_signal: None,
    #[cfg(target_os = "android")]
    owner_lookup: None,
};
impl Drop for Handle {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Creates a packet entry point; returns null on failure and writes a NUL-terminated error message if `error` is provided.
/// `output` is invoked from a worker thread and must synchronously consume the packet, returning 1 on success or 0 on failure.
/// `output` must not call stop or wait on a lock held by stop.
///
/// # Safety
/// `config` and `error` must be valid buffers for the given lengths; `context` must remain valid until stop returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_start(
    config: *const u8,
    length: usize,
    interface: u32,
    context: *mut c_void,
    output: Option<Output>,
    error: *mut u8,
    capacity: usize,
) -> *mut c_void {
    let live = crate::utf8(config, length)
        .ok_or_else(|| "Invalid configuration encoding".to_owned())
        .and_then(|text| serde_json::from_str::<ProxyConfig>(&text).map_err(|e| e.to_string()))
        .and_then(|config| {
            let engine = Engine::new_with_default_dns(&config, engine::DefaultDns::Packet)?;
            engine.validate_packet_rules()?;
            Ok(LiveEngine::new(Arc::new(engine), 0))
        });
    finish_start(
        live.and_then(|live| {
            start_packets(
                live,
                interface,
                context,
                output,
                ::session::Backend::WindowsVpn,
                None,
                STANDARD_PACKET_LIMITS,
            )
        }),
        error,
        capacity,
    )
}

/// Windows packet entry point that exposes connection management over a local named pipe without opening a network listener.
///
/// # Safety
/// All string pointers must be readable for their given lengths; other contracts match `packet_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_start_registered(
    config: *const u8,
    length: usize,
    interface: u32,
    directory: *const u8,
    directory_length: usize,
    context: *mut c_void,
    output: Option<Output>,
    error: *mut u8,
    capacity: usize,
) -> *mut c_void {
    let result = (|| {
        let config: ProxyConfig =
            serde_json::from_str(&crate::utf8(config, length).ok_or("Invalid configuration encoding")?)
                .map_err(|e| e.to_string())?;
        let mut engine = Engine::new_with_default_dns(&config, engine::DefaultDns::Packet)?;
        engine.validate_packet_rules()?;
        let directory = std::path::PathBuf::from(
            crate::utf8(directory, directory_length).ok_or("Invalid registration directory")?,
        );
        if !directory.is_absolute() {
            return Err("Registration directory must be an absolute path".into());
        }
        if let Some(service) = engine.dns().filter(|service| !service.is_default()) {
            let effective = config.effective()?;
            let context =
                serde_json::to_vec(effective.as_ref()).map_err(|error| error.to_string())?;
            service.persist_cache(&directory, &context);
            engine.set_fake_ip_storage(&directory);
        }
        start_packets(
            LiveEngine::new(Arc::new(engine), 0),
            interface,
            context,
            output,
            ::session::Backend::WindowsVpn,
            Some(directory),
            STANDARD_PACKET_LIMITS,
        )
    })();
    finish_start(result, error, capacity)
}

/// Reuses the engine provided by the host runtime without creating separate configuration or management services.
///
/// # Safety
/// `engine` must be a valid engine handle; callback and buffer contracts match `packet_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_start_engine(
    engine: *const c_void,
    interface: u32,
    context: *mut c_void,
    output: Option<Output>,
    error: *mut u8,
    capacity: usize,
) -> *mut c_void {
    let result = unsafe {
        start_managed_packets(engine, interface, context, output, STANDARD_PACKET_LIMITS)
    };
    finish_start(result, error, capacity)
}

/// Updates the system DNS resolver list provided by the active physical network (comma- or whitespace-separated numeric IPs, supporting `%interface` scopes).
/// Passing an empty string clears any previously injected system resolvers.
///
/// # Safety
/// `handle` must be valid and not accessed concurrently with stop; `resolvers` must be null or point to a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_set_system_resolvers(
    handle: *mut c_void,
    resolvers: *const std::ffi::c_char,
) {
    if handle.is_null() {
        return;
    }
    let handle = unsafe { &*handle.cast::<Handle>() };
    let parsed = if resolvers.is_null() {
        Vec::new()
    } else {
        match unsafe { std::ffi::CStr::from_ptr(resolvers) }.to_str() {
            Ok(text) => engine::SystemResolvers::parse_physical(text),
            Err(_) => return,
        }
    };
    let mut slot = handle.system_resolvers.lock().unwrap();
    if let Some(existing) = slot.as_ref() {
        existing.set(parsed);
        drop(slot);
        handle.network_changed.notify_one();
    } else {
        let created = engine::SystemResolvers::new(parsed);
        handle
            .live
            .snapshot()
            .engine
            .attach_system_resolvers(created.clone());
        *slot = Some(created);
    }
}

/// Notifies active outbounds in the packet tunnel that the physical host network changed (`0` = keep current/unbound interface).
///
/// # Safety
/// `handle` must be null or valid and not accessed concurrently with stop.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_notify_network_change(handle: *mut c_void, interface: u32) {
    let Some(handle) = (unsafe { handle.cast::<Handle>().as_ref() }) else {
        return;
    };
    if interface != 0 {
        handle.live.set_inbound_exit(Exit::bound(Some(interface)));
    }
    handle.network_changed.notify_one();
}

unsafe fn start_managed_packets(
    engine: *const c_void,
    interface: u32,
    context: *mut c_void,
    output: Option<Output>,
    limits: PacketLimits,
) -> Result<Handle, String> {
    if engine.is_null() {
        Err("Invalid engine".into())
    } else {
        // SAFETY: The caller holds this Arc<Engine> for the duration of the call.
        let pointer = engine.cast::<Engine>();
        unsafe { Arc::increment_strong_count(pointer) };
        let engine = unsafe { Arc::from_raw(pointer) };
        let previous_interface = engine.swap_packet_interface(interface);
        #[cfg(target_os = "ios")]
        let platform = ::session::Backend::IosVpn;
        #[cfg(not(target_os = "ios"))]
        let platform = ::session::Backend::MacosPacket;
        let handle = start_packets(
            LiveEngine::new(engine, 0),
            interface,
            context,
            output,
            platform,
            None,
            limits,
        )?;
        if previous_interface != 0 && previous_interface != interface {
            handle.network_changed.notify_one();
        }
        Ok(handle)
    }
}

/// Publishes a new engine generation while existing connections retain their previous snapshot.
///
/// # Safety
/// `handle` and `engine` must be valid and not accessed concurrently with stop.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_update_engine(handle: *mut c_void, engine: *const c_void) {
    if handle.is_null() || engine.is_null() {
        return;
    }
    let handle = unsafe { &*handle.cast::<Handle>() };
    let pointer = engine.cast::<Engine>();
    unsafe { Arc::increment_strong_count(pointer) };
    let engine = unsafe { Arc::from_raw(pointer) };
    let resolvers = handle.system_resolvers.lock().unwrap();
    if let Some(resolvers) = resolvers.as_ref() {
        engine.attach_system_resolvers(resolvers.clone());
    }
    handle
        .live
        .publish(engine, handle.live.snapshot().revision + 1);
}

/// Reads core status; returns an error string on failure or null while running normally. Free the result with `free_string`.
///
/// # Safety
/// `handle` must be valid and not accessed concurrently with stop.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_error(handle: *mut c_void) -> *mut std::ffi::c_char {
    if handle.is_null() {
        return std::ptr::null_mut();
    }
    let handle = unsafe { &*handle.cast::<Handle>() };
    if handle.status.running.load(Ordering::Acquire) {
        return std::ptr::null_mut();
    }
    let error = handle.status.error.lock().unwrap();
    std::ffi::CString::new(if error.is_empty() {
        "Packet forwarding has stopped"
    } else {
        &error
    })
    .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

#[cfg(target_os = "android")]
struct AndroidRuntime {
    engine: Arc<Engine>,
    config: Option<ProxyConfig>,
}

/// Compiles once so the caller can inspect the capture plan and then start or hot-reload with it.
///
/// # Safety
/// `config` and `error` must point to valid buffers for the given lengths; the returned handle must be freed.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_prepare_runtime(
    config: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut c_void {
    let result = decode_mobile_config(config, length).and_then(|config| {
        let engine = Arc::new(Engine::new_mobile_packet(&config, true)?);
        Ok(AndroidRuntime {
            engine,
            config: Some(config),
        })
    });
    match result {
        Ok(runtime) => Box::into_raw(Box::new(runtime)).cast(),
        Err(message) => {
            write_error_buffer(&message, error, capacity);
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// `runtime` must be null or valid, and must not be accessed concurrently with start, reload, or release.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_runtime_plan(runtime: *const c_void) -> *mut std::ffi::c_char {
    let Some(runtime) = (unsafe { runtime.cast::<AndroidRuntime>().as_ref() }) else {
        return std::ptr::null_mut();
    };
    std::ffi::CString::new(routes::android_tunnel_plan(&runtime.engine).to_string())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

/// # Safety
/// `runtime` must be null or come from `android_prepare_runtime`, and must be freed at most once.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_release_runtime(runtime: *mut c_void) {
    if !runtime.is_null() {
        drop(unsafe { Box::from_raw(runtime.cast::<AndroidRuntime>()) });
    }
}

/// Configure automatic group checks on iOS on the current physical egress.
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ios_update_group_health(
    handle: *mut c_void,
    config: *const u8,
    length: usize,
    interface: u32,
) {
    let Ok(mut config) = decode_mobile_config(config, length) else {
        return;
    };
    config.resources_resolved = true;
    let Some(handle) = (unsafe { handle.cast::<Handle>().as_ref() }) else {
        return;
    };
    handle.update_groups(config, Some(interface));
}

/// Publish a prepared configuration generation while retaining existing flows.
///
/// # Safety
/// Both handles must be valid or null. The prepared runtime is used at most once,
/// and neither handle may be freed concurrently.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_reload_proxy_config(
    handle: *mut c_void,
    runtime: *mut c_void,
) -> i32 {
    let Some(handle) = (unsafe { handle.cast::<Handle>().as_ref() }) else {
        return 0;
    };
    let Some(runtime) = (unsafe { runtime.cast::<AndroidRuntime>().as_mut() }) else {
        return 0;
    };
    let previous = handle.live.snapshot();
    if routes::android_tunnel_plan(&previous.engine) != routes::android_tunnel_plan(&runtime.engine)
    {
        return 0;
    }
    let Some(config) = runtime.config.take() else {
        return 0;
    };
    let resolvers = handle.system_resolvers.lock().unwrap();
    if let Some(resolvers) = resolvers.as_ref() {
        runtime.engine.attach_system_resolvers(resolvers.clone());
    }
    handle
        .live
        .publish(runtime.engine.clone(), previous.revision + 1);
    drop(resolvers);
    handle.update_groups(config, None);
    1
}

#[cfg(any(target_os = "android", target_os = "ios"))]
impl Handle {
    fn update_groups(&self, config: ProxyConfig, interface: Option<u32>) {
        let mut groups = self.groups.lock().unwrap();
        if let Some(monitor) = groups.as_ref() {
            monitor.update(config, self.live.snapshot().revision);
        } else {
            *groups = runtime::group_health::MobileMonitor::start(config, interface);
        }
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mobile_group_status(handle: *mut c_void) -> *mut std::ffi::c_char {
    let Some(handle) = (unsafe { handle.cast::<Handle>().as_ref() }) else {
        return std::ptr::null_mut();
    };
    let status = handle
        .groups
        .lock()
        .unwrap()
        .as_ref()
        .map_or_else(Vec::new, |monitor| monitor.status());
    serde_json::to_string(&status)
        .ok()
        .and_then(|json| std::ffi::CString::new(json).ok())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

/// Validates the Android configuration and returns the capture plan; writes to `error` on failure. Free the result with `free_string`.
/// # Safety
/// `config` and `error` must point to valid buffers for the given lengths.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_plan(
    config: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut std::ffi::c_char {
    match mobile_engine(config, length) {
        Ok(engine) => std::ffi::CString::new(routes::android_tunnel_plan(&engine).to_string())
            .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw),
        Err(message) => {
            write_error_buffer(&message, error, capacity);
            std::ptr::null_mut()
        }
    }
}

/// Android VPN routing excludes the host app, so the core uses the system egress directly.
/// # Safety
/// `runtime` must be an exclusively owned prepared handle started at most once. Callback contracts match `packet_start`.
/// `exit_fd` must be a valid pipe write end for the duration of the call.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_start(
    runtime: *mut c_void,
    mtu: usize,
    send_capacity: usize,
    exit_fd: std::os::fd::RawFd,
    context: *mut c_void,
    output: Option<Output>,
    owner_lookup: Option<OwnerLookup>,
    error: *mut u8,
    capacity: usize,
) -> *mut c_void {
    let result = (|| {
        if !(1500..=9000).contains(&mtu) {
            return Err("Android VPN MTU is out of range".into());
        }
        if !((256 << 10)..=(1 << 20)).contains(&send_capacity) {
            return Err("Android VPN TCP send buffer size is out of range".into());
        }
        let runtime =
            unsafe { runtime.cast::<AndroidRuntime>().as_mut() }.ok_or("Invalid VPN configuration")?;
        let config = runtime.config.take().ok_or("VPN configuration already used")?;
        // The worker thread owns a duplicate descriptor and closes its write end on exit to wake Android's poll.
        let exit_signal = unsafe { std::os::fd::BorrowedFd::borrow_raw(exit_fd) }
            .try_clone_to_owned()
            .map_err(|error| error.to_string())?;
        let handle = start_packets(
            LiveEngine::new(runtime.engine.clone(), 0),
            0,
            context,
            output,
            ::session::Backend::AndroidVpn,
            None,
            PacketLimits {
                mtu,
                send_capacity,
                exit_signal: Some(exit_signal),
                owner_lookup,
            },
        )?;
        handle.update_groups(config, None);
        Ok(handle)
    })();
    finish_start(result, error, capacity)
}

/// Returns an on-demand userspace TCP diagnostic sample. The caller must read it before stop and free the returned string.
/// # Safety
/// `handle` must be valid and not accessed concurrently with stop.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_tcp_diagnostics(handle: *mut c_void) -> *mut std::ffi::c_char {
    let handle = unsafe { &*handle.cast::<Handle>() };
    let Some(sample) = handle.status.diagnostics.get() else {
        return std::ptr::null_mut();
    };
    std::ffi::CString::new(sample().to_string())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

/// Returns the connection snapshot JSON for the current packet-forwarding session (matching the desktop `ConnectionSnapshot` schema). Free the result with `free_string`.
///
/// # Safety
/// `handle` must be null or valid and not accessed concurrently with stop.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_connections(handle: *mut c_void) -> *mut std::ffi::c_char {
    if handle.is_null() {
        return std::ptr::null_mut();
    }
    let handle = unsafe { &*handle.cast::<Handle>() };
    #[cfg(target_os = "android")]
    if let Some(connections) = handle.status.connections.as_ref() {
        return connections
            .snapshot()
            .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw);
    }
    std::ffi::CString::new(handle.status.manager.snapshot_json())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

#[cfg(target_os = "ios")]
/// Contains only cumulative counters and outbound/rule summaries for the current session.
///
/// # Safety
/// `handle` must be null or valid and not accessed concurrently with stop. Free the returned string with `free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ios_traffic_summary(handle: *mut c_void) -> *mut std::ffi::c_char {
    let Some(handle) = (unsafe { handle.cast::<Handle>().as_ref() }) else {
        return std::ptr::null_mut();
    };
    serde_json::to_string(&handle.status.manager.summary())
        .ok()
        .and_then(|json| std::ffi::CString::new(json).ok())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

/// Recent route and destination-region statistics without per-connection details. Free the returned string with `free_string`.
///
/// # Safety
/// `handle` must be null or valid and not accessed concurrently with stop.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_route_analysis(handle: *mut c_void) -> *mut std::ffi::c_char {
    let Some(handle) = (unsafe { handle.cast::<Handle>().as_ref() }) else {
        return std::ptr::null_mut();
    };
    static REGIONS: std::sync::OnceLock<Option<geo::IpLookup>> = std::sync::OnceLock::new();
    let regions = REGIONS
        .get_or_init(|| geo::IpLookup::regions().ok())
        .as_ref();
    let engine = handle.live.snapshot().engine;
    let mut sampler = handle.route_analysis.lock().unwrap();
    let analysis = sampler.sample(handle.status.manager.snapshot(), |ip| {
        if engine
            .fake_ip_ranges()
            .iter()
            .any(|range| range.contains(&ip))
        {
            return None;
        }
        regions?.country(ip)
    });
    serde_json::to_vec(&analysis)
        .ok()
        .and_then(|bytes| std::ffi::CString::new(bytes).ok())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

/// Actively disconnects the active connection with the given ID; returns 1 if cancellation was initiated, 0 otherwise.
///
/// # Safety
/// `handle` must be null or valid and not accessed concurrently with stop.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_close_connection(handle: *mut c_void, id: u64) -> i32 {
    if handle.is_null() {
        return 0;
    }
    let handle = unsafe { &*handle.cast::<Handle>() };
    i32::from(handle.status.manager.abort(id))
}

/// Actively disconnects all active connections; returns 1 if `handle` is valid, 0 otherwise.
///
/// # Safety
/// `handle` must be null or valid and not accessed concurrently with stop.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_close_all_connections(handle: *mut c_void) -> i32 {
    if handle.is_null() {
        return 0;
    }
    let handle = unsafe { &*handle.cast::<Handle>() };
    handle.status.manager.abort_all();
    1
}

/// # Safety
/// `handle` must be valid and not accessed concurrently with stop. The caller must free the returned string.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_connections(handle: *mut c_void) -> *mut std::ffi::c_char {
    unsafe { packet_connections(handle) }
}

enum PacketOutput {
    Adapted(async_mpsc::Receiver<std::io::Result<Vec<u8>>>),
    #[cfg(target_os = "android")]
    Native(async_mpsc::Receiver<Vec<u8>>),
}

impl PacketOutput {
    async fn inject(self, callback: Callback) -> Result<(), String> {
        fn send(callback: &Callback, packet: &[u8]) -> Result<(), String> {
            if callback.send(packet) {
                Ok(())
            } else {
                Err("VPN packet injection failed".into())
            }
        }
        match self {
            Self::Adapted(mut output) => {
                while let Some(packet) = output.recv().await {
                    send(&callback, &packet.map_err(|error| error.to_string())?)?;
                }
            }
            #[cfg(target_os = "android")]
            Self::Native(mut output) => {
                const BATCH: usize = 32;
                let mut packets = Vec::with_capacity(BATCH);
                while output.recv_many(&mut packets, BATCH).await != 0 {
                    for packet in packets.drain(..) {
                        send(&callback, &packet)?;
                    }
                }
            }
        }
        Err("Network stack output closed".into())
    }
}

fn start_packets(
    live: LiveEngine,
    interface: u32,
    context: *mut c_void,
    output: Option<Output>,
    platform: ::session::Backend,
    management: Option<std::path::PathBuf>,
    limits: PacketLimits,
) -> Result<Handle, String> {
    let result = (|| -> Result<Handle, String> {
        let android = platform == ::session::Backend::AndroidVpn;
        let managed = platform != ::session::Backend::WindowsVpn;
        let inbound = match platform {
            ::session::Backend::AndroidVpn => "android-vpn",
            ::session::Backend::MacosPacket => "macos-packet",
            ::session::Backend::IosVpn => "ios-vpn",
            _ => "windows-vpn",
        };
        if interface == 0 && !android {
            return Err("Physical egress interface must be specified".into());
        }
        if !android {
            live.snapshot()
                .engine
                .application_filter()
                .validate_backend(engine::BackendKind::Packet)?;
            if managed {
                live.snapshot().engine.validate_packet_rules()?;
            }
        }
        let callback = Callback {
            context,
            output: output.ok_or("Missing packet injection callback")?,
        };
        #[cfg(target_os = "android")]
        let connections = android.then(|| Arc::new(AndroidConnections::default()));
        #[cfg(target_os = "android")]
        let manager = connections.as_ref().map_or_else(
            || ::session::SessionManager::global().clone(),
            |c| c.manager(),
        );
        #[cfg(not(target_os = "android"))]
        let manager = ::session::SessionManager::global().clone();
        let status = Arc::new(Status {
            running: AtomicBool::new(false),
            error: Mutex::new(String::new()),
            manager,
            #[cfg(target_os = "android")]
            diagnostics: std::sync::OnceLock::new(),
            #[cfg(target_os = "android")]
            connections,
        });
        let state = status.clone();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (stop, stopped) = oneshot::channel();
        let network_changed = Arc::new(tokio::sync::Notify::new());
        let worker_network_changed = network_changed.clone();
        let worker_live = live.clone();
        let worker = thread::Builder::new().name("cage-vpn-packet".into()).spawn(move || {
            #[cfg(target_os = "android")]
            let _exit_signal = limits.exit_signal;
            let result = (|| -> Result<(), String> {
                let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e| e.to_string())?;
                runtime.block_on(async {
                    let exit = Exit::bound((interface != 0).then_some(interface));
                    let engine = worker_live;
                    engine.set_inbound_exit(exit);
                    let notify_live = engine.clone();
                    let _network_observer = tokio::spawn(async move {
                        loop {
                            worker_network_changed.notified().await;
                            notify_live.notify_network_change().await;
                        }
                    });
                    let _dns = if android || platform == ::session::Backend::IosVpn {
                        None
                    } else {
                        engine.start_dns_listeners(exit)?
                    };
                    let _management = if managed { None } else {
                        Some(match &management {
                            Some(directory) => {
                                #[cfg(windows)]
                                { ::session::management::RuntimeServer::start_pipe(::session::SessionManager::global().clone(), "Cage VPN", &directory) }
                                #[cfg(not(windows))]
                                { let _ = directory; Err(std::io::Error::other("This management channel is only supported on Windows")) }
                            },
                            None => ::session::management::RuntimeServer::start(::session::SessionManager::global().clone(), "Cage VPN"),
                        }.map_err(|e| e.to_string())?)
                    };
                    #[cfg(feature = "connection-history")]
                    let _history = if !managed {
                        let directory = management.as_ref().and_then(|p| p.parent()).map(std::path::Path::to_path_buf)
                            .unwrap_or_else(::session::management::runtime_directory);
                        let manager = ::session::SessionManager::global().clone();
                        let history = Arc::new(runtime::history::History::start(&directory, manager.clone()));
                        let weak = Arc::downgrade(&history);
                        *manager.history.handler.lock().unwrap() = Some(Arc::new(move |value| {
                            let request = serde_json::from_value(value).map_err(|e| e.to_string())?;
                            let page = weak.upgrade().ok_or("Background service has stopped")?.query(request)?;
                            serde_json::to_value(page).map_err(|e| e.to_string())
                        }));
                        Some(history)
                    } else { None };
                    let (input, output, backend) = if android {
                        #[cfg(target_os = "android")]
                        {
                            let (io, backend) = packet::PacketBackend::for_android(limits.mtu, limits.send_capacity).map_err(|e| e.to_string())?;
                            let stack = io.stack;
                            let _ = state.diagnostics.set(Box::new(move || {
                                let stats = stack.recovery_statistics();
                                let flows: Vec<_> = stack.send_states().into_iter()
                                    .filter(|flow| flow.flight != 0 || flow.unsent != 0)
                                    .take(16)
                                    .map(|flow| serde_json::json!({
                                        "cwnd": flow.congestion_window, "flight": flow.flight,
                                        "peerWindow": flow.peer_window, "unsent": flow.unsent,
                                        "srttUs": flow.smoothed_rtt.map(|rtt| rtt.as_micros() as u64),
                                        "retransmitted": flow.statistics.retransmitted_bytes,
                                    })).collect();
                                serde_json::json!({
                                    "flows": flows, "retransmitted": stats.retransmitted_bytes,
                                    "rto": stats.rto, "fastRecovery": stats.fast_responses,
                                })
                            }));
                            (io.input, PacketOutput::Native(io.output), backend)
                        }
                        #[cfg(not(target_os = "android"))]
                        unreachable!("Android VPN only runs on Android")
                    } else {
                        let (io, backend) = packet::PacketBackend::with_icmp(limits.mtu, !managed).map_err(|e| e.to_string())?;
                        (io.input, PacketOutput::Adapted(io.output), backend)
                    };
                    #[cfg(target_os = "android")]
                    let metadata = state.connections.as_ref().map_or_else(Default::default, |connections| {
                        connections.track(limits.owner_lookup.map(|lookup| android_connections::Lookup::new(&callback, lookup)))
                    });
                    #[cfg(not(target_os = "android"))]
                    let metadata = packet_relay::PacketMetadata::default();
                    state.running.store(true, Ordering::Release);
                    ready_tx.send(Ok(input)).map_err(|e| e.to_string())?;
                    tokio::select! {
                        _ = stopped => Ok(()),
                        result = output.inject(callback) => result,
                        result = packet_relay::serve(backend, engine, inbound.into(), exit, InboundProtocol::Transparent, platform, metadata) => result.map_err(|e| e.to_string()),
                    }
                })
            })();
            if let Err(error) = result {
                *state.error.lock().unwrap() = error.clone();
                let _ = ready_tx.send(Err(error));
            }
            state.running.store(false, Ordering::Release);
        }).map_err(|e| e.to_string())?;
        match ready_rx.recv() {
            Ok(Ok(input)) => Ok(Handle {
                live,
                network_changed,
                system_resolvers: Mutex::new(None),
                route_analysis: Mutex::default(),
                #[cfg(any(target_os = "android", target_os = "ios"))]
                groups: Mutex::new(None),
                input,
                mtu: limits.mtu,
                stop: Some(stop),
                worker: Some(worker),
                status,
            }),
            result => {
                let _ = stop.send(());
                let _ = worker.join();
                Err(match result {
                    Ok(Err(error)) => error,
                    _ => "VPN worker thread failed to start".into(),
                })
            }
        }
    })();
    result
}

fn finish_start(result: Result<Handle, String>, error: *mut u8, capacity: usize) -> *mut c_void {
    match result {
        Ok(handle) => Box::into_raw(Box::new(handle)).cast(),
        Err(message) => {
            write_error_buffer(&message, error, capacity);
            std::ptr::null_mut()
        }
    }
}

/// Copies an IP packet and enqueues it without blocking: 1 = queued, 0 = queue full (dropped), -1 = stopped or invalid packet.
///
/// # Safety
/// `handle` must be valid and not accessed concurrently with stop; `data` must be readable for `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_input(handle: *mut c_void, data: *const u8, length: usize) -> i32 {
    if handle.is_null() || data.is_null() {
        return -1;
    }
    let handle = unsafe { &*handle.cast::<Handle>() };
    if !(20..=handle.mtu).contains(&length) || !handle.status.running.load(Ordering::Acquire) {
        return -1;
    }
    let packet = unsafe { std::slice::from_raw_parts(data, length) };
    if !matches!(packet[0] >> 4, 4 | 6) || (packet[0] >> 4 == 6 && length < 40) {
        return -1;
    }
    match handle.input.try_reserve() {
        Ok(permit) => {
            permit.send(packet.to_vec());
            1
        }
        Err(async_mpsc::error::TrySendError::Full(_)) => 0,
        Err(async_mpsc::error::TrySendError::Closed(_)) => -1,
    }
}

/// Stops the entry point and frees the handle; `output` is never called after this returns.
///
/// # Safety
/// `handle` must be null or come from a start function, must be freed at most once, and must not be used concurrently with other handle operations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_stop(handle: *mut c_void) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle.cast::<Handle>()) });
    }
}

#[cfg(test)]
mod tunnel_tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    static PACKET_SESSIONS: Mutex<()> = Mutex::new(());

    #[test]
    fn packet_tunnel_rejects_unavailable_metadata_and_recursive_dns() {
        for value in [
            serde_json::json!({"rules": ["PROCESS-NAME,Example,DIRECT"]}),
            serde_json::json!({"ruleSets": [{"name":"apps", "rules":["app.signing-id,dev.example"]}], "rules":["RULE-SET,apps,DIRECT"]}),
            serde_json::json!({"rules": ["NOT,((INTERFACE,en0)),DIRECT"]}),
            serde_json::json!({"capture":{"apps":{"mode":"exclude","exclude":["Example"]}}}),
            serde_json::json!({"dns":{"hijack":["udp:53","tcp:53"],"upstreams":[{"name":"system","type":"system"}]}}),
            serde_json::json!({"dns":{"hijack":["udp:53"],"upstreams":[{"name":"test","type":"udp","server":"127.0.0.1"}]}}),
        ] {
            let config = serde_json::from_value::<ProxyConfig>(value.clone()).unwrap();
            // Condition syntax and general configuration must be valid; failure must come from Packet Tunnel capability checks.
            config.validate().unwrap();
            assert!(config.validate_packet_tunnel().is_err(), "{value}");
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn virtual_dns_query_uses_core_and_supplies_domain_rules() {
        let _sessions = PACKET_SESSIONS.lock().unwrap();
        use std::{net::UdpSocket, time::Duration};
        extern "C" fn capture(context: *mut c_void, data: *const u8, length: usize) -> i32 {
            let sender = unsafe { &*context.cast::<mpsc::Sender<Vec<u8>>>() };
            i32::from(
                sender
                    .send(unsafe { std::slice::from_raw_parts(data, length) }.to_vec())
                    .is_ok(),
            )
        }
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let port = upstream.local_addr().unwrap().port();
        let config = serde_json::from_value::<ProxyConfig>(serde_json::json!({"dns":{"hijack":["udp:53","tcp:53"],"upstreams":[{"name":"test","type":"udp","server":"127.0.0.1","port":port}]},"rules":["DOMAIN,packet-dns.test,DIRECT","MATCH,REJECT"]})).unwrap();
        config.validate_packet_tunnel().unwrap();
        let server = thread::spawn(move || {
            let mut bytes = [0u8; 512];
            let (size, peer) = upstream.recv_from(&mut bytes).unwrap();
            let mut response = bytes[..size].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[6] = 0;
            response[7] = 1;
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            upstream.send_to(&response, peer).unwrap();
        });
        let engine = Arc::new(Engine::new(&config).unwrap());
        let (sender, receiver) = mpsc::channel::<Vec<u8>>();
        let mut error = [0; 2048];
        let handle = unsafe {
            packet_start_engine(
                Arc::as_ptr(&engine).cast(),
                outbound::interface_index("lo0").unwrap(),
                (&sender as *const mpsc::Sender<Vec<u8>>).cast_mut().cast(),
                Some(capture),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!handle.is_null(), "{}", String::from_utf8_lossy(&error));
        struct Guard(*mut c_void);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe { packet_stop(self.0) }
            }
        }
        let _guard = Guard(handle);
        let inject = |destination: [u8; 4], port, payload: &[u8]| {
            let builder =
                etherparse::PacketBuilder::ipv4([198, 18, 0, 2], destination, 64).udp(32125, port);
            let mut bytes = Vec::with_capacity(builder.size(payload.len()));
            builder.write(&mut bytes, payload).unwrap();
            assert_eq!(
                unsafe { packet_input(handle, bytes.as_ptr(), bytes.len()) },
                1
            );
        };
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in [b"packet-dns".as_slice(), b"test".as_slice()] {
            query.push(label.len() as u8);
            query.extend_from_slice(label);
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        inject([198, 18, 0, 1], 53, &query);
        let reply = receiver.recv_timeout(Duration::from_secs(3)).unwrap();
        let parsed = etherparse::SlicedPacket::from_ip(&reply).unwrap();
        let etherparse::TransportSlice::Udp(udp) = parsed.transport.unwrap() else {
            panic!("expected UDP")
        };
        assert_eq!(udp.source_port(), 53);
        assert_eq!(&udp.payload()[..2], &[0x12, 0x34]);
        assert!(udp.payload().ends_with(&[127, 0, 0, 1]));
        server.join().unwrap();
        // Target is an IP only; DNS correlation should match the domain rule ahead of the trailing REJECT rule.
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        inject(
            [127, 0, 0, 1],
            target.local_addr().unwrap().port(),
            b"domain-route",
        );
        let mut bytes = [0; 64];
        let (size, _) = target.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], b"domain-route");
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn managed_packet_udp_dual_stack_update_and_stop() {
        let _sessions = PACKET_SESSIONS.lock().unwrap();
        use std::net::UdpSocket;
        use std::time::Duration;
        extern "C" fn capture(context: *mut c_void, data: *const u8, length: usize) -> i32 {
            let sender = unsafe { &*context.cast::<mpsc::Sender<Vec<u8>>>() };
            let packet = unsafe { std::slice::from_raw_parts(data, length) }.to_vec();
            i32::from(sender.send(packet).is_ok())
        }
        let config =
            serde_json::from_value::<ProxyConfig>(serde_json::json!({"routing":{"mode":"direct"}}))
                .unwrap();
        let engine = Arc::new(Engine::new(&config).unwrap());
        let plan = routes::tunnel_routes(&engine, true);
        assert_eq!(
            plan["inclusions"],
            serde_json::json!([
                {"address":"0.0.0.0", "prefix":0, "ipv6":false},
                {"address":"::", "prefix":0, "ipv6":true},
            ])
        );
        assert_eq!(plan["exclusions"], serde_json::json!([]));
        let (sender, receiver) = mpsc::channel::<Vec<u8>>();
        let mut error = [0u8; 2048];
        let handle = unsafe {
            packet_start_engine(
                Arc::as_ptr(&engine).cast(),
                outbound::interface_index("lo0").unwrap(),
                (&sender as *const mpsc::Sender<Vec<u8>>).cast_mut().cast(),
                Some(capture),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!handle.is_null(), "{}", String::from_utf8_lossy(&error));
        struct Guard(*mut c_void);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe { packet_stop(self.0) }
            }
        }
        let guard = Guard(handle);
        let sockets = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("[::1]:0").unwrap(),
        ];
        for socket in &sockets {
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        let packet = |address: std::net::SocketAddr, source_port, payload: &[u8]| {
            let builder = match address.ip() {
                std::net::IpAddr::V4(ip) => {
                    etherparse::PacketBuilder::ipv4([198, 18, 0, 2], ip.octets(), 64)
                }
                std::net::IpAddr::V6(ip) => etherparse::PacketBuilder::ipv6(
                    "fd00:6361:6765:1::2"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets(),
                    ip.octets(),
                    64,
                ),
            }
            .udp(source_port, address.port());
            let mut packet = Vec::with_capacity(builder.size(payload.len()));
            builder.write(&mut packet, payload).unwrap();
            packet
        };
        for socket in &sockets {
            let payload = b"packet-round-trip";
            let request = packet(socket.local_addr().unwrap(), 32123, payload);
            assert_eq!(
                unsafe { packet_input(handle, request.as_ptr(), request.len()) },
                1
            );
            let mut bytes = [0; 64];
            let (count, peer) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..count], payload);
            socket.send_to(&bytes[..count], peer).unwrap();
            let reply = receiver.recv_timeout(Duration::from_secs(3)).unwrap();
            let parsed = etherparse::SlicedPacket::from_ip(&reply).unwrap();
            let etherparse::TransportSlice::Udp(udp) = parsed.transport.unwrap() else {
                panic!("expected UDP")
            };
            assert_eq!(udp.destination_port(), 32123);
            assert_eq!(udp.payload(), payload);
        }
        let rejected =
            serde_json::from_value::<ProxyConfig>(serde_json::json!({"rules":["MATCH,REJECT"]}))
                .unwrap();
        let rejected = Arc::new(Engine::new(&rejected).unwrap());
        unsafe { packet_update_engine(handle, Arc::as_ptr(&rejected).cast()) };
        let request = packet(sockets[0].local_addr().unwrap(), 32124, b"rejected");
        assert_eq!(
            unsafe { packet_input(handle, request.as_ptr(), request.len()) },
            1
        );
        sockets[0]
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(sockets[0].recv_from(&mut [0; 64]).is_err());
        assert!(receiver.recv_timeout(Duration::from_millis(100)).is_err());
        let snapshot = unsafe { packet_connections(handle) };
        assert!(!snapshot.is_null());
        let decoded = unsafe {
            serde_json::from_slice::<::session::ConnectionSnapshot>(
                std::ffi::CStr::from_ptr(snapshot).to_bytes(),
            )
        };
        unsafe { crate::free_string(snapshot) };
        let snapshot = decoded.unwrap();
        let payload_size = b"packet-round-trip".len() as u64;
        for socket in &sockets {
            let address = socket.local_addr().unwrap();
            assert!(snapshot.active.iter().chain(&snapshot.closed).any(|item| {
                item.flow.target_host == address.ip().to_string()
                    && item.flow.target_port == address.port()
                    && item.upload_bytes == payload_size
                    && item.download_bytes == payload_size
            }));
        }
        assert!(snapshot.stats.total_upload_bytes >= payload_size * 2);
        assert!(snapshot.stats.total_download_bytes >= payload_size * 2);
        assert!(snapshot.stats.outbounds.iter().any(|item| {
            item.name == "Direct"
                && item.upload_bytes >= payload_size * 2
                && item.download_bytes >= payload_size * 2
        }));
        drop(guard);
        assert!(receiver.recv_timeout(Duration::from_millis(100)).is_err());
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn packet_connections_snapshot_and_close_api() {
        let _sessions = PACKET_SESSIONS.lock().unwrap();
        assert!(unsafe { packet_connections(std::ptr::null_mut()) }.is_null());
        assert_eq!(
            unsafe { packet_close_connection(std::ptr::null_mut(), 1) },
            0
        );
        assert_eq!(
            unsafe { packet_close_all_connections(std::ptr::null_mut()) },
            0
        );

        extern "C" fn sink(_context: *mut c_void, _data: *const u8, _length: usize) -> i32 {
            1
        }
        let config =
            serde_json::from_value::<ProxyConfig>(serde_json::json!({"rules":["MATCH,DIRECT"]}))
                .unwrap();
        let engine = Arc::new(Engine::new(&config).unwrap());
        let mut error = [0u8; 2048];
        let handle = unsafe {
            packet_start_engine(
                Arc::as_ptr(&engine).cast(),
                outbound::interface_index("lo0").unwrap(),
                std::ptr::null_mut(),
                Some(sink),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!handle.is_null(), "{}", String::from_utf8_lossy(&error));
        struct Guard(*mut c_void);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe { packet_stop(self.0) }
            }
        }
        let _guard = Guard(handle);

        let manager = ::session::SessionManager::global();
        let active = manager.create_active(
            flow::Transport::Tcp,
            ::session::ConnectionMeta {
                target_host: "93.184.216.34".into(),
                target_port: 443,
                domain: Some("example.com".into()),
                matched_rule: Some("MATCH,DIRECT".into()),
                ..Default::default()
            },
            "DIRECT",
            false,
        );
        let raw = unsafe { packet_connections(handle) };
        assert!(!raw.is_null());
        let text = unsafe { std::ffi::CStr::from_ptr(raw) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { crate::free_string(raw) };
        let snapshot: ::session::ConnectionSnapshot = serde_json::from_str(&text).unwrap();
        assert!(snapshot.active.iter().any(|item| {
            item.id == active.id.to_string()
                && item.flow.domain.as_deref() == Some("example.com")
                && item.flow.matched_rule.as_deref() == Some("MATCH,DIRECT")
        }));

        assert_eq!(unsafe { packet_close_connection(handle, active.id) }, 1);
        assert!(active.is_cancelled());
        manager.close_cancelled(active.id);
        assert_eq!(unsafe { packet_close_all_connections(handle) }, 1);
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn packet_default_dns_preserves_injected_resolvers_across_mode_updates() {
        let _sessions = PACKET_SESSIONS.lock().unwrap();
        use std::time::Duration;

        extern "C" fn capture(context: *mut c_void, data: *const u8, length: usize) -> i32 {
            let sender = unsafe { &*context.cast::<mpsc::Sender<Vec<u8>>>() };
            i32::from(
                sender
                    .send(unsafe { std::slice::from_raw_parts(data, length) }.to_vec())
                    .is_ok(),
            )
        }

        let build = |value: serde_json::Value| {
            let config = serde_json::from_value::<ProxyConfig>(value).unwrap();
            Arc::new(Engine::new_with_default_dns(&config, engine::DefaultDns::Packet).unwrap())
        };
        let global = build(serde_json::json!({
            "proxies": [{"name": "dead", "type": "socks5", "server": "127.0.0.1", "port": 1}],
            "routing": {"mode": "global", "global": {"outbound": "dead"}}
        }));
        let rule = build(serde_json::json!({
            "proxies": [{"name": "dead", "type": "socks5", "server": "127.0.0.1", "port": 1}],
            "routing": {"mode": "rule"},
            "rules": ["DOMAIN,blocked.test,REJECT", "DOMAIN,proxy.test,dead", "MATCH,DIRECT"]
        }));
        let direct = build(serde_json::json!({
            "proxies": [{"name": "dead", "type": "socks5", "server": "127.0.0.1", "port": 1}],
            "routing": {"mode": "direct"}
        }));

        let (sender, receiver) = mpsc::channel::<Vec<u8>>();
        let mut error = [0u8; 2048];
        let handle = unsafe {
            packet_start_engine(
                Arc::as_ptr(&global).cast(),
                outbound::interface_index("lo0").unwrap(),
                (&sender as *const mpsc::Sender<Vec<u8>>).cast_mut().cast(),
                Some(capture),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!handle.is_null(), "{}", String::from_utf8_lossy(&error));
        struct Guard(*mut c_void);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe { packet_stop(self.0) }
            }
        }
        let _guard = Guard(handle);

        let initial = std::ffi::CString::new("198.18.0.1,127.0.0.1,192.0.2.53").unwrap();
        unsafe { packet_set_system_resolvers(handle, initial.as_ptr()) };

        let query_rcode = |id: u16, labels: &[&[u8]]| -> u8 {
            let mut query = vec![(id >> 8) as u8, id as u8, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in labels {
                query.push(label.len() as u8);
                query.extend_from_slice(label);
            }
            query.extend_from_slice(&[0, 0, 1, 0, 1]);
            let builder =
                etherparse::PacketBuilder::ipv4([198, 18, 0, 2], [198, 18, 0, 1], 64)
                    .udp(32125 + id, 53);
            let mut packet = Vec::with_capacity(builder.size(query.len()));
            builder.write(&mut packet, &query).unwrap();
            assert_eq!(
                unsafe { packet_input(handle, packet.as_ptr(), packet.len()) },
                1
            );
            let reply = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let parsed = etherparse::SlicedPacket::from_ip(&reply).unwrap();
            let etherparse::TransportSlice::Udp(udp) = parsed.transport.unwrap() else {
                panic!("expected UDP DNS reply");
            };
            assert_eq!(udp.payload()[..2], [(id >> 8) as u8, id as u8]);
            udp.payload()[3] & 0x0f
        };

        // In global mode, default DoH through an unreachable proxy must fail closed (SERVFAIL = 2) without falling back locally.
        assert_eq!(query_rcode(1, &[b"global", b"test"]), 2);

        // Hot-switching to rule mode takes effect immediately: REJECT returns REFUSED (5), while proxied queries still return SERVFAIL (2).
        unsafe { packet_update_engine(handle, Arc::as_ptr(&rule).cast()) };
        assert_eq!(query_rcode(2, &[b"blocked", b"test"]), 5);
        assert_eq!(query_rcode(3, &[b"proxy", b"test"]), 2);

        // Update system resolvers and hot-switch to direct mode; the new engine inherits the same dynamic system resolver handle.
        let updated = std::ffi::CString::new("203.0.113.53").unwrap();
        unsafe { packet_set_system_resolvers(handle, updated.as_ptr()) };
        unsafe { packet_update_engine(handle, Arc::as_ptr(&direct).cast()) };
        let inner = unsafe { &*handle.cast::<Handle>() };
        let stored = inner.system_resolvers.lock().unwrap().clone().unwrap();
        let (generation, addresses) = stored.snapshot();
        assert_eq!(addresses, vec!["203.0.113.53:53".parse().unwrap()]);
        assert_eq!(generation, 2);

        // After clearing system resolvers, direct mode has no usable physical DNS and must immediately return SERVFAIL (2).
        let empty = std::ffi::CString::new("").unwrap();
        unsafe { packet_set_system_resolvers(handle, empty.as_ptr()) };
        assert_eq!(query_rcode(4, &[b"direct", b"test"]), 2);
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;
    use std::{net::UdpSocket, time::Duration};

    extern "C" fn capture(context: *mut c_void, data: *const u8, size: usize) -> i32 {
        let sender = unsafe { &*context.cast::<mpsc::Sender<Vec<u8>>>() };
        let data = unsafe { std::slice::from_raw_parts(data, size) };
        i32::from(sender.send(data.to_vec()).is_ok())
    }

    // Exercises real UDP outbound, rules, Netstack return path, and the C ABI, then verifies callbacks go quiet after stop.
    #[test]
    fn udp_roundtrip_and_stop_quiesces_callbacks() {
        for ipv6 in [false, true] {
            udp_roundtrip(ipv6);
        }
    }

    fn udp_roundtrip(ipv6: bool) {
        let endpoint = UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
        endpoint
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let port = endpoint.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut bytes = [0; 1500];
            for _ in 0..3 {
                let (length, peer) = endpoint.recv_from(&mut bytes).unwrap();
                endpoint.send_to(&bytes[..length], peer).unwrap();
            }
        });
        let config = br#"{"rules":["MATCH,DIRECT"]}"#;
        let (sender, receiver) = mpsc::channel::<Vec<u8>>();
        let mut error = [0; 2048];
        // The loopback interface index on Windows is 1; other platforms do not restrict egress.
        let handle = unsafe {
            packet_start(
                config.as_ptr(),
                config.len(),
                1,
                (&sender as *const mpsc::Sender<Vec<u8>>).cast_mut().cast(),
                Some(capture),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!handle.is_null(), "{}", String::from_utf8_lossy(&error));
        struct Guard(*mut c_void);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe {
                    packet_stop(self.0);
                }
            }
        }
        let guard = Guard(handle);
        for payload in [vec![], vec![7], vec![42; 1200]] {
            let builder = if ipv6 {
                etherparse::PacketBuilder::ipv6(
                    "2001:db8::5"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets(),
                    std::net::Ipv6Addr::LOCALHOST.octets(),
                    64,
                )
            } else {
                etherparse::PacketBuilder::ipv4([198, 18, 0, 5], [127, 0, 0, 1], 64)
            }
            .udp(32123, port);
            let mut packet = Vec::new();
            builder.write(&mut packet, &payload).unwrap();
            assert_eq!(
                unsafe { packet_input(handle, packet.as_ptr(), packet.len()) },
                1
            );
            let reply = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let reply = etherparse::SlicedPacket::from_ip(&reply).unwrap();
            let etherparse::TransportSlice::Udp(udp) = reply.transport.unwrap() else {
                panic!("expected UDP");
            };
            assert_eq!(udp.source_port(), port);
            assert_eq!(udp.destination_port(), 32123);
            assert_eq!(udp.payload(), payload);
        }
        server.join().unwrap();
        drop(guard);
        assert!(receiver.recv_timeout(Duration::from_millis(100)).is_err());
        // Restart in the same process to verify the runtime and discovery endpoint were released.
        let handle = unsafe {
            packet_start(
                config.as_ptr(),
                config.len(),
                1,
                (&sender as *const mpsc::Sender<Vec<u8>>).cast_mut().cast(),
                Some(capture),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!handle.is_null(), "{}", String::from_utf8_lossy(&error));
        unsafe {
            packet_stop(handle);
        }
    }
}
