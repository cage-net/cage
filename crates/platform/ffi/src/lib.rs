use allocator as _;

use engine::{Engine, ProxyConfig, Route};
use flow::{
    AppProtocol, ApplicationIdentity, DomainSource, Endpoint, FlowDescriptor, InterfaceType,
    NetworkContext, Transport,
};
use inspect::{DatagramInspector, Outcome};
use std::ffi::c_void;

/// Borrowed, process-lifetime NUL-terminated SDK version.
#[unsafe(no_mangle)]
pub extern "C" fn cage_version() -> *const std::ffi::c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Increment on incompatible changes to existing public C declarations.
#[unsafe(no_mangle)]
pub extern "C" fn cage_abi_version() -> u32 {
    1
}

#[cfg(all(feature = "tun", any(target_os = "android", target_os = "ios")))]
mod cloud_sync;
mod connection;
#[cfg(target_os = "macos")]
mod extension;
#[cfg(all(feature = "tun", any(target_os = "android", target_os = "ios")))]
mod mobile_config;
#[cfg(feature = "tun")]
mod packet;
#[cfg(any(test, all(feature = "tun", any(target_os = "android", target_os = "ios"))))]
mod profile_dns;
#[cfg(all(feature = "tun", any(target_os = "android", target_os = "ios")))]
mod profile_routes;
#[cfg(all(feature = "tun", target_os = "ios"))]
mod profile_share;
#[cfg(any(target_os = "android", target_os = "ios"))]
mod profiles;
mod session;
pub mod session_manager;
mod udp;

pub fn build_features() -> Vec<&'static str> {
    #[cfg(target_os = "macos")]
    let mut features = control::build_features();
    #[cfg(not(target_os = "macos"))]
    let mut features = runtime::build_features();
    if cfg!(feature = "tun") {
        features.push("tun");
    }
    features.sort_unstable();
    features.dedup();
    features
}

/// Parses a NUL-delimited list of paths, ignoring empty entries.
pub(crate) fn paths(pointer: *const u8, length: usize) -> Option<Vec<String>> {
    let text = utf8(pointer, length)?;
    Some(
        text.split('\0')
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

pub(crate) fn utf8(pointer: *const u8, length: usize) -> Option<String> {
    utf8_with_limit(pointer, length, 65536)
}

fn utf8_with_limit(pointer: *const u8, length: usize, limit: usize) -> Option<String> {
    if length == 0 {
        return Some(String::new());
    }
    if pointer.is_null() || length > limit {
        return None;
    }
    // SAFETY: The caller guarantees this buffer remains readable for the call.
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(pointer, length) })
        .ok()
        .map(str::to_owned)
}

/// Sets the mobile data root shared by geographic data and persistent WARP credentials.
/// # Safety
/// The path buffer must be readable for the given length.
#[cfg(any(target_os = "android", target_os = "ios"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mobile_set_data_directory(path: *const u8, length: usize) {
    if let Some(path) = utf8(path, length).filter(|path| !path.is_empty()) {
        let directory = std::path::PathBuf::from(path);
        geo::set_data_directory(directory.join("geo"));
        engine::set_data_dir(Some(directory));
    }
}

/// Imports geo data from a borrowed file descriptor, returning an owned error on failure.
/// # Safety
/// The name buffer and file descriptor must stay valid for the duration of the call.
#[cfg(any(target_os = "android", target_os = "ios", target_os = "macos"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn geo_import_fd(
    name: *const u8,
    length: usize,
    fd: std::os::fd::RawFd,
) -> *mut std::ffi::c_char {
    use std::os::fd::BorrowedFd;

    let install = || -> Result<(), String> {
        let name = utf8(name, length).ok_or("Invalid file name.")?;
        if fd < 0 {
            return Err("Unable to open geo data file.".into());
        }
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let file = fd.try_clone_to_owned().map_err(|_| "Unable to open geo data file.")?;
        geo::import_data(&name, std::fs::File::from(file))?;
        Ok(())
    };
    install().err().and_then(|error| std::ffi::CString::new(error).ok())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

/// Writes a NUL-terminated error message, truncating on a UTF-8 character boundary.
#[cfg(feature = "tun")]
fn write_error_buffer(message: &str, error: *mut u8, capacity: usize) {
    if !error.is_null() && capacity > 0 {
        let size = message.floor_char_boundary(capacity.saturating_sub(1).min(message.len()));
        unsafe {
            std::ptr::copy_nonoverlapping(message.as_ptr(), error, size);
            *error.add(size) = 0;
        }
    }
}

/// `domain_source` values for `engine_decide`: 1 = system-provided, 2 = SNI, 3 = DNS association,
/// 4 = HTTP `Host`, 5 = Fake IP lookup.
const DOMAIN_SOURCE_SNI: u8 = 2;
const DOMAIN_SOURCE_DNS: u8 = 3;
const DOMAIN_SOURCE_HTTP: u8 = 4;
const DOMAIN_SOURCE_FAKE_IP: u8 = 5;
const DNS_PORT: u16 = 53;
const PROTOCOL_UDP: u8 = 1;

/// Separates target domain from query domain by port and source, returning `(domain, source, query_domain)`.
/// A system-provided domain on port 53 is the domain queried by the OS resolver on behalf of the app,
/// not the connection target, so it is recorded separately as `query_domain`.
pub(crate) fn domain_of(
    port: u16,
    domain: String,
    source: u8,
) -> (Option<String>, Option<DomainSource>, Option<String>) {
    let source = match source {
        _ if domain.is_empty() => return (None, None, None),
        DOMAIN_SOURCE_SNI => DomainSource::Sni,
        DOMAIN_SOURCE_DNS => DomainSource::Dns,
        DOMAIN_SOURCE_HTTP => DomainSource::Http,
        DOMAIN_SOURCE_FAKE_IP => DomainSource::FakeIp,
        _ if port == DNS_PORT => return (None, None, Some(domain)),
        _ => DomainSource::System,
    };
    (Some(domain), Some(source), None)
}

/// `interface_type` values: 0 = unknown, 1 = Wi-Fi, 2 = wired, 3 = cellular, 4 = virtual.
fn interface_type(value: u8) -> Option<InterfaceType> {
    match value {
        1 => Some(InterfaceType::Wifi),
        2 => Some(InterfaceType::Wired),
        3 => Some(InterfaceType::Cellular),
        4 => Some(InterfaceType::Virtual),
        _ => None,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn engine_create(config: *const u8, length: usize) -> *mut c_void {
    #[cfg(all(target_os = "ios", feature = "tun"))]
    let Ok(engine) = mobile_config::mobile_engine(config, length) else {
        return std::ptr::null_mut();
    };
    #[cfg(not(all(target_os = "ios", feature = "tun")))]
    let engine = {
        const MAX_CONFIG_SIZE: usize = 2 * 1024 * 1024;
        let Some(config) = utf8_with_limit(config, length, MAX_CONFIG_SIZE) else {
            return std::ptr::null_mut();
        };
        let Ok(config) = serde_json::from_str::<ProxyConfig>(&config) else {
            return std::ptr::null_mut();
        };
        let Ok(engine) = Engine::new(&config) else {
            return std::ptr::null_mut();
        };
        engine
    };
    std::sync::Arc::into_raw(std::sync::Arc::new(engine))
        .cast_mut()
        .cast()
}

/// Returns normalized bypass CIDRs as JSON; caller must free with `free_string`.
///
/// # Safety
/// `engine` must point to a valid engine that remains alive for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_bypass_cidr_json(engine: *const c_void) -> *mut std::ffi::c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    let engine = unsafe { &*engine.cast::<engine::Engine>() };
    serde_json::to_string(engine.bypass_cidr())
        .ok()
        .and_then(|json| std::ffi::CString::new(json).ok())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

/// Returns whether the application should be transparently captured; returns 0 for a null engine,
/// and treats unknown identities as not matching the list.
///
/// # Safety
/// `engine` must be null or point to a valid engine; `name` must be readable for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_captures_process(
    engine: *const c_void,
    name: *const u8,
    name_length: usize,
) -> u8 {
    if engine.is_null() {
        return 0;
    }
    let engine = unsafe { &*engine.cast::<Engine>() };
    let name = if name.is_null() {
        None
    } else {
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(name, name_length) })
            .ok()
            .filter(|name| !name.is_empty())
    };
    u8::from(engine.application_filter().captures(name, false))
}

/// DNS capture protocol bitmask: 1 for TCP, 2 for UDP; returns 0 for a null engine.
///
/// # Safety
/// `engine` must be null or point to a valid engine for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_dns_capture_protocols(engine: *const c_void) -> u8 {
    if engine.is_null() {
        return 0;
    }
    let engine = unsafe { &*engine.cast::<Engine>() };
    let Some(dns) = engine.dns() else { return 0 };
    u8::from(dns.hijacks(Transport::Tcp, DNS_PORT))
        | (u8::from(dns.hijacks(Transport::Udp, DNS_PORT)) << 1)
}

/// Checks CIDR and port bypass rules, with enabled DNS capture taking precedence;
/// returns 1 to bypass, 0 otherwise or on invalid arguments.
///
/// # Safety
/// `engine` must be null or point to a valid engine for the duration of the call; `host` must be readable for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_bypasses_destination(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    protocol: u8,
) -> u8 {
    if engine.is_null() || protocol > PROTOCOL_UDP {
        return 0;
    }
    let engine = unsafe { &*engine.cast::<Engine>() };
    let transport = if protocol == PROTOCOL_UDP {
        Transport::Udp
    } else {
        Transport::Tcp
    };
    if engine.dns().is_some_and(|dns| dns.hijacks(transport, port)) {
        return 0;
    }
    let address = utf8(host, host_length).and_then(|host| host.parse::<std::net::IpAddr>().ok());
    // Virtual addresses cannot be handed back to the OS.
    if address.is_some_and(|address| engine::FakeIp::global().contains(address)) {
        return 0;
    }
    if engine.bypass_ports().contains(&port) {
        return 1;
    }
    let Some(address) = address else {
        return 0;
    };
    u8::from(
        engine
            .bypass_cidr()
            .iter()
            .any(|net| net.contains(&address.to_canonical())),
    )
}

/// Looks up the Fake IP domain for a target address: 0 = non-virtual address, 1 = resolved and written to `domain`,
/// 2 = virtual address with no mapped domain (connection should be rejected). Returns 0 on invalid arguments.
/// Output text must be freed with `free_string`.
///
/// # Safety
/// `host` must be readable for the duration of the call; `domain` must be null or point to a writable output slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fake_ip_domain(
    host: *const u8,
    host_length: usize,
    domain: *mut *mut std::ffi::c_char,
) -> u8 {
    // SAFETY: Guaranteed by the caller.
    unsafe { clear(domain) };
    let Some(address) =
        utf8(host, host_length).and_then(|host| host.parse::<std::net::IpAddr>().ok())
    else {
        return 0;
    };
    match engine::FakeIp::global().lookup(address) {
        engine::FakeIpLookup::Real => 0,
        engine::FakeIpLookup::Missing => 2,
        engine::FakeIpLookup::Domain(name) => {
            // SAFETY: Guaranteed by the caller.
            unsafe { emit(domain, Some(&name)) };
            1
        }
    }
}

/// Returns normalized bypass ports as JSON; caller must free with `free_string`.
///
/// # Safety
/// `engine` must be null or point to a live engine.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_bypass_ports_json(engine: *const c_void) -> *mut std::ffi::c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    let engine = unsafe { &*engine.cast::<Engine>() };
    serde_json::to_string(engine.bypass_ports())
        .ok()
        .and_then(|json| std::ffi::CString::new(json).ok())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}
/// Releases the engine. Passing null is a no-op.
///
/// # Safety
/// `engine` must be null, or an unreleased handle from `engine_create` or a runtime callback; must not be used after release.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_destroy(engine: *mut c_void) {
    if !engine.is_null() {
        // SAFETY: The handle was created by `Arc::into_raw` and is released exactly once.
        drop(unsafe { std::sync::Arc::from_raw(engine.cast::<Engine>().cast_const()) });
    }
}

/// Notifies all outbounds on `engine` that the physical host network changed (`0` = unbound egress interface).
///
/// # Safety
/// `engine` must be null or a valid engine handle that remains alive for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_notify_network_change(
    engine: *const c_void,
    interface_index: u32,
) {
    if engine.is_null() {
        return;
    }
    let pointer = engine.cast::<Engine>();
    // SAFETY: The caller guarantees `engine` came from `Arc::into_raw` and remains valid for this call.
    unsafe { std::sync::Arc::increment_strong_count(pointer) };
    let engine = unsafe { std::sync::Arc::from_raw(pointer) };
    let exit = outbound::Exit::bound((interface_index != 0).then_some(interface_index));
    session::runtime().spawn(async move {
        engine.notify_network_change_with_exit(exit).await;
    });
}

/// `protocol`: 0 = TCP, 1 = UDP.
/// Return value: -1 = invalid arguments, -2 = direct, 0 = pass, 1 = block, `N + 2` = forward via proxy index `N`.
///
/// # Safety
/// `engine` must be null or a valid engine handle that remains alive for the duration of the call.
/// Every non-null pointer must point to at least its corresponding length of readable memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_decide(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    domain: *const u8,
    domain_length: usize,
    domain_source: u8,
    signing_id: *const u8,
    signing_id_length: usize,
    process_name: *const u8,
    process_name_length: usize,
    protocol: u8,
) -> i32 {
    // SAFETY: Same calling contract as this function; rule text output is not requested.
    unsafe {
        engine_decide_with_rule(
            engine,
            host,
            host_length,
            port,
            domain,
            domain_length,
            domain_source,
            0,
            signing_id,
            signing_id_length,
            std::ptr::null(),
            0,
            process_name,
            process_name_length,
            std::ptr::null(),
            0,
            protocol,
            std::ptr::null(),
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    }
}

/// Same as `engine_decide`, with additional inputs for app-layer protocol code (see `inspect_stream`; 0 = unknown),
/// owning app bundle ID and ancestor process paths, and original egress interface name/type (empty or 0 = unknown);
/// rule text must be freed with `free_string`.
/// Outputs "Default direct" when no rule matches, or null on invalid arguments.
/// When `protocol_dependent` is non-null, writes whether the decision depends on an unrecognized app-layer protocol (1 = yes, 0 = no).
///
/// # Safety
/// Same as `engine_decide`; `matched_rule` and `protocol_dependent` must be null or point to writable output slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_decide_with_rule(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    domain: *const u8,
    domain_length: usize,
    domain_source: u8,
    app_protocol: u8,
    signing_id: *const u8,
    signing_id_length: usize,
    owner_bundle_id: *const u8,
    owner_bundle_id_length: usize,
    process_name: *const u8,
    process_name_length: usize,
    ancestors: *const u8,
    ancestors_length: usize,
    protocol: u8,
    interface: *const u8,
    interface_length: usize,
    interface_type_value: u8,
    matched_rule: *mut *mut std::ffi::c_char,
    protocol_dependent: *mut u8,
) -> i32 {
    // SAFETY: Reuses the same calling contract; legacy entry point does not export tags.
    unsafe {
        engine_decide_with_rule_tagged(
            engine,
            host,
            host_length,
            port,
            domain,
            domain_length,
            domain_source,
            app_protocol,
            signing_id,
            signing_id_length,
            owner_bundle_id,
            owner_bundle_id_length,
            process_name,
            process_name_length,
            ancestors,
            ancestors_length,
            protocol,
            interface,
            interface_length,
            interface_type_value,
            matched_rule,
            protocol_dependent,
            std::ptr::null_mut(),
        )
    }
}

/// Same as the legacy entry point, also outputting connection tags as JSON; caller must free with `free_string`.
///
/// # Safety
/// All pointers follow the legacy calling contract; `tags` must be null or point to a writable output slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_decide_with_rule_tagged(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    domain: *const u8,
    domain_length: usize,
    domain_source: u8,
    app_protocol: u8,
    signing_id: *const u8,
    signing_id_length: usize,
    owner_bundle_id: *const u8,
    owner_bundle_id_length: usize,
    process_name: *const u8,
    process_name_length: usize,
    ancestors: *const u8,
    ancestors_length: usize,
    protocol: u8,
    interface: *const u8,
    interface_length: usize,
    interface_type_value: u8,
    matched_rule: *mut *mut std::ffi::c_char,
    protocol_dependent: *mut u8,
    tags: *mut *mut std::ffi::c_char,
) -> i32 {
    // SAFETY: Follows this function's pointer contract; route trace output is not requested.
    unsafe {
        engine_decide_with_rule_recorded(
            engine,
            host,
            host_length,
            port,
            domain,
            domain_length,
            domain_source,
            app_protocol,
            signing_id,
            signing_id_length,
            owner_bundle_id,
            owner_bundle_id_length,
            process_name,
            process_name_length,
            ancestors,
            ancestors_length,
            protocol,
            interface,
            interface_length,
            interface_type_value,
            matched_rule,
            protocol_dependent,
            tags,
            std::ptr::null_mut(),
        )
    }
}

/// Outputs the immutable route trace JSON for the same decision; caller must free with `free_string`.
/// # Safety
/// All pointers follow the calling contract of the corresponding `_tagged` entry point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_decide_with_rule_recorded(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    domain: *const u8,
    domain_length: usize,
    domain_source: u8,
    app_protocol: u8,
    signing_id: *const u8,
    signing_id_length: usize,
    owner_bundle_id: *const u8,
    owner_bundle_id_length: usize,
    process_name: *const u8,
    process_name_length: usize,
    ancestors: *const u8,
    ancestors_length: usize,
    protocol: u8,
    interface: *const u8,
    interface_length: usize,
    interface_type_value: u8,
    matched_rule: *mut *mut std::ffi::c_char,
    protocol_dependent: *mut u8,
    tags: *mut *mut std::ffi::c_char,
    route_trace: *mut *mut std::ffi::c_char,
) -> i32 {
    // SAFETY: The caller provides valid output pointers.
    unsafe {
        clear(matched_rule);
        clear(tags);
        clear(route_trace);
        if !protocol_dependent.is_null() {
            *protocol_dependent = 0;
        }
    }
    // SAFETY: Same calling contract as this function.
    let Some((engine, mut flow)) = (unsafe {
        flow_of(
            engine,
            host,
            host_length,
            port,
            domain,
            domain_length,
            domain_source,
            app_protocol,
            signing_id,
            signing_id_length,
            owner_bundle_id,
            owner_bundle_id_length,
            process_name,
            process_name_length,
            ancestors,
            ancestors_length,
            protocol,
            interface,
            interface_length,
            interface_type_value,
        )
    }) else {
        return -1;
    };
    let (route, rule) = engine.decide_with_metadata(&mut flow);
    if !protocol_dependent.is_null() {
        // SAFETY: The caller provides valid output pointers.
        unsafe { *protocol_dependent = u8::from(engine.depends_on_protocol(&flow)) };
    }
    // SAFETY: The caller provides valid output pointers and takes ownership of freeing the strings.
    unsafe {
        emit(matched_rule, Some(rule.unwrap_or("Default direct")));
        emit(tags, serde_json::to_string(&flow.tags).ok().as_deref());
        if !route_trace.is_null() {
            emit(
                route_trace,
                flow.route_trace
                    .as_ref()
                    .and_then(|t| serde_json::to_string(t).ok())
                    .as_deref(),
            );
        }
    }
    route_code(route)
}

/// Decides using DNS hints when the OS does not supply a domain; parameters match `engine_decide_with_rule` without domain and domain source.
/// Return value matches `engine_decide`; returns -1 if the target is not an IP address, no hints are available, or arguments are invalid.
/// Outputs `domain` when there is a single candidate domain, and `matched_rule` only when all candidates hit the same rule;
/// otherwise both are written as null. Output strings must be freed with `free_string`.
///
/// # Safety
/// Same as `engine_decide`; `domain` and `matched_rule` must be null or point to writable output slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_decide_hinted(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    app_protocol: u8,
    signing_id: *const u8,
    signing_id_length: usize,
    owner_bundle_id: *const u8,
    owner_bundle_id_length: usize,
    process_name: *const u8,
    process_name_length: usize,
    ancestors: *const u8,
    ancestors_length: usize,
    protocol: u8,
    interface: *const u8,
    interface_length: usize,
    interface_type_value: u8,
    domain: *mut *mut std::ffi::c_char,
    matched_rule: *mut *mut std::ffi::c_char,
) -> i32 {
    // SAFETY: Reuses the same calling contract; legacy entry point does not export tags.
    unsafe {
        engine_decide_hinted_tagged(
            engine,
            host,
            host_length,
            port,
            app_protocol,
            signing_id,
            signing_id_length,
            owner_bundle_id,
            owner_bundle_id_length,
            process_name,
            process_name_length,
            ancestors,
            ancestors_length,
            protocol,
            interface,
            interface_length,
            interface_type_value,
            domain,
            matched_rule,
            std::ptr::null_mut(),
        )
    }
}

/// Same as the legacy entry point, also outputting connection tags as JSON; caller must free with `free_string`.
///
/// # Safety
/// All pointers follow the legacy calling contract; `tags` must be null or point to a writable output slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_decide_hinted_tagged(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    app_protocol: u8,
    signing_id: *const u8,
    signing_id_length: usize,
    owner_bundle_id: *const u8,
    owner_bundle_id_length: usize,
    process_name: *const u8,
    process_name_length: usize,
    ancestors: *const u8,
    ancestors_length: usize,
    protocol: u8,
    interface: *const u8,
    interface_length: usize,
    interface_type_value: u8,
    domain: *mut *mut std::ffi::c_char,
    matched_rule: *mut *mut std::ffi::c_char,
    tags: *mut *mut std::ffi::c_char,
) -> i32 {
    // SAFETY: Follows this function's pointer contract; route trace output is not requested.
    unsafe {
        engine_decide_hinted_recorded(
            engine,
            host,
            host_length,
            port,
            app_protocol,
            signing_id,
            signing_id_length,
            owner_bundle_id,
            owner_bundle_id_length,
            process_name,
            process_name_length,
            ancestors,
            ancestors_length,
            protocol,
            interface,
            interface_length,
            interface_type_value,
            domain,
            matched_rule,
            tags,
            std::ptr::null_mut(),
        )
    }
}

/// Outputs the immutable route trace JSON for the same decision; caller must free with `free_string`.
/// # Safety
/// All pointers follow the calling contract of the corresponding `_tagged` entry point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_decide_hinted_recorded(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    app_protocol: u8,
    signing_id: *const u8,
    signing_id_length: usize,
    owner_bundle_id: *const u8,
    owner_bundle_id_length: usize,
    process_name: *const u8,
    process_name_length: usize,
    ancestors: *const u8,
    ancestors_length: usize,
    protocol: u8,
    interface: *const u8,
    interface_length: usize,
    interface_type_value: u8,
    domain: *mut *mut std::ffi::c_char,
    matched_rule: *mut *mut std::ffi::c_char,
    tags: *mut *mut std::ffi::c_char,
    route_trace: *mut *mut std::ffi::c_char,
) -> i32 {
    // SAFETY: The caller provides valid output pointers.
    unsafe {
        clear(domain);
        clear(matched_rule);
        clear(tags);
        clear(route_trace);
    }
    // SAFETY: Same calling contract as this function.
    let Some((engine, flow)) = (unsafe {
        flow_of(
            engine,
            host,
            host_length,
            port,
            std::ptr::null(),
            0,
            0,
            app_protocol,
            signing_id,
            signing_id_length,
            owner_bundle_id,
            owner_bundle_id_length,
            process_name,
            process_name_length,
            ancestors,
            ancestors_length,
            protocol,
            interface,
            interface_length,
            interface_type_value,
        )
    }) else {
        return -1;
    };
    let Some((flow, route, rule)) = engine.hinted(&flow) else {
        return -1;
    };
    // SAFETY: The caller provides valid output pointers and takes ownership of freeing the strings.
    unsafe {
        emit(domain, flow.domain.as_deref());
        emit(matched_rule, rule);
        emit(tags, serde_json::to_string(&flow.tags).ok().as_deref());
        if !route_trace.is_null() {
            emit(
                route_trace,
                flow.route_trace
                    .as_ref()
                    .and_then(|t| serde_json::to_string(t).ok())
                    .as_deref(),
            );
        }
    }
    route_code(route)
}

/// # Safety
/// `output` must be null or point to a writable output slot.
unsafe fn clear(output: *mut *mut std::ffi::c_char) {
    if !output.is_null() {
        // SAFETY: Guaranteed by the caller.
        unsafe { *output = std::ptr::null_mut() };
    }
}

/// # Safety
/// Same as `clear`; output text must be freed by the caller with `free_string`.
unsafe fn emit(output: *mut *mut std::ffi::c_char, text: Option<&str>) {
    if !output.is_null()
        && let Some(text) = text.and_then(|text| std::ffi::CString::new(text).ok())
    {
        // SAFETY: Guaranteed by the caller.
        unsafe { *output = text.into_raw() };
    }
}

fn route_code(route: Route) -> i32 {
    match route {
        Route::Direct => -2,
        Route::Pass => 0,
        Route::Block => 1,
        Route::Proxy(index) => i32::try_from(index).map_or(-1, |index| index.saturating_add(2)),
    }
}

/// Builds a `FlowDescriptor` from decision parameters; returns `None` if arguments are invalid.
///
/// # Safety
/// Same as `engine_decide`; the returned engine reference is valid only while the caller holds the handle.
#[allow(clippy::too_many_arguments)]
unsafe fn flow_of<'a>(
    engine: *const c_void,
    host: *const u8,
    host_length: usize,
    port: u16,
    domain: *const u8,
    domain_length: usize,
    domain_source: u8,
    app_protocol: u8,
    signing_id: *const u8,
    signing_id_length: usize,
    owner_bundle_id: *const u8,
    owner_bundle_id_length: usize,
    process_name: *const u8,
    process_name_length: usize,
    ancestors: *const u8,
    ancestors_length: usize,
    protocol: u8,
    interface: *const u8,
    interface_length: usize,
    interface_type_value: u8,
) -> Option<(&'a Engine, FlowDescriptor)> {
    if engine.is_null() || port == 0 {
        return None;
    }
    let (host, domain, signing_id, owner_bundle_id, process_name, ancestors, interface) = (
        utf8(host, host_length)?,
        utf8(domain, domain_length)?,
        utf8(signing_id, signing_id_length)?,
        utf8(owner_bundle_id, owner_bundle_id_length)?,
        utf8(process_name, process_name_length)?,
        paths(ancestors, ancestors_length)?,
        utf8(interface, interface_length)?,
    );
    if host.is_empty() {
        return None;
    }
    let (domain, domain_source, query_domain) = domain_of(port, domain, domain_source);
    let mut flow = FlowDescriptor {
        source_mac: None,
        route_trace: None,
        tags: Default::default(),
        id: 0,
        transport: if protocol == PROTOCOL_UDP {
            Transport::Udp
        } else {
            Transport::Tcp
        },
        source: None,
        destination: Endpoint { host, port },
        domain_source,
        query_domain,
        protocol: protocol_of(app_protocol),
        domain,
        application: if signing_id.is_empty()
            && owner_bundle_id.is_empty()
            && process_name.is_empty()
            && ancestors.is_empty()
        {
            None
        } else {
            Some(ApplicationIdentity {
                bundle_id: if signing_id.is_empty() {
                    None
                } else {
                    Some(signing_id.clone())
                },
                executable: if process_name.is_empty() {
                    None
                } else {
                    Some(process_name)
                },
                signing_id: if signing_id.is_empty() {
                    None
                } else {
                    Some(signing_id)
                },
                pid: None,
                uid: None,
                ancestors,
                owner_bundle_id: (!owner_bundle_id.is_empty()).then_some(owner_bundle_id),
            })
        },
        network: NetworkContext {
            interface: None,
            interface_type: interface_type(interface_type_value),
            service: None,
            is_bound: None,
        },
        inbound: None,
    };
    // SAFETY: The caller holds the engine until this call completes.
    let engine = unsafe { &*engine.cast::<Engine>() };
    if !interface.is_empty() {
        // Resolving network service names queries system configuration; only do so when rules match by interface.
        if engine.uses_interface() {
            flow.network.service = outbound::interfaces::service_of(&interface);
        }
        flow.network.interface = Some(interface);
    }
    Some((engine, flow))
}

/// App-layer protocol code used for inspection outputs and `FlowMetadata::app_protocol`:
/// 0 = unknown, 1 = TLS, 2 = QUIC, 3 = HTTP, 4 = SSH, 5 = SOCKS4, 6 = SOCKS5, 7 = HTTP CONNECT.
fn protocol_code(protocol: AppProtocol) -> u8 {
    AppProtocol::ALL
        .iter()
        .position(|candidate| *candidate == protocol)
        .map_or(0, |index| index as u8 + 1)
}

pub(crate) fn protocol_of(code: u8) -> Option<AppProtocol> {
    AppProtocol::ALL
        .get(usize::from(code).checked_sub(1)?)
        .copied()
}

/// Writes an inspection outcome. Return value: 1 = identified, 0 = needs more data, -1 = unrecognized or invalid arguments.
/// When identified, writes the protocol code to `app_protocol`, the hostname to `host`, and its byte length to `host_length`;
/// sets `host_length` to 0 if there is no hostname or it exceeds `host_capacity`.
///
/// # Safety
/// Output pointers must be valid, and `host` must be writable for at least `host_capacity` bytes.
unsafe fn write_outcome(
    outcome: Outcome,
    app_protocol: *mut u8,
    host: *mut u8,
    host_capacity: usize,
    host_length: *mut usize,
) -> i32 {
    let inspection = match outcome {
        Outcome::Done(inspection) => inspection,
        Outcome::Incomplete => return 0,
        Outcome::Unknown => return -1,
    };
    if app_protocol.is_null() || host_length.is_null() {
        return -1;
    }
    let name = inspection
        .host
        .filter(|name| !host.is_null() && name.len() <= host_capacity)
        .unwrap_or_default();
    // SAFETY: The caller provides valid output pointers and `host` is writable for at least `host_capacity` bytes.
    unsafe {
        *app_protocol = protocol_code(inspection.protocol);
        if !name.is_empty() {
            std::ptr::copy_nonoverlapping(name.as_ptr(), host, name.len());
        }
        *host_length = name.len();
    }
    1
}

/// Inspects the protocol at the start of a byte stream; outputs follow `write_outcome`.
/// The caller passes all accumulated bytes on each read.
///
/// # Safety
/// `data` must be null or point to at least `length` readable bytes; output pointer requirements follow `write_outcome`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn inspect_stream(
    data: *const u8,
    length: usize,
    app_protocol: *mut u8,
    host: *mut u8,
    host_capacity: usize,
    host_length: *mut usize,
) -> i32 {
    if length > 0 && data.is_null() {
        return -1;
    }
    let data = if length == 0 {
        &[]
    } else {
        // SAFETY: The caller guarantees this buffer remains readable for the call.
        unsafe { std::slice::from_raw_parts(data, length) }
    };
    // SAFETY: Output pointer requirements are guaranteed by the caller.
    unsafe {
        write_outcome(
            inspect::stream(data),
            app_protocol,
            host,
            host_capacity,
            host_length,
        )
    }
}

/// Creates a datagram inspector, one per UDP flow. Must be freed with `datagram_inspector_free`; not safe for concurrent use.
#[unsafe(no_mangle)]
pub extern "C" fn datagram_inspector_new() -> *mut c_void {
    Box::into_raw(Box::new(DatagramInspector::new())).cast()
}

/// Feeds the next datagram into the inspector; outputs follow `write_outcome`.
///
/// # Safety
/// `inspector` must be an unreleased handle from `datagram_inspector_new` and must not be used concurrently;
/// other requirements match `inspect_stream`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datagram_inspector_push(
    inspector: *mut c_void,
    data: *const u8,
    length: usize,
    app_protocol: *mut u8,
    host: *mut u8,
    host_capacity: usize,
    host_length: *mut usize,
) -> i32 {
    if inspector.is_null() || (length > 0 && data.is_null()) {
        return -1;
    }
    let data = if length == 0 {
        &[]
    } else {
        // SAFETY: The caller guarantees this buffer remains readable for the call.
        unsafe { std::slice::from_raw_parts(data, length) }
    };
    // SAFETY: The caller holds a live handle from `datagram_inspector_new` and does not share it across threads.
    let outcome = unsafe { &mut *inspector.cast::<DatagramInspector>() }.push(data);
    // SAFETY: Output pointer requirements are guaranteed by the caller.
    unsafe { write_outcome(outcome, app_protocol, host, host_capacity, host_length) }
}

/// Frees the inspector. Passing null is a no-op.
///
/// # Safety
/// `inspector` must be null or an unreleased handle from `datagram_inspector_new`; must not be used after release.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datagram_inspector_free(inspector: *mut c_void) {
    if !inspector.is_null() {
        // SAFETY: The handle came from `datagram_inspector_new` and is released once.
        drop(unsafe { Box::from_raw(inspector.cast::<DatagramInspector>()) });
    }
}

/// Returns whether proxy `index` is a named direct outbound: 1 = yes, 0 = no, -1 = invalid arguments.
///
/// # Safety
/// `engine` must be null or a valid engine handle that remains alive for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_proxy_is_direct(engine: *const c_void, index: i32) -> i32 {
    let Ok(index) = usize::try_from(index) else {
        return -1;
    };
    if engine.is_null() {
        return -1;
    }
    // SAFETY: The caller holds the engine until this call completes.
    i32::from(unsafe { &*engine.cast::<Engine>() }.proxy_is_direct(index))
}

/// Returns whether any rule depends on domains: 1 = yes, 0 = no, -1 = invalid arguments.
///
/// # Safety
/// `engine` must be null or a valid engine handle that remains alive for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_uses_domain(engine: *const c_void) -> i32 {
    if engine.is_null() {
        return -1;
    }
    // SAFETY: The caller holds the engine until this call completes.
    i32::from(unsafe { &*engine.cast::<Engine>() }.uses_domain())
}

/// Records a bypassed connection (handled natively by the OS kernel without extension relay, kept for audit history only).
///
/// # Safety
/// `metadata` must be null or point to a valid `FlowMetadata` whose inner pointers remain valid for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_record_bypassed(metadata: *const session_manager::FlowMetadata) {
    if metadata.is_null() {
        return;
    }
    if let Some(parsed) = unsafe { (*metadata).parse() } {
        session_manager::SessionManager::global().record_bypassed(flow::Transport::Tcp, parsed);
    }
}

/// Records a blocked connection.
///
/// # Safety
/// Same as `session_record_bypassed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn session_record_blocked(metadata: *const session_manager::FlowMetadata) {
    if metadata.is_null() {
        return;
    }
    if let Some(parsed) = unsafe { (*metadata).parse() } {
        session_manager::SessionManager::global().record_blocked(flow::Transport::Tcp, parsed);
    }
}

/// Exports all current sessions (active and recently closed) and global traffic statistics as a JSON string.
/// The returned pointer must be freed by the caller with `free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn sessions_snapshot_json() -> *mut std::ffi::c_char {
    let json = ::session::SessionManager::global().snapshot_json();
    std::ffi::CString::new(json)
        .map(std::ffi::CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Exports the rule identity for the given engine revision so native callers can pin rule attribution to a decision.
/// # Safety
/// `engine` must remain alive until the call returns; `rule` bytes must remain valid for the duration of the call;
/// caller must free the returned string with `free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engine_rule_identity(
    engine: *const std::ffi::c_void,
    rule: *const u8,
    rule_length: usize,
) -> *mut std::ffi::c_char {
    if engine.is_null() || rule_length > 8192 {
        return std::ptr::null_mut();
    }
    let text = if rule_length == 0 {
        String::new()
    } else {
        let Some(text) = utf8(rule, rule_length) else {
            return std::ptr::null_mut();
        };
        text
    };
    let Some(identity) = (unsafe { &*engine.cast::<Engine>() })
        .rule_identity((!text.is_empty()).then_some(text.as_str()))
    else {
        return std::ptr::null_mut();
    };
    std::ffi::CString::new(serde_json::to_string(&identity).expect("rule identity must serialize"))
        .expect("JSON must not contain NUL")
        .into_raw()
}

/// Aborts the specified active session. Returns 1 if cancellation was signaled, 0 if not found.
#[unsafe(no_mangle)]
pub extern "C" fn session_abort(id: u64) -> i32 {
    i32::from(session_manager::SessionManager::global().abort(id))
}

/// Aborts all currently active sessions.
#[unsafe(no_mangle)]
pub extern "C" fn session_abort_all() -> i32 {
    session_manager::SessionManager::global().abort_all();
    1
}

/// Frees a C string exported by this library. Passing null is a no-op.
///
/// # Safety
/// `ptr` must be null or an unreleased pointer returned by this library; must not be used after release.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_string(ptr: *mut std::ffi::c_char) {
    if !ptr.is_null() {
        // SAFETY: The pointer was produced by CString::into_raw in this library.
        drop(unsafe { std::ffi::CString::from_raw(ptr) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn application_filter_ffi_preserves_unknown_identity_and_case() {
        for mode in ["all", "include", "exclude"] {
            let config =
                serde_json::json!({"capture":{"apps":{"mode":mode,(if mode=="exclude"{"exclude"}else{"include"}):["curl"]}}})
                    .to_string();
            let engine = engine_create(config.as_ptr(), config.len());
            assert!(!engine.is_null());
            unsafe {
                assert_eq!(
                    engine_captures_process(engine, b"curl".as_ptr(), 4),
                    u8::from(mode != "exclude")
                );
                assert_eq!(
                    engine_captures_process(engine, b"CURL".as_ptr(), 4),
                    u8::from(mode != "include")
                );
                assert_eq!(
                    engine_captures_process(engine, std::ptr::null(), 0),
                    u8::from(mode != "include")
                );
                assert_eq!(
                    engine_captures_process(std::ptr::null(), b"curl".as_ptr(), 4),
                    0
                );
                engine_destroy(engine);
            }
        }
    }
    #[test]
    fn bypass_ports_precede_rules_and_preserve_dns_capture() {
        let config = br#"{"rules":["MATCH,REJECT"],"dns":{"hijack":["udp:53"],"upstreams":[{"name":"dns","type":"system"}]},"capture":{"bypass":{"ports":[65535,53,443,443]}}}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        unsafe {
            let json = engine_bypass_ports_json(engine);
            assert_eq!(
                std::ffi::CStr::from_ptr(json).to_str().unwrap(),
                "[53,443,65535]"
            );
            free_string(json);
            for host in ["1.1.1.1", "2001:db8::1", "example.com"] {
                for protocol in [0, 1] {
                    for port in [22, 53, 443, 65535] {
                        assert_eq!(
                            engine_bypasses_destination(
                                engine,
                                host.as_ptr(),
                                host.len(),
                                port,
                                protocol
                            ),
                            u8::from(port == 443 || port == 65535 || port == 53 && protocol == 0)
                        );
                    }
                }
            }
            assert!(engine_bypass_ports_json(std::ptr::null()).is_null());
            engine_destroy(engine);
        }
    }

    #[test]
    fn dns_capture_overrides_bypass_only_for_enabled_protocols() {
        for (hijack, expected) in [
            (vec![], 0),
            (vec!["tcp:53"], 1),
            (vec!["udp:53"], 2),
            (vec!["tcp:53", "udp:53"], 3),
        ] {
            let config = serde_json::json!({"rules":["MATCH,REJECT"],"dns":{"hijack":hijack,"upstreams":[{"name":"test","type":"udp","server":"1.1.1.1"}]},"capture":{"bypass":{"cidrs":["10.0.0.0/8","fc00::/7"]}}}).to_string();
            let engine = engine_create(config.as_ptr(), config.len());
            assert!(!engine.is_null());
            unsafe {
                assert_eq!(engine_dns_capture_protocols(engine), expected);
                for protocol in [0, 1] {
                    for host in ["10.1.0.1", "fc00::1", "::ffff:10.1.0.1"] {
                        for port in [53, 443] {
                            let bypass = !(port == 53 && expected & (1 << protocol) != 0);
                            assert_eq!(
                                engine_bypasses_destination(
                                    engine,
                                    host.as_ptr(),
                                    host.len(),
                                    port,
                                    protocol
                                ),
                                u8::from(bypass)
                            );
                        }
                    }
                    for host in ["1.1.1.1", "example.com", "invalid"] {
                        assert_eq!(
                            engine_bypasses_destination(
                                engine,
                                host.as_ptr(),
                                host.len(),
                                53,
                                protocol
                            ),
                            0
                        );
                    }
                }
                engine_destroy(engine);
            }
        }
        unsafe {
            assert_eq!(engine_dns_capture_protocols(std::ptr::null()), 0);
            assert_eq!(
                engine_bypasses_destination(std::ptr::null(), std::ptr::null(), 0, 53, 0),
                0
            );
        }
    }
    #[test]
    fn bypass_cidr_json_exports_normalized_networks() {
        let config = br#"{"capture":{"bypass":{"cidrs":["192.168.1.9/24","fc00::/7"]}}}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        unsafe {
            let json = engine_bypass_cidr_json(engine);
            assert!(!json.is_null());
            let values: Vec<String> =
                serde_json::from_str(std::ffi::CStr::from_ptr(json).to_str().unwrap()).unwrap();
            assert!(values.contains(&"192.168.1.0/24".to_owned()));
            assert!(values.contains(&"fc00::/7".to_owned()));
            free_string(json);
            engine_destroy(engine);
            assert!(engine_bypass_cidr_json(std::ptr::null()).is_null());
        }
    }
    use std::ptr;

    #[test]
    fn exports_matched_rule_and_default_through_ffi() {
        let config = br#"{"rules":["DOMAIN,example.com,DIRECT","DOMAIN-SUFFIX,example.com,REJECT","AND,((INTERFACE,en7),(INTERFACE-TYPE,WIRED)),DIRECT"]}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        for (domain, interface, kind, expected_route, expected_rule) in [
            ("example.com", "", 0, -2, "DOMAIN,example.com,DIRECT"),
            (
                "api.example.com",
                "",
                0,
                1,
                "DOMAIN-SUFFIX,example.com,REJECT",
            ),
            ("other.com", "", 0, -2, "Default direct"),
            ("other.com", "en7", 1, -2, "Default direct"),
            (
                "other.com",
                "en7",
                2,
                -2,
                "AND,((INTERFACE,en7),(INTERFACE-TYPE,WIRED)),DIRECT",
            ),
        ] {
            let mut rule = ptr::null_mut();
            let route = unsafe {
                engine_decide_with_rule(
                    engine,
                    b"1.1.1.1".as_ptr(),
                    7,
                    443,
                    domain.as_ptr(),
                    domain.len(),
                    2,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    0,
                    interface.as_ptr(),
                    interface.len(),
                    kind,
                    &mut rule,
                    ptr::null_mut(),
                )
            };
            assert_eq!(route, expected_route);
            assert!(!rule.is_null());
            unsafe {
                assert_eq!(
                    std::ffi::CStr::from_ptr(rule).to_str().unwrap(),
                    expected_rule
                );
                let identity =
                    engine_rule_identity(engine, expected_rule.as_ptr(), expected_rule.len());
                assert!(!identity.is_null());
                let parsed: flow::RuleIdentity =
                    serde_json::from_str(std::ffi::CStr::from_ptr(identity).to_str().unwrap())
                        .unwrap();
                assert_eq!(
                    parsed.text,
                    if expected_rule == "Default direct" {
                        ""
                    } else {
                        expected_rule
                    }
                );
                assert_eq!(parsed.revision.len(), 64);
                free_string(identity);
                free_string(rule);
            }
        }
        unsafe { engine_destroy(engine) };
    }

    #[test]
    fn ffi_inspects_streams_and_reports_domain_rules() {
        let mut hello = vec![0x16, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
        hello.extend([0; 32]);
        hello.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        let name = b"example.com";
        let mut ext = vec![0, 0];
        ext.extend(((name.len() + 5) as u16).to_be_bytes());
        ext.extend(((name.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend((name.len() as u16).to_be_bytes());
        ext.extend(name);
        hello.extend((ext.len() as u16).to_be_bytes());
        hello.extend(ext);
        let (record, message) = ((hello.len() - 5) as u16, (hello.len() - 9) as u32);
        hello[3..5].copy_from_slice(&record.to_be_bytes());
        hello[6..9].copy_from_slice(&message.to_be_bytes()[1..]);

        let inspect = |data: &[u8], capacity: usize| {
            let (mut protocol, mut output, mut length) = (0u8, [0u8; 256], usize::MAX);
            let result = unsafe {
                inspect_stream(
                    data.as_ptr(),
                    data.len(),
                    &mut protocol,
                    output.as_mut_ptr(),
                    capacity,
                    &mut length,
                )
            };
            (result, protocol, output[..length.min(256)].to_vec())
        };
        assert_eq!(inspect(&hello[..10], 256).0, 0);
        assert_eq!(inspect(&hello, 256), (1, 1, name.to_vec()));
        // Report only the protocol when the hostname exceeds output capacity.
        assert_eq!(inspect(&hello, 4), (1, 1, Vec::new()));
        assert_eq!(
            inspect(b"GET / HTTP/1.1\r\nHost: example.com\r\n", 256),
            (1, 3, name.to_vec())
        );
        assert_eq!(inspect(b"\x00binary", 256).0, -1);
        assert_eq!(inspect(b"\x05\x01", 256).0, 0);
        assert_eq!(inspect(b"\x05\x01\x00", 256), (1, 6, Vec::new()));
        assert_eq!(
            inspect(b"\x04\x01\x01\xbb\x7f\x00\x00\x01\x00", 256),
            (1, 5, Vec::new())
        );
        assert_eq!(
            inspect(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n", 256),
            (1, 7, Vec::new())
        );
        for protocol in AppProtocol::ALL {
            assert_eq!(protocol_of(protocol_code(protocol)), Some(protocol));
        }

        let create = |rule: &str| {
            let config = format!(
                r#"{{"proxies":[{{"name":"PROXY","type":"socks5","server":"127.0.0.1","port":1080}}],"rules":["{rule}"]}}"#
            );
            engine_create(config.as_ptr(), config.len())
        };
        let domain_engine = create("DOMAIN-SUFFIX,a.com,PROXY");
        let plain_engine = create("DST-PORT,22,REJECT");
        unsafe {
            assert_eq!(engine_uses_domain(domain_engine), 1);
            assert_eq!(engine_uses_domain(plain_engine), 0);
            engine_destroy(domain_engine);
            engine_destroy(plain_engine);
        }
    }

    #[test]
    fn ffi_decision_reports_protocol_dependence() {
        let config = br#"{"rules":["AND,((DST-PORT,22),(PROTOCOL,SSH)),REJECT"],"classifiers":[{"when":"MATCH","set":{"sticky":true}}]}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        let decide = |port: u16, app_protocol: u8| {
            let mut dependent = u8::MAX;
            let mut tags = ptr::null_mut();
            let mut trace = ptr::null_mut();
            let route = unsafe {
                engine_decide_with_rule_recorded(
                    engine,
                    b"1.1.1.1".as_ptr(),
                    7,
                    port,
                    ptr::null(),
                    0,
                    0,
                    app_protocol,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    0,
                    ptr::null(),
                    0,
                    0,
                    ptr::null_mut(),
                    &mut dependent,
                    &mut tags,
                    &mut trace,
                )
            };
            assert!(!tags.is_null());
            assert!(!trace.is_null());
            unsafe {
                let value: serde_json::Value =
                    serde_json::from_str(std::ffi::CStr::from_ptr(tags).to_str().unwrap()).unwrap();
                assert_eq!(value, serde_json::json!({"sticky":true}));
                let recorded: flow::RouteTrace =
                    serde_json::from_str(std::ffi::CStr::from_ptr(trace).to_str().unwrap())
                        .unwrap();
                assert_eq!(recorded.tag_rules[0].key.as_ref(), "sticky");
                assert_eq!(recorded.tag_rules.len(), 1);
                free_string(trace);
                free_string(tags);
            }
            (route, dependent)
        };
        assert_eq!(decide(22, 0), (-2, 1));
        assert_eq!(decide(22, 4), (1, 0));
        assert_eq!(decide(443, 0), (-2, 0));
        unsafe { engine_destroy(engine) };
    }

    #[test]
    fn system_domain_of_dns_flows_is_query_domain() {
        // System-supplied domains on port 53 are query domains: excluded from routing rules and stored separately in session metadata.
        let config = br#"{"rules":["DOMAIN,example.com,REJECT"]}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        let decide = |port: u16, source: u8, protocol: u8| unsafe {
            engine_decide(
                engine,
                b"192.0.2.53".as_ptr(),
                10,
                port,
                b"example.com".as_ptr(),
                11,
                source,
                ptr::null(),
                0,
                ptr::null(),
                0,
                protocol,
            )
        };
        assert_eq!(decide(53, 1, 0), -2);
        assert_eq!(decide(53, 1, 1), -2);
        assert_eq!(decide(443, 1, 0), 1);
        assert_eq!(decide(53, 2, 0), 1);
        unsafe { engine_destroy(engine) };

        let metadata = session_manager::FlowMetadata {
            target_host: b"192.0.2.53".as_ptr(),
            target_host_length: 10,
            target_port: 53,
            domain: b"example.com".as_ptr(),
            domain_length: 11,
            domain_source: 1,
            app_protocol: 0,
            app_name: ptr::null(),
            app_name_length: 0,
            app_identifier: ptr::null(),
            app_identifier_length: 0,
            app_path: ptr::null(),
            app_path_length: 0,
            app_ancestors: ptr::null(),
            app_ancestors_length: 0,
            app_signing_id: ptr::null(),
            app_signing_id_length: 0,
            app_executable: ptr::null(),
            app_executable_length: 0,
            app_owner_bundle_id: ptr::null(),
            app_owner_bundle_id_length: 0,
            matched_rule: ptr::null(),
            matched_rule_length: 0,
            rule_identity: std::ptr::null(),
            rule_identity_length: 0,
            tags: std::ptr::null(),
            tags_length: 0,
            route_trace: std::ptr::null(),
            route_trace_length: 0,
        };
        let parsed = unsafe { metadata.parse() }.unwrap();
        assert_eq!(parsed.domain, None);
        assert_eq!(parsed.domain_source, None);
        assert_eq!(parsed.query_domain.as_deref(), Some("example.com"));
        let identity = flow::RuleIdentity {
            id: "a".repeat(64),
            revision: "b".repeat(64),
            text: "MATCH,DIRECT".into(),
            target: "DIRECT".into(),
        };
        let json = serde_json::to_vec(&identity).unwrap();
        let metadata = session_manager::FlowMetadata {
            rule_identity: json.as_ptr(),
            rule_identity_length: json.len(),
            ..metadata
        };
        assert_eq!(
            unsafe { metadata.parse() }.unwrap().rule_identity,
            Some(identity)
        );
        let tags = br#"{"browser":true,"app":"chrome"}"#;
        let metadata = session_manager::FlowMetadata {
            tags: tags.as_ptr(),
            tags_length: tags.len(),
            ..metadata
        };
        let parsed = unsafe { metadata.parse() }.unwrap();
        assert_eq!(
            parsed.tags.get("browser"),
            Some(&flow::TagValue::Bool(true))
        );
        assert_eq!(
            parsed.tags.get("app"),
            Some(&flow::TagValue::String("chrome".into()))
        );
        let trace=br#"{"tagRules":[],"policy":{"name":"old-group","kind":"select","selected":"old-node"},"outbounds":[{"name":"old-node","protocol":"socks5"}],"complete":true}"#;
        let metadata = session_manager::FlowMetadata {
            route_trace: trace.as_ptr(),
            route_trace_length: trace.len(),
            ..metadata
        };
        let parsed = unsafe { metadata.parse() }.unwrap();
        assert_eq!(
            parsed
                .route_trace
                .as_ref()
                .unwrap()
                .policy
                .as_ref()
                .unwrap()
                .selected
                .as_deref(),
            Some("old-node")
        );
        let encoded = serde_json::to_value(&parsed).unwrap();
        assert_eq!(encoded["routeTrace"]["outbounds"][0]["name"], "old-node");
        let corrupt = session_manager::FlowMetadata {
            route_trace: b"invalid".as_ptr(),
            route_trace_length: 7,
            ..metadata
        };
        assert!(unsafe { corrupt.parse() }.unwrap().route_trace.is_none());
    }

    #[test]
    fn ffi_decision_uses_configured_rules() {
        let config = br#"{"rules":["DOMAIN-SUFFIX,bad.example.com,REJECT","DOMAIN-SUFFIX,direct.example.com,DIRECT","DOMAIN-SUFFIX,pass.example.com,PASS","DOMAIN-SUFFIX,b.example.com,b","DOMAIN-SUFFIX,example.com,a"],"proxies":[{"name":"a","type":"socks5","server":"127.0.0.1","port":1080},{"name":"b","type":"socks5","server":"127.0.0.1","port":1081}]}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        let decide = |domain: &str| unsafe {
            engine_decide(
                engine,
                b"1.1.1.1".as_ptr(),
                7,
                443,
                domain.as_ptr(),
                domain.len(),
                1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                0,
            )
        };
        assert_eq!(decide("api.example.com"), 2);
        assert_eq!(decide("x.b.example.com"), 3);
        assert_eq!(decide("bad.example.com"), 1);
        assert_eq!(decide("direct.example.com"), -2);
        assert_eq!(decide("pass.example.com"), 0);
        assert_eq!(decide("other.example"), -2);
        unsafe { engine_destroy(engine) };
    }

    #[test]
    fn domain_keyword_rejects_domain_with_application_identity() {
        let config = br#"{
            "rules": [
                "SIGNING-ID,com.example.other,PASS",
                "DOMAIN-KEYWORD,trace-project-01,REJECT",
                "MATCH,DIRECT"
            ]
        }"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        let ip = b"192.0.2.10";
        let domain = b"trace-project-01.region.logs.example.com";
        let signing_id = b"com.example.client";
        let process = b"ExampleClient";
        let result = unsafe {
            engine_decide(
                engine,
                ip.as_ptr(),
                ip.len(),
                443,
                domain.as_ptr(),
                domain.len(),
                1,
                signing_id.as_ptr(),
                signing_id.len(),
                process.as_ptr(),
                process.len(),
                0,
            )
        };
        assert_eq!(result, 1);
        unsafe { engine_destroy(engine) };
    }

    #[test]
    fn ffi_decision_distinguishes_udp() {
        let config = br#"{"rules":["AND,((NETWORK,UDP),(DST-PORT,443)),REJECT","MATCH,a"],"proxies":[{"name":"a","type":"socks5","server":"127.0.0.1","port":1080}]}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        let decide = |port: u16, protocol: u8| unsafe {
            engine_decide(
                engine,
                b"1.1.1.1".as_ptr(),
                7,
                port,
                ptr::null(),
                0,
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                protocol,
            )
        };
        assert_eq!(decide(443, 1), 1);
        assert_eq!(decide(443, 0), 2);
        assert_eq!(decide(80, 1), 2);
        unsafe { engine_destroy(engine) };
    }

    #[test]
    fn ffi_decision_matches_process_name() {
        let config = br#"{"rules":["PROCESS-NAME,Telegram,tg","MATCH,PASS"],"proxies":[{"name":"tg","type":"socks5","server":"127.0.0.1","port":1080}]}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        let decide = |proc: &str| unsafe {
            engine_decide(
                engine,
                b"1.1.1.1".as_ptr(),
                7,
                443,
                ptr::null(),
                0,
                0,
                ptr::null(),
                0,
                proc.as_ptr(),
                proc.len(),
                0,
            )
        };
        assert_eq!(decide("Telegram"), 2);
        assert_eq!(decide("telegram"), 2);
        assert_eq!(
            decide("/Applications/Telegram.app/Contents/MacOS/Telegram"),
            2
        );
        assert_eq!(decide("curl"), 0);
        unsafe { engine_destroy(engine) };
    }

    #[test]
    fn ffi_decision_matches_full_helper_path_for_tcp_and_udp() {
        let config = br#"{"rules":["PROCESS-PATH-REGEX,(?i)/Google Chrome Beta\\.app/,REJECT","PROCESS-NAME,Google Chrome Helper,PASS","MATCH,DIRECT"]}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        let decide = |path: &str, protocol| unsafe {
            engine_decide(
                engine,
                b"1.1.1.1".as_ptr(),
                7,
                443,
                ptr::null(),
                0,
                0,
                ptr::null(),
                0,
                path.as_ptr(),
                path.len(),
                protocol,
            )
        };
        let prefix = if cfg!(windows) { "C:" } else { "" };
        for protocol in [0, 1] {
            assert_eq!(
                decide(
                    &format!(
                        "{prefix}/Applications/Google Chrome Beta.app/Contents/Frameworks/Helpers/Google Chrome Helper"
                    ),
                    protocol
                ),
                1
            );
            assert_eq!(
                decide(
                    &format!(
                        "{prefix}/Applications/Google Chrome.app/Contents/Frameworks/Helpers/Google Chrome Helper"
                    ),
                    protocol
                ),
                0
            );
            assert_eq!(decide("Google Chrome Helper", protocol), 0);
            assert_eq!(decide("", protocol), -2);
        }
        unsafe { engine_destroy(engine) };
    }

    #[test]
    fn ffi_decision_matches_ancestor_processes() {
        let config = br#"{"rules":["OWNER-BUNDLE-ID,com.google.Chrome,PASS","ANCESTOR-PROCESS-PATH-REGEX,^/opt/homebrew/Library/Homebrew/,REJECT","app.ancestor-name,Ghostty,PASS","MATCH,DIRECT"]}"#;
        let engine = engine_create(config.as_ptr(), config.len());
        assert!(!engine.is_null());
        let decide_owned = |process: &str, ancestors: &str, owner: &str| unsafe {
            engine_decide_with_rule(
                engine,
                b"1.1.1.1".as_ptr(),
                7,
                443,
                ptr::null(),
                0,
                0,
                0,
                ptr::null(),
                0,
                owner.as_ptr(),
                owner.len(),
                process.as_ptr(),
                process.len(),
                ancestors.as_ptr(),
                ancestors.len(),
                0,
                ptr::null(),
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        let decide = |process: &str, ancestors: &str| decide_owned(process, ancestors, "");
        let helper = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper";
        assert_eq!(decide_owned(helper, "", "com.google.Chrome"), 0);
        assert_eq!(decide(helper, ""), -2);
        let ruby = "/opt/homebrew/Library/Homebrew/vendor/portable-ruby/4.0.8/bin/ruby";
        let shell = "/bin/zsh\0/Applications/Ghostty.app/Contents/MacOS/ghostty";
        assert_eq!(decide("/usr/bin/curl", &format!("{ruby}\0{shell}")), 1);
        assert_eq!(decide("/usr/bin/curl", shell), 0);
        // The initiating process itself is not counted as an ancestor process.
        assert_eq!(decide(ruby, "/bin/zsh"), -2);
        assert_eq!(decide("/usr/bin/curl", ""), -2);
        unsafe { engine_destroy(engine) };
    }

    #[test]
    fn session_manager_tracks_lifecycle_and_exports_snapshot() {
        use session_manager::SessionManager;
        let manager = SessionManager::global();
        let session = manager.create_active(
            flow::Transport::Tcp,
            session_manager::ConnectionMeta {
                target_host: "1.1.1.1".to_string(),
                target_port: 443,
                domain: Some("cloudflare.com".to_string()),
                domain_source: Some("sni".to_string()),
                protocol: Some("tls".into()),
                app_name: "Curl".to_string(),
                app_identifier: "curl".to_string(),
                app_path: "/usr/bin/curl".to_string(),
                matched_rule: None,
                ..Default::default()
            },
            "PROXY",
            true,
        );
        let id = session.id;
        session.record_upload(&[0; 1024], manager);
        session.record_download(4096, manager);
        manager.mark_connected(id);

        let snapshot = manager.snapshot();
        assert!(snapshot.active.iter().any(|s| s.id == id.to_string()));
        assert!(snapshot.stats.total_proxied_requests >= 1);
        assert!(snapshot.stats.total_upload_bytes >= 1024);
        assert!(snapshot.stats.total_download_bytes >= 4096);

        manager.close_active(id, "Completed normally");
        let snapshot_after = manager.snapshot();
        assert!(!snapshot_after.active.iter().any(|s| s.id == id.to_string()));
        assert!(snapshot_after.closed.iter().any(|s| s.id == id.to_string()));

        // Test bypassed connection recording
        manager.record_bypassed(
            flow::Transport::Tcp,
            session_manager::ConnectionMeta {
                target_host: "8.8.8.8".to_string(),
                target_port: 53,
                app_name: "DNS".to_string(),
                app_identifier: "dns".to_string(),
                ..Default::default()
            },
        );
        let snapshot_bypassed = manager.snapshot();
        assert!(
            snapshot_bypassed
                .closed
                .iter()
                .any(|s| s.flow.target_host == "8.8.8.8" && s.status_text == "Bypassed")
        );

        // Test JSON export C ABI
        let json_ptr = sessions_snapshot_json();
        assert!(!json_ptr.is_null());
        unsafe {
            let s = std::ffi::CStr::from_ptr(json_ptr).to_str().unwrap();
            assert!(s.contains("totalProxiedRequests"));
            free_string(json_ptr);
        }
    }
}

#[cfg(test)]
#[path = "route_trace_bench.rs"]
mod route_trace_bridge_measurement;
