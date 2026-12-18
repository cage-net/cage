//! Optional NetFilter SDK WFP backend. The ALE backend remains independent.
mod ffi;
mod local_networks;
mod udp_owner;
mod udp;
use super::{error, routing, tcp};
use ffi::{Address, Api, Handler, Rule, TcpInfo, UdpInfo};
use flow::{ApplicationIdentity, Endpoint, FlowDescriptor, NetworkContext, Transport};
use std::{
    collections::HashMap,
    ffi::{CString, c_char},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

const MAX_ENDPOINTS: usize = 4096;
const MAX_SESSIONS: usize = 256;
const MAX_PAYLOAD: usize = 65507;
static CONTEXT: Mutex<Option<Arc<Context>>> = Mutex::new(None);
static CONTROLLER: Mutex<()> = Mutex::new(());

struct UdpEndpoint {
    alive: AtomicBool,
}
struct Packet {
    id: u64,
    endpoint: Arc<UdpEndpoint>,
    info: UdpInfo,
    remote: Address,
    options: Vec<u8>,
    payload: Vec<u8>,
}
struct Context {
    api: Arc<Api>,
    runtime: tokio::runtime::Handle,
    routing: engine::LiveEngine,
    stop: Arc<AtomicBool>,
    application: Option<String>,
    packets: mpsc::Sender<Packet>,
    endpoints: Mutex<HashMap<u64, Arc<UdpEndpoint>>>,
    tcp: Mutex<HashMap<u64, tokio::task::AbortHandle>>,
    ready: AtomicBool,
}
fn context() -> Option<Arc<Context>> {
    CONTEXT.lock().unwrap().clone()
}
fn normalized_path(path: &str) -> String {
    path.strip_prefix(r"\\?\")
        .unwrap_or(path)
        .replace('/', "\\")
        .to_lowercase()
}
impl Context {
    fn captures(&self, pid: u32) -> bool {
        pid != std::process::id()
            && self.application.as_ref().is_none_or(|scope| {
                self.api
                    .process_path(pid)
                    .is_some_and(|path| normalized_path(&path) == *scope)
            })
    }
    fn flow(
        &self,
        id: u64,
        pid: u32,
        local: SocketAddr,
        remote: SocketAddr,
        transport: Transport,
    ) -> FlowDescriptor {
        // Some pre-existing UDP endpoints are reported by the driver with PID 0; backfill ownership from the local UDP table.
        let pid = if pid == 0 && transport == Transport::Udp {
            udp_owner::process_id(local).unwrap_or(pid)
        } else {
            pid
        };
        FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id,
            transport,
            source: (!local.ip().is_unspecified()).then(|| Endpoint {
                host: local.ip().to_string(),
                port: local.port(),
            }),
            destination: Endpoint {
                host: remote.ip().to_string(),
                port: remote.port(),
            },
            domain: None,
            domain_source: None,
            query_domain: None,
            tags: Default::default(),
            protocol: None,
            application: Some(ApplicationIdentity {
                pid: Some(pid),
                executable: self.api.process_path(pid),
                bundle_id: None,
                owner_bundle_id: None,
                signing_id: None,
                uid: None,
                ancestors: Vec::new(),
            }),
            network: NetworkContext {
                interface: None,
                interface_type: None,
                service: None,
                is_bound: None,
            },
            inbound: None,
        }
    }
}

/// Cage-dedicated isolated NetFilter kernel driver service name to avoid conflicting with other software's `netfilter2`.
pub const DEFAULT_DRIVER_NAME: &str = "cage_nf2";

/// Cage-managed protected driver directory (`%ProgramData%\Cage\drivers`).
pub fn managed_drivers_dir() -> Option<PathBuf> {
    std::env::var_os("ProgramData").map(|root| PathBuf::from(root).join("Cage").join("drivers"))
}

/// C API DLL resolution order:
/// 1. Absolute path specified by `CAGE_NFAPI`;
/// 2. Protected managed directory `%ProgramData%\Cage\drivers\nfapi.dll` (preferred when present);
/// 3. `nfapi.dll` alongside the executable (fallback for development or private builds).
fn api_path() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("CAGE_NFAPI") {
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err("NetFilter API path must be absolute".into());
        }
        return Ok(path);
    }
    if let Some(dir) = managed_drivers_dir() {
        let managed = dir.join("nfapi.dll");
        if managed.is_file() {
            return Ok(managed);
        }
    }
    let path = std::env::current_exe()
        .map_err(error)?
        .with_file_name("nfapi.dll");
    if !path.is_absolute() {
        return Err("NetFilter API path must be absolute".into());
    }
    Ok(path)
}

fn verify_safe_dll_path(path: &Path) -> Result<(), String> {
    use std::os::windows::{ffi::OsStrExt, fs::MetadataExt};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
            },
            EqualSid, OWNER_SECURITY_INFORMATION, PSID,
        },
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
    };

    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor)
            && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(format!("NetFilter component path contains a symlink or reparse point: {}", ancestor.display()));
        }
    }
    // DLLs in the managed directory must be owned by SYSTEM or Administrators to prevent replacement by low-privilege processes.
    if managed_drivers_dir().is_some_and(|dir| path.starts_with(&dir)) {
        let target = path.parent().unwrap_or(path);
        let wide: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut owner: PSID = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        let code = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        if code != 0 || owner.is_null() {
            if !descriptor.is_null() {
                unsafe { LocalFree(descriptor) };
            }
            return Err("Failed to verify owner permissions of the NetFilter managed directory".into());
        }
        let check_sid = |sddl: &str| -> bool {
            let sid_w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
            let mut sid: PSID = ptr::null_mut();
            let ok = unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut sid) } != 0;
            if !ok {
                return false;
            }
            let matched = unsafe { EqualSid(owner, sid) } != 0;
            unsafe { LocalFree(sid.cast()) };
            matched
        };
        let privileged = check_sid("S-1-5-18") || check_sid("S-1-5-32-544");
        unsafe { LocalFree(descriptor) };
        if !privileged {
            return Err("NetFilter managed directory is not protected by administrator ownership; refusing to load".into());
        }
    }
    Ok(())
}

fn driver_name() -> String {
    std::env::var("CAGE_NF_DRIVER").unwrap_or_else(|_| DEFAULT_DRIVER_NAME.into())
}

/// Check whether the C API DLL and Cage-dedicated driver service are deployed without loading the DLL or attaching to the driver.
pub fn available() -> bool {
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW},
    };
    let Ok(path) = api_path() else {
        return false;
    };
    if !path.is_file() || verify_safe_dll_path(&path).is_err() {
        return false;
    }
    let key: Vec<u16> = format!(r"SYSTEM\CurrentControlSet\Services\{}", driver_name())
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut handle = ptr::null_mut();
    // SAFETY: key name is NUL-terminated; the opened handle is closed immediately.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_READ, &mut handle)
            != ERROR_SUCCESS
        {
            return false;
        }
        RegCloseKey(handle);
    }
    true
}

/// Runtime files are supplied separately; no SDK binary is linked or redistributed.
/// CAGE_NFAPI is an absolute path to the WFP C API DLL. The driver must be installed.
pub fn serve(
    config: &Path,
    application: Option<&Path>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let routing = routing::load(config)?;
    serve_inner(engine::LiveEngine::new(routing, 0), application, stop, None)
}

/// Share the controller's config generation with the system service; new flows acquire the current engine snapshot.
pub fn serve_live(
    _config: engine::ProxyConfig,
    live: engine::LiveEngine,
    stop: Arc<AtomicBool>,
    ready: std::sync::mpsc::SyncSender<()>,
) -> Result<(), String> {
    serve_inner(live, None, stop, Some(ready))
}

/// Share the engine with explicit inbounds and optionally scope capture to a single application.
pub fn serve_live_scoped(
    _config: engine::ProxyConfig,
    live: engine::LiveEngine,
    application: Option<&Path>,
    stop: Arc<AtomicBool>,
    ready: std::sync::mpsc::SyncSender<()>,
) -> Result<(), String> {
    serve_inner(live, application, stop, Some(ready))
}

fn serve_inner(
    live: engine::LiveEngine,
    application: Option<&Path>,
    stop: Arc<AtomicBool>,
    ready: Option<std::sync::mpsc::SyncSender<()>>,
) -> Result<(), String> {
    let _exclusive = CONTROLLER
        .try_lock()
        .map_err(|_| "A NetFilter capture session is already active")?;
    let application = application
        .map(|p| {
            std::fs::canonicalize(p)
                .map(|p| normalized_path(&p.to_string_lossy()))
                .map_err(error)
        })
        .transpose()?;
    let api_file = api_path()?;
    verify_safe_dll_path(&api_file)?;
    let api = Arc::new(Api::load(&api_file).map_err(error)?);
    tracing::debug!(path = %api_file.display(), driver = %driver_name(), "NetFilter API loaded");
    let driver = CString::new(driver_name()).map_err(|_| "Invalid NetFilter driver name")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(error)?;
    let routing = live.snapshot().engine;
    routing.netfilter_process_rules()?;
    let dns_listener = {
        let _entered = runtime.enter();
        live.start_dns_listeners(outbound::Exit::default())?
    };
    let _management = if ready.is_none() {
        Some(
            session::management::RuntimeServer::start(
                session::SessionManager::global().clone(),
                "Windows Capture",
            )
            .map_err(error)?,
        )
    } else {
        None
    };
    let (tx, rx) = mpsc::channel(256);
    let state = Arc::new(Context {
        api: api.clone(),
        runtime: runtime.handle().clone(),
        routing: live,
        stop: stop.clone(),
        application,
        packets: tx,
        endpoints: Mutex::new(HashMap::new()),
        tcp: Mutex::new(HashMap::new()),
        ready: AtomicBool::new(false),
    });
    *CONTEXT.lock().unwrap() = Some(state.clone());
    // Preparation remains an explicit deployment step; attach never installs or starts a driver.
    let driver = match unsafe {
        api.attach(
            &driver,
            handler(),
            1,
            netfilter2::sys::NFF_DISABLE_AUTO_REGISTER | netfilter2::sys::NFF_DISABLE_AUTO_START,
        )
    } {
        Ok(driver) => driver,
        Err(e) => {
            *CONTEXT.lock().unwrap() = None;
            return Err(error(e));
        }
    };
    let attachment = Attachment {
        state: state.clone(),
        driver: Some(driver),
    };
    let networks = local_networks::read()?;
    attachment
        .driver
        .as_ref()
        .unwrap()
        .set_rules_ex(&rules_for_networks(
            &routing,
            state.application.is_some(),
            &networks,
        ))
        .map_err(error)?;
    state.ready.store(true, Ordering::Release);
    tracing::info!(
        backend = "netfilter",
        controller_pid = std::process::id(),
        scope = if state.application.is_some() {
            "application"
        } else {
            "global"
        },
        "Transparent capture started"
    );
    #[cfg(feature = "internal-diagnostics")]
    println!(
        "{}",
        serde_json::json!({"status":"transparent","backend":"netfilter","controllerPid":std::process::id(),"scope":if state.application.is_some(){"application"}else{"global"}})
    );
    if let Some(ready) = ready {
        ready.send(()).map_err(error)?;
    }
    let result = runtime.block_on(async {
        tokio::select! {
            result = udp::proxy(state.clone(), rx) => result,
            result = refresh_rules(
                attachment.driver.as_ref().unwrap(),
                &state.routing,
                state.application.is_some(),
                networks,
            ) => result,
            _ = async {
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if dns_listener.as_ref().is_some_and(|dns| dns.is_finished()) {
                        break;
                    }
                }
            } => Err("DNS listener terminated".into()),
        }
    });
    drop(attachment);
    result
}

/// Push updated driver rules whenever local subnets or the config generation change; existing connections are unaffected.
async fn refresh_rules(
    driver: &ffi::Driver,
    live: &engine::LiveEngine,
    scoped: bool,
    mut networks: Vec<engine::IpNet>,
) -> Result<(), String> {
    let mut revision = live.snapshot().revision;
    for tick in 1u64.. {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let generation = live.snapshot();
        let current = if tick % 10 == 0 {
            local_networks::read()?
        } else {
            networks.clone()
        };
        if current != networks || generation.revision != revision {
            driver
                .set_rules_ex(&rules_for_networks(&generation.engine, scoped, &current))
                .map_err(error)?;
            networks = current;
            revision = generation.revision;
        }
    }
    Ok(())
}

struct Attachment {
    state: Arc<Context>,
    driver: Option<ffi::Driver>,
}
impl Drop for Attachment {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        // Driver clears rules and joins callback threads before the context is removed.
        drop(self.driver.take());
        *CONTEXT.lock().unwrap() = None;
        for endpoint in self.state.endpoints.lock().unwrap().values() {
            endpoint.alive.store(false, Ordering::Release);
        }
        for (_, task) in self.state.tcp.lock().unwrap().drain() {
            task.abort();
        }
    }
}
#[cfg(test)]
fn rules(routing: &engine::Engine) -> Vec<Rule> {
    rules_for_scope(routing, false)
}

#[cfg(test)]
mod dns_capture_tests {
    use super::*;

    #[test]
    fn system_protocol_bypass_preserves_lan_scope_and_user_policy() {
        for mode in ["all", "include", "exclude"] {
            let config = serde_json::from_value(serde_json::json!({
                "capture":{"apps":{"mode":mode,(if mode=="exclude"{"exclude"}else{"include"}):["svchost.exe"]}},
                "rules": ["PROCESS-NAME,svchost.exe,REJECT", "MATCH,REJECT"]
            }))
            .unwrap();
            let engine = engine::Engine::new(&config).unwrap();
            for scoped in [false, true] {
                for subnet in ["192.168.1.0/24", "192.168.2.0/24"] {
                    let networks = [
                        subnet.parse().unwrap(),
                        "fd00::/64".parse().unwrap(),
                        "fe80::/64".parse().unwrap(),
                    ];
                    let entries = rules_for_networks(&engine, scoped, &networks);
                    let first = |host: &str, protocol, local: u16, remote: u16| {
                        let ip: IpAddr = host.parse().unwrap();
                        let mut bytes = [0u8; 16];
                        let family = match ip {
                            IpAddr::V4(ip) => {
                                bytes[..4].copy_from_slice(&ip.octets());
                                2
                            }
                            IpAddr::V6(ip) => {
                                bytes = ip.octets();
                                23
                            }
                        };
                        entries
                            .iter()
                            .find(|rule| {
                                rule.processId == 0
                                    && (rule.protocol == 0 || rule.protocol == protocol)
                                    && (rule.ip_family == 0 || rule.ip_family == family)
                                    && (rule.direction == 0 || rule.direction & ffi::OUT != 0)
                                    && (rule.localPort == 0 || rule.localPort == local.to_be())
                                    && (rule.remotePort == 0 || rule.remotePort == remote.to_be())
                                    && bytes
                                        .iter()
                                        .zip(rule.remoteIpAddress)
                                        .zip(rule.remoteIpAddressMask)
                                        .all(|((byte, address), mask)| {
                                            byte & mask == address & mask
                                        })
                                    && {
                                        let name = rule.processName;
                                        let name = String::from_utf16_lossy(
                                            &name[..name.iter().position(|&c| c == 0).unwrap()],
                                        );
                                        name.is_empty() || name == "\\svchost.exe"
                                    }
                            })
                            .unwrap()
                            .filteringFlag
                    };
                    for host in ["ff02::1:2", "2001:db8::1"] {
                        assert_eq!(first(host, 17, 546, 547), ffi::ALLOW);
                    }
                    for host in ["239.255.255.250", "ff02::c"] {
                        for port in [1900, 3702] {
                            assert_eq!(first(host, 17, 50000, port), ffi::ALLOW);
                        }
                    }
                    for port in [137, 138] {
                        assert_eq!(first("255.255.255.255", 17, 50000, port), ffi::ALLOW);
                    }
                    let local_peer = if subnet == "192.168.1.0/24" {
                        "192.168.1.10"
                    } else {
                        "192.168.2.10"
                    };
                    let old_peer = if subnet == "192.168.1.0/24" {
                        "192.168.2.10"
                    } else {
                        "192.168.1.10"
                    };
                    for (protocol, ports) in [
                        (17, &[137u16, 138, 1900, 3702][..]),
                        (6, &[139u16, 445][..]),
                    ] {
                        for &port in ports {
                            for peer in [local_peer, "fd00::1", "fe80::1"] {
                                assert_eq!(first(peer, protocol, 50000, port), ffi::ALLOW);
                                assert_eq!(first(peer, protocol, port, 50000), ffi::ALLOW);
                            }
                            let expected = if mode == "exclude" {
                                ffi::ALLOW
                            } else if scoped {
                                if protocol == 17 {
                                    ffi::FILTER
                                } else {
                                    ffi::CONNECT_REQUESTS
                                }
                            } else {
                                ffi::BLOCK
                            };
                            for peer in [old_peer, "203.0.113.1", "2001:db8::1"] {
                                assert_eq!(first(peer, protocol, 50000, port), expected);
                                assert_eq!(first(peer, protocol, port, 50000), expected);
                            }
                        }
                    }
                    // DNS, mDNS, LLMNR, and regular web connections continue to follow the original user policy.
                    let expected = if mode == "exclude" {
                        ffi::ALLOW
                    } else if scoped {
                        ffi::FILTER
                    } else {
                        ffi::BLOCK
                    };
                    for port in [53, 5353, 5355, 123] {
                        assert_eq!(first(local_peer, 17, 50000, port), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn dhcp_bypasses_capture_and_native_process_block() {
        for mode in ["all", "include", "exclude"] {
            let config = serde_json::from_value(serde_json::json!({
                "capture":{"apps":{"mode":mode,(if mode=="exclude"{"exclude"}else{"include"}):["svchost.exe"]}},
                "rules": ["PROCESS-NAME,svchost.exe,REJECT", "MATCH,REJECT"]
            }))
            .unwrap();
            let engine = engine::Engine::new(&config).unwrap();
            for scoped in [false, true] {
                let entries = rules_for_scope(&engine, scoped);
                for host in ["255.255.255.255", "192.168.1.1"] {
                    let bytes = host.parse::<Ipv4Addr>().unwrap().octets();
                    for direction in [1, ffi::OUT] {
                        let matched = entries
                            .iter()
                            .find(|rule| {
                                rule.processId == 0
                                    && (rule.protocol == 0 || rule.protocol == 17)
                                    && (rule.direction == 0 || rule.direction & direction != 0)
                                    && (rule.ip_family == 0 || rule.ip_family == 2)
                                    && (rule.localPort == 0 || rule.localPort == 68u16.to_be())
                                    && (rule.remotePort == 0 || rule.remotePort == 67u16.to_be())
                                    && bytes
                                        .iter()
                                        .zip(rule.remoteIpAddress)
                                        .zip(rule.remoteIpAddressMask)
                                        .all(|((byte, address), mask)| {
                                            byte & mask == address & mask
                                        })
                                    && {
                                        let name = rule.processName;
                                        let name = String::from_utf16_lossy(
                                            &name[..name.iter().position(|&c| c == 0).unwrap()],
                                        );
                                        name.is_empty() || name == "\\svchost.exe"
                                    }
                            })
                            .unwrap();
                        let (protocol, local, remote, family, flag) = (
                            matched.protocol,
                            matched.localPort,
                            matched.remotePort,
                            matched.ip_family,
                            matched.filteringFlag,
                        );
                        assert_eq!(
                            (protocol, local, remote, family, flag),
                            (17, 68u16.to_be(), 67u16.to_be(), 2, ffi::ALLOW),
                            "{mode} scoped={scoped} {host} direction={direction}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn application_filter_gates_dns_and_native_block_rules() {
        for mode in ["all", "include", "exclude"] {
            for names in [vec![], vec!["curl.exe"]] {
                let config = serde_json::from_value(serde_json::json!({
                    "capture":{"apps":{"mode":mode,(if mode=="exclude"{"exclude"}else{"include"}):names}},
                    "dns": {"upstreams":[{"name":"dns","type":"udp","server":"1.1.1.1"}], "hijack":["tcp:53", "udp:53"]},
                    "rules": ["PROCESS-NAME,curl.exe,REJECT", "PROCESS-NAME,other.exe,REJECT", "MATCH,DIRECT"]
                })).unwrap();
                let engine = engine::Engine::new(&config).unwrap();
                for scoped in [false, true] {
                    let entries = rules_for_scope(&engine, scoped);
                    for name in ["CURL.EXE", "other.exe", "othercurl.exe"] {
                        for (protocol, captured_flag) in
                            [(6, ffi::CONNECT_REQUESTS), (17, ffi::FILTER)]
                        {
                            for port in [22u16, 53, 443] {
                                let matched = entries
                                    .iter()
                                    .find(|rule| {
                                        let mask: Vec<u16> = rule
                                            .processName
                                            .into_iter()
                                            .take_while(|unit| *unit != 0)
                                            .collect();
                                        rule.processId == 0
                                            && rule.ip_family == 0
                                            && (rule.protocol == 0 || rule.protocol == protocol)
                                            && (rule.remotePort == 0
                                                || rule.remotePort == port.to_be())
                                            && (mask.is_empty()
                                                || String::from_utf16_lossy(&mask)
                                                    .eq_ignore_ascii_case(&format!("\\{name}")))
                                    })
                                    .unwrap();
                                let expected =
                                    if !engine.application_filter().captures(Some(name), true) {
                                        ffi::ALLOW
                                    } else if port == 443 && !scoped && name != "othercurl.exe" {
                                        ffi::BLOCK
                                    } else {
                                        captured_flag
                                    };
                                let flag = matched.filteringFlag;
                                assert_eq!(
                                    flag, expected,
                                    "{mode} {names:?} {name} {protocol} {port} scoped={scoped}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn dns_capture_precedes_user_bypass_and_preserves_loopback() {
        for hijack in [
            vec![],
            vec!["tcp:53"],
            vec!["udp:53"],
            vec!["tcp:53", "udp:53"],
        ] {
            let config = serde_json::from_value(serde_json::json!({
                "capture":{"bypass":{"cidrs":["10.0.0.0/8","fc00::/7"]}},
                "bypassPorts": [53, 443],
                "dns": {"upstreams":[{"name":"test","type":"udp","server":"1.1.1.1"}], "hijack":hijack}
            })).unwrap();
            let engine = engine::Engine::new(&config).unwrap();
            for scoped in [false, true] {
                let rules = rules_for_scope(&engine, scoped);
                for (transport, protocol, flag) in [
                    (Transport::Tcp, 6, ffi::CONNECT_REQUESTS),
                    (Transport::Udp, 17, ffi::FILTER),
                ] {
                    for host in [
                        "10.1.0.1",
                        "fc00::1",
                        "127.0.0.1",
                        "::1",
                        "::ffff:127.0.0.1",
                        "1.1.1.1",
                    ] {
                        let ip: IpAddr = host.parse().unwrap();
                        let mut bytes = [0u8; 16];
                        let family = match ip {
                            IpAddr::V4(ip) => {
                                bytes[..4].copy_from_slice(&ip.octets());
                                2
                            }
                            IpAddr::V6(ip) => {
                                bytes = ip.octets();
                                23
                            }
                        };
                        for port in [53u16, 443] {
                            let matched = rules
                                .iter()
                                .find(|rule| {
                                    rule.processId == 0
                                        && (rule.protocol == 0 || rule.protocol == protocol)
                                        && (rule.direction == 0 || rule.direction == ffi::OUT)
                                        && (rule.remotePort == 0 || rule.remotePort == port.to_be())
                                        && (rule.ip_family == 0 || rule.ip_family == family)
                                        && bytes
                                            .iter()
                                            .zip(rule.remoteIpAddress)
                                            .zip(rule.remoteIpAddressMask)
                                            .all(|((byte, address), mask)| {
                                                byte & mask == address & mask
                                            })
                                })
                                .unwrap();
                            let loopback = ip.to_canonical().is_loopback();
                            let bypass = engine.bypass_cidr().iter().any(|net| net.contains(&ip))
                                || engine.bypass_ports().contains(&port);
                            let hijacked =
                                port == 53 && engine.dns().unwrap().hijacks(transport, port);
                            let expected = if loopback || bypass && !hijacked {
                                ffi::ALLOW
                            } else {
                                flag
                            };
                            let actual = matched.filteringFlag;
                            assert_eq!(
                                actual, expected,
                                "{host}:{port}, protocol={protocol}, scoped={scoped}"
                            );
                        }
                    }
                }
            }
        }
    }
}
#[cfg(test)]
fn rules_for_scope(routing: &engine::Engine, scoped: bool) -> Vec<Rule> {
    rules_for_networks(routing, scoped, &[])
}

fn rules_for_networks(
    routing: &engine::Engine,
    scoped: bool,
    networks: &[engine::IpNet],
) -> Vec<Rule> {
    // The SDK does not exclude the capture process itself. Allow its own outbound traffic in the kernel so it
    // does not depend on callbacks or get matched by pushed-down process-name block rules; other PIDs sharing the executable path still follow rules.
    let mut rules = vec![Rule {
        processId: std::process::id(),
        filteringFlag: ffi::ALLOW,
        ..Rule::default()
    }];
    // Loopback UDP replies cannot be reinjected reliably by the SDK. Keep local
    // services in the kernel, including IPv4-mapped IPv6 loopback destinations.
    let loopback = ["127.0.0.0/8", "::1/128", "::ffff:127.0.0.0/104"]
        .map(|cidr| cidr.parse::<engine::IpNet>().unwrap());
    for net in &loopback {
        let mut rule = Rule::default();
        match net {
            engine::IpNet::V4(net) => {
                rule.ip_family = 2;
                rule.remoteIpAddress[..4].copy_from_slice(&net.network().octets());
                rule.remoteIpAddressMask[..4].copy_from_slice(&net.netmask().octets());
            }
            engine::IpNet::V6(net) => {
                rule.ip_family = 23;
                rule.remoteIpAddress = net.network().octets();
                rule.remoteIpAddressMask = net.netmask().octets();
            }
        }
        rules.push(rule);
    }
    // DHCP address acquisition and renewal must complete on the original socket to preserve source port, broadcast, and interface info.
    // Allow both requests and replies regardless of DHCP server address or user routing rules.
    for (family, local, remote) in [(2, 68u16, 67u16), (23, 546, 547)] {
        rules.push(Rule {
            protocol: 17,
            ip_family: family,
            localPort: local.to_be(),
            remotePort: remote.to_be(),
            filteringFlag: ffi::ALLOW,
            ..Rule::default()
        });
    }
    // Discovery requests and announcements use designated multicast groups; unicast replies and file-sharing services are allowed only on directly connected subnets.
    for net in networks {
        for (protocol, ports) in [
            (17, &[137u16, 138, 1900, 3702][..]),
            (6, &[139u16, 445][..]),
        ] {
            for &port in ports {
                for local in [false, true] {
                    let mut rule = network_rule(net);
                    rule.protocol = protocol;
                    if local {
                        rule.localPort = port.to_be();
                    } else {
                        rule.remotePort = port.to_be();
                    }
                    rules.push(rule);
                }
            }
        }
    }
    for cidr in ["239.255.255.250/32", "ff02::c/128"] {
        for port in [1900u16, 3702] {
            let mut rule = network_rule(&cidr.parse().unwrap());
            rule.protocol = 17;
            rule.remotePort = port.to_be();
            rules.push(rule);
        }
    }
    // NetBIOS also uses IPv4 limited broadcast; subnet broadcasts are already covered by directly connected subnets.
    for port in [137u16, 138] {
        let mut rule = network_rule(&"255.255.255.255/32".parse().unwrap());
        rule.protocol = 17;
        rule.remotePort = port.to_be();
        rules.push(rule);
    }
    // Application exclusions take precedence over DNS capture and user rules.
    if routing.application_filter().mode == engine::ApplicationFilterMode::Exclude {
        for name in routing.application_filter().names() {
            let mut rule = Rule {
                direction: ffi::OUT,
                ..Rule::default()
            };
            let mask: Vec<u16> = format!("\\{name}").encode_utf16().collect();
            let mut process_name = [0u16; netfilter2::sys::MAX_PATH];
            process_name[..mask.len()].copy_from_slice(&mask);
            rule.processName = process_name;
            rules.push(rule);
        }
    }
    // Own-process outbound and loopback protection come first; DNS capture takes precedence over user subnet and process rules.
    for (transport, protocol, flag) in [
        (Transport::Tcp, 6, ffi::CONNECT_REQUESTS),
        (Transport::Udp, 17, ffi::FILTER),
    ] {
        if routing.dns().is_some_and(|dns| dns.hijacks(transport, 53)) {
            rules.push(Rule {
                protocol,
                direction: ffi::OUT,
                remotePort: 53u16.to_be(),
                filteringFlag: flag,
                ..Rule::default()
            });
        }
        // Virtual (fake) IPs cannot be handed back to the OS and take precedence over port bypasses and process allow rules.
        for net in routing.fake_ip_ranges() {
            let mut rule = Rule {
                protocol,
                direction: ffi::OUT,
                filteringFlag: flag,
                ..Rule::default()
            };
            match net {
                engine::IpNet::V4(net) => {
                    rule.ip_family = 2;
                    rule.remoteIpAddress[..4].copy_from_slice(&net.network().octets());
                    rule.remoteIpAddressMask[..4].copy_from_slice(&net.netmask().octets());
                }
                engine::IpNet::V6(net) => {
                    rule.ip_family = 23;
                    rule.remoteIpAddress = net.network().octets();
                    rule.remoteIpAddressMask = net.netmask().octets();
                }
            }
            rules.push(rule);
        }
    }
    for &port in routing.bypass_ports() {
        for protocol in [6, 17] {
            rules.push(Rule {
                protocol,
                direction: ffi::OUT,
                remotePort: port.to_be(),
                ..Rule::default()
            });
        }
    }
    for net in routing.bypass_cidr() {
        let mut rule = Rule::default();
        match net {
            engine::IpNet::V4(net) => {
                rule.ip_family = 2;
                rule.remoteIpAddress[..4].copy_from_slice(&net.network().octets());
                rule.remoteIpAddressMask[..4].copy_from_slice(&net.netmask().octets());
            }
            engine::IpNet::V6(net) => {
                rule.ip_family = 23;
                rule.remoteIpAddress = net.network().octets();
                rule.remoteIpAddressMask = net.netmask().octets();
            }
        }
        rules.push(rule);
    }
    // DNS hijack and controller endpoint rules take precedence over user routing rules.
    if !scoped {
        for protocol in [6, 17] {
            if let Some(address) = routing.controller_address() {
                let mut rule = Rule {
                    protocol,
                    direction: ffi::OUT,
                    ip_family: 2,
                    filteringFlag: if protocol == 6 {
                        ffi::CONNECT_REQUESTS
                    } else {
                        ffi::FILTER
                    },
                    ..Rule::default()
                };
                rule.remoteIpAddress[..4].copy_from_slice(&address.octets());
                rule.remoteIpAddressMask[..4].fill(255);
                rules.push(rule);
            }
        }
        for (name, route) in routing
            .netfilter_process_rules()
            .expect("validated NetFilter policy")
        {
            // The SDK matches by path suffix; a leading backslash prevents foo.exe from matching otherfoo.exe.
            let mask: Vec<u16> = format!("\\{name}").encode_utf16().collect();
            for protocol in [6, 17] {
                let mut rule = Rule {
                    protocol,
                    direction: ffi::OUT,
                    filteringFlag: match route {
                        engine::Route::Pass => ffi::ALLOW,
                        engine::Route::Block => ffi::BLOCK,
                        _ if protocol == 6 => ffi::CONNECT_REQUESTS,
                        _ => ffi::FILTER,
                    },
                    ..Rule::default()
                };
                let mut process_name = [0u16; netfilter2::sys::MAX_PATH];
                process_name[..mask.len()].copy_from_slice(&mask);
                rule.processName = process_name;
                rules.push(rule);
            }
        }
    }
    rules.push(Rule {
        protocol: 6,
        direction: ffi::OUT,
        filteringFlag: ffi::CONNECT_REQUESTS,
        ..Rule::default()
    });
    rules.push(Rule {
        protocol: 17,
        direction: ffi::OUT,
        filteringFlag: ffi::FILTER,
        ..Rule::default()
    });
    if routing.application_filter().mode == engine::ApplicationFilterMode::Include {
        let mut selected = Vec::new();
        for rule in rules {
            if rule.filteringFlag == ffi::ALLOW {
                selected.push(rule);
                continue;
            }
            for name in routing.application_filter().names() {
                let mask: Vec<u16> = format!("\\{name}").encode_utf16().collect();
                let existing: Vec<u16> = rule
                    .processName
                    .into_iter()
                    .take_while(|unit| *unit != 0)
                    .collect();
                if !existing.is_empty()
                    && !String::from_utf16_lossy(&existing)
                        .eq_ignore_ascii_case(&format!("\\{name}"))
                {
                    continue;
                }
                let mut scoped_rule = rule;
                let mut process_name = [0u16; netfilter2::sys::MAX_PATH];
                process_name[..mask.len()].copy_from_slice(&mask);
                scoped_rule.processName = process_name;
                selected.push(scoped_rule);
            }
        }
        selected.push(Rule::default());
        selected
    } else {
        rules
    }
}

fn network_rule(net: &engine::IpNet) -> Rule {
    let mut rule = Rule::default();
    match net {
        engine::IpNet::V4(net) => {
            rule.ip_family = 2;
            rule.remoteIpAddress[..4].copy_from_slice(&net.network().octets());
            rule.remoteIpAddressMask[..4].copy_from_slice(&net.netmask().octets());
        }
        engine::IpNet::V6(net) => {
            rule.ip_family = 23;
            rule.remoteIpAddress = net.network().octets();
            rule.remoteIpAddressMask = net.netmask().octets();
        }
    }
    rule
}

fn decode(address: Address) -> Result<SocketAddr, String> {
    let port = u16::from_be_bytes([address[2], address[3]]);
    match u16::from_ne_bytes([address[0], address[1]]) {
        2 => Ok(SocketAddr::new(
            Ipv4Addr::new(address[4], address[5], address[6], address[7]).into(),
            port,
        )),
        23 => Ok(std::net::SocketAddrV6::new(
            Ipv6Addr::from(<[u8; 16]>::try_from(&address[8..24]).unwrap()),
            port,
            u32::from_be_bytes(address[4..8].try_into().unwrap()),
            u32::from_ne_bytes(address[24..28].try_into().unwrap()),
        )
        .into()),
        _ => Err("Invalid NetFilter address family".into()),
    }
}
fn encode(address: SocketAddr) -> Address {
    let mut bytes = [0; 28];
    bytes[..2].copy_from_slice(&(if address.is_ipv4() { 2u16 } else { 23u16 }).to_ne_bytes());
    bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
    match address {
        SocketAddr::V4(v4) => bytes[4..8].copy_from_slice(&v4.ip().octets()),
        SocketAddr::V6(v6) => {
            bytes[4..8].copy_from_slice(&v6.flowinfo().to_be_bytes());
            bytes[8..24].copy_from_slice(&v6.ip().octets());
            bytes[24..28].copy_from_slice(&v6.scope_id().to_ne_bytes());
        }
    }
    bytes
}

unsafe extern "C" fn tcp_connect(id: u64, info: *mut TcpInfo) {
    if info.is_null() {
        return;
    }
    let Some(state) = context() else {
        return;
    };
    let original = unsafe { ptr::read_unaligned(info) };

    if !state.captures(original.processId) {
        unsafe { (*info).filteringFlag = ffi::ALLOW };
        return;
    }
    let result = (|| {
        if state.stop.load(Ordering::Acquire) {
            return Err("Capture stopped".into());
        }
        let local = decode(original.localAddress)?;
        let target = decode(original.remoteAddress)?;
        let process_id = original.processId;
        tracing::debug!(endpoint_id = id, pid = process_id, %local, %target, "Received TCP capture request");
        let mut bind = local;
        bind.set_port(0);
        if bind.ip().is_unspecified() {
            bind.set_ip(if bind.is_ipv4() {
                Ipv4Addr::LOCALHOST.into()
            } else {
                Ipv6Addr::LOCALHOST.into()
            });
        }
        let listener = std::net::TcpListener::bind(bind).map_err(error)?;
        listener.set_nonblocking(true).map_err(error)?;
        let redirect_address = encode(listener.local_addr().map_err(error)?);
        let _entered = state.runtime.enter();
        let listener = tokio::net::TcpListener::from_std(listener).map_err(error)?;
        let flow = state.flow(id, original.processId, local, target, Transport::Tcp);
        let mut tasks = state.tcp.lock().unwrap();
        if tasks.len() >= MAX_ENDPOINTS {
            return Err("TCP session limit reached".into());
        }
        let routing = state.routing.snapshot().engine;
        let worker = state.clone();
        let task = state.runtime.spawn(async move {
            let result = async {
                let accept = async {
                    loop {
                        let (client, peer) = listener.accept().await.map_err(error)?;
                        if peer.port() == local.port()
                            && (local.ip().is_unspecified() || peer.ip() == local.ip())
                        {
                            break Ok::<_, String>(client);
                        }
                    }
                };
                let client = tokio::time::timeout(Duration::from_secs(5), accept)
                    .await
                    .map_err(error)??;
                drop(listener);
                tcp::relay_routed(
                    client,
                    worker.stop.clone(),
                    routing,
                    flow,
                    target,
                )
                .await
            }
            .await;
            if let Err(e) = result {
                if worker.stop.load(Ordering::Acquire) {
                    tracing::debug!(%target, error = %e, "TCP session stopped with capture");
                } else {
                    tracing::warn!(%target, error = %e, "TCP relay failed");
                }
            }
            worker.tcp.lock().unwrap().remove(&id);
        });
        tasks.insert(id, task.abort_handle());
        unsafe {
            (*info).remoteAddress = redirect_address;
            (*info).processId = std::process::id();
            (*info).filteringFlag = ffi::ALLOW;
        }
        Ok::<_, String>(())
    })();
    if let Err(e) = result {
        unsafe { (*info).filteringFlag = ffi::BLOCK };
        tracing::warn!("TCP capture failed: {e}");
    }
}
unsafe extern "C" fn tcp_closed(id: u64, _: *mut TcpInfo) {
    if let Some(state) = context() {
        if let Some(task) = state.tcp.lock().unwrap().remove(&id) {
            task.abort();
        }
    }
}
unsafe extern "C" fn udp_created(id: u64, info: *mut UdpInfo) {
    if info.is_null() {
        return;
    }
    let Some(state) = context() else {
        return;
    };
    let info = unsafe { ptr::read_unaligned(info) };
    if !state.captures(info.processId) {
        unsafe { (state.api.raw().udp_disable)(id) };
        return;
    }
    let mut endpoints = state.endpoints.lock().unwrap();
    if endpoints.len() < MAX_ENDPOINTS {
        endpoints.insert(
            id,
            Arc::new(UdpEndpoint {
                alive: AtomicBool::new(true),
            }),
        );
    }
}
unsafe extern "C" fn udp_closed(id: u64, _: *mut UdpInfo) {
    if let Some(state) = context() {
        if let Some(endpoint) = state.endpoints.lock().unwrap().remove(&id) {
            endpoint.alive.store(false, Ordering::Release);
        }
    }
}
// Copy variable-size options before returning from the SDK callback.
unsafe fn copy_options(options: *mut ffi::UdpOptions) -> Option<Vec<u8>> {
    if options.is_null() {
        return Some(Vec::new());
    }
    let length = unsafe { ptr::read_unaligned(options.cast::<u8>().add(4).cast::<i32>()) };
    if !(0..=65536).contains(&length) {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(options.cast::<u8>(), 8 + length as usize) }.to_vec())
}
unsafe extern "C" fn udp_send(
    id: u64,
    remote: *const u8,
    payload: *const c_char,
    len: i32,
    options: *mut ffi::UdpOptions,
) {
    if remote.is_null() || len < 0 || len as usize > MAX_PAYLOAD || (len != 0 && payload.is_null())
    {
        return;
    }
    let Some(state) = context() else {
        return;
    };
    if state.stop.load(Ordering::Acquire) {
        return;
    }
    let mut info = UdpInfo::default();
    if unsafe { (state.api.raw().udp_info)(id, &mut info) } != 0 {
        return;
    }
    if !state.captures(info.processId) {
        unsafe {
            (state.api.raw().udp_send)(id, remote, payload, len, options);
            (state.api.raw().udp_disable)(id);
        }
        return;
    }
    let remote_address = unsafe { ptr::read_unaligned(remote.cast::<Address>()) };
    if decode(remote_address).is_ok_and(udp_owner::is_current_process_target) {
        // Keep this endpoint filtered: other destinations still follow policy.
        unsafe { (state.api.raw().udp_send)(id, remote, payload, len, options) };
        return;
    }
    let endpoint = state.endpoints.lock().unwrap().get(&id).cloned();
    let Some(endpoint) = endpoint else {
        return;
    };
    let Some(options) = (unsafe { copy_options(options) }) else {
        return;
    };
    let remote = remote_address;
    let payload = if len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(payload.cast::<u8>(), len as usize) }.to_vec()
    };
    // Bounded queue: overload drops datagrams, never forwards them around policy.
    let _ = state.packets.try_send(Packet {
        id,
        endpoint,
        info,
        remote,
        options,
        payload,
    });
}
unsafe extern "C" fn udp_receive(
    id: u64,
    remote: *const u8,
    payload: *const c_char,
    len: i32,
    options: *mut ffi::UdpOptions,
) {
    if let Some(state) = context() {
        unsafe { (state.api.raw().udp_receive)(id, remote, payload, len, options) };
    }
}
unsafe extern "C" fn tcp_send(id: u64, buf: *const c_char, len: i32) {
    if let Some(state) = context() {
        unsafe { (state.api.raw().tcp_send)(id, buf, len) };
    }
}
unsafe extern "C" fn tcp_receive(id: u64, buf: *const c_char, len: i32) {
    if let Some(state) = context() {
        unsafe { (state.api.raw().tcp_receive)(id, buf, len) };
    }
}
unsafe extern "C" fn thread_event() {}
unsafe extern "C" fn id_event(_: u64) {}
unsafe extern "C" fn tcp_event(_: u64, _: *mut TcpInfo) {}
unsafe extern "C" fn udp_connect(_: u64, _: *mut ffi::UdpRequest) {}
fn handler() -> Handler {
    Handler {
        threadStart: Some(thread_event),
        threadEnd: Some(thread_event),
        tcpConnectRequest: Some(tcp_connect),
        tcpConnected: Some(tcp_event),
        tcpClosed: Some(tcp_closed),
        tcpReceive: Some(tcp_receive),
        tcpSend: Some(tcp_send),
        tcpCanReceive: Some(id_event),
        tcpCanSend: Some(id_event),
        udpCreated: Some(udp_created),
        udpConnectRequest: Some(udp_connect),
        udpClosed: Some(udp_closed),
        udpReceive: Some(udp_receive),
        udpSend: Some(udp_send),
        udpCanReceive: Some(id_event),
        udpCanSend: Some(id_event),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires CAGE_NFAPI pointing to supplied SDK C API DLL"]
    fn sdk_c_api_loads_and_cpp_api_is_rejected() {
        let path = PathBuf::from(std::env::var_os("CAGE_NFAPI").expect("SDK C API path"));
        let api = Api::load(&path).unwrap();
        let process_path = api.process_path(std::process::id()).unwrap();
        assert_eq!(
            normalized_path(&process_path),
            normalized_path(&std::env::current_exe().unwrap().to_string_lossy())
        );
        let cpp = path
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("release/x64/nfapi.dll");
        assert!(Api::load(&cpp).is_err());
    }
    #[test]
    fn sockaddr_roundtrip_preserves_scope_and_network_order() {
        for address in [
            "192.0.2.1:5353".parse().unwrap(),
            "[fe80::1%7]:443".parse().unwrap(),
        ] {
            assert_eq!(decode(encode(address)).unwrap(), address);
            assert_eq!(&encode(address)[2..4], &address.port().to_be_bytes());
        }
        assert!(decode([0; 28]).is_err());
    }
    #[test]
    fn bypass_rules_precede_capture_and_preserve_masks() {
        let config =
            serde_json::from_value(serde_json::json!({"capture":{"bypass":{"cidrs":["192.168.0.0/16","fc00::/7"]}}}))
                .unwrap();
        let engine = engine::Engine::new(&config).unwrap();
        let rules = rules(&engine);
        assert_eq!(rules.len(), 16);
        for rule in &rules[..14] {
            let flag = rule.filteringFlag;
            assert_eq!(flag, ffi::ALLOW);
        }
        for (rule, cidr) in
            rules[1..4]
                .iter()
                .zip(["127.0.0.0/8", "::1/128", "::ffff:127.0.0.0/104"])
        {
            let expected = cidr.parse::<engine::IpNet>().unwrap();
            match expected {
                engine::IpNet::V4(net) => {
                    assert_eq!(&rule.remoteIpAddress[..4], &net.network().octets());
                    assert_eq!(&rule.remoteIpAddressMask[..4], &net.netmask().octets());
                }
                engine::IpNet::V6(net) => {
                    assert_eq!(rule.remoteIpAddress, net.network().octets());
                    assert_eq!(rule.remoteIpAddressMask, net.netmask().octets());
                }
            }
        }
        let v4 = &rules[12];
        assert_eq!(&v4.remoteIpAddress[..4], &[192, 168, 0, 0]);
        assert_eq!(&v4.remoteIpAddressMask[..4], &[255, 255, 0, 0]);
        let flags: Vec<_> = rules[14..]
            .iter()
            .map(|r| (r.protocol, r.direction, r.filteringFlag))
            .collect();
        assert_eq!(
            flags,
            vec![
                (6, ffi::OUT, ffi::CONNECT_REQUESTS),
                (17, ffi::OUT, ffi::FILTER)
            ]
        );
    }
    #[test]
    fn process_rules_preserve_order_and_exact_filename_boundary() {
        let config: engine::ProxyConfig = serde_json::from_value(serde_json::json!({
            "rules": ["PROCESS-NAME,curl.exe,DIRECT", "APP.NAME,CURL.EXE,PASS",
                "PROCESS-NAME,blocked.exe,REJECT", "MATCH,DIRECT"]
        }))
        .unwrap();
        let routing = engine::Engine::new(&config).unwrap();
        let rules = rules(&routing);
        let entries: Vec<_> = rules[12..18]
            .iter()
            .map(|rule| {
                let name = rule.processName;
                (
                    String::from_utf16_lossy(&name[..name.iter().position(|&c| c == 0).unwrap()]),
                    rule.protocol,
                    rule.filteringFlag,
                )
            })
            .collect();
        assert_eq!(
            entries,
            vec![
                ("\\curl.exe".into(), 6, ffi::CONNECT_REQUESTS),
                ("\\curl.exe".into(), 17, ffi::FILTER),
                ("\\CURL.EXE".into(), 6, ffi::ALLOW),
                ("\\CURL.EXE".into(), 17, ffi::ALLOW),
                ("\\blocked.exe".into(), 6, ffi::BLOCK),
                ("\\blocked.exe".into(), 17, ffi::BLOCK),
            ]
        );
        // Pushed-down block rules must not apply to the capture process itself.
        let own = rules[0];
        let (pid, protocol, flag) = (own.processId, own.protocol, own.filteringFlag);
        assert_eq!((pid, protocol, flag), (std::process::id(), 0, ffi::ALLOW));
        assert_eq!(rules_for_scope(&routing, true).len(), 14);
    }

    #[test]
    fn unsupported_native_pass_falls_back_to_user_space() {
        for lines in [
            vec!["DOMAIN,example.com,DIRECT", "PROCESS-NAME,curl.exe,PASS"],
            vec!["PROCESS-NAME,*.exe,PASS"],
            vec!["MATCH,PASS"],
        ] {
            let config: engine::ProxyConfig =
                serde_json::from_value(serde_json::json!({"rules": lines})).unwrap();
            assert!(config.netfilter_process_rules().unwrap().is_empty());
            let routing = engine::Engine::new(&config).unwrap();
            let selected = routing::choose(&routing, engine::Route::Pass)
                .unwrap()
                .unwrap();
            assert_eq!(selected.name, "DIRECT");
            assert!(!selected.proxied);
        }
        let config: engine::ProxyConfig = serde_json::from_value(serde_json::json!({
            "rules": ["PROCESS-NAME,curl.exe,PASS", "DOMAIN,example.com,DIRECT", "PROCESS-NAME,other.exe,REJECT"]
        })).unwrap();
        assert_eq!(
            config.netfilter_process_rules().unwrap(),
            vec![("curl.exe".into(), engine::Route::Pass)]
        );
    }

    #[test]
    fn dns_and_controller_capture_precede_native_process_pass() {
        let config: engine::ProxyConfig = serde_json::from_value(serde_json::json!({
            "dns": {"upstreams": [{"name": "dns", "type": "udp", "server": "127.0.0.1"}],
                "hijack": ["udp:53", "tcp:53"]},
            "controller": {"listen": ["127.0.0.1:9090"], "domain": "cage.test"},
            "rules": ["PROCESS-NAME,curl.exe,PASS"]
        }))
        .unwrap();
        let engine = engine::Engine::new(&config).unwrap();
        let entries = rules(&engine);
        for (index, protocol, flag) in [(0, 6, ffi::CONNECT_REQUESTS), (1, 17, ffi::FILTER)] {
            let dns = entries[12 + index];
            assert_eq!(
                (dns.protocol, dns.remotePort, dns.filteringFlag),
                (protocol, 53u16.to_be(), flag)
            );
            let controller = entries[14 + index];
            assert_eq!(
                controller.remoteIpAddress[..4],
                engine.controller_address().unwrap().octets()
            );
            let controller_flag = controller.filteringFlag;
            assert_eq!(controller_flag, flag);
        }
        let pass = entries[16];
        let pass_flag = pass.filteringFlag;
        assert_eq!(pass_flag, ffi::ALLOW);
    }

    #[test]
    #[ignore = "child helper for live_native_process_rules"]
    fn native_process_client() {
        let address: SocketAddr = std::env::var("CAGE_NATIVE_ADDRESS")
            .unwrap()
            .parse()
            .unwrap();
        let allowed = std::env::var("CAGE_NATIVE_ALLOWED").unwrap() == "1";
        let tcp = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2));
        assert_eq!(tcp.is_ok(), allowed, "TCP kernel rule");
        let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let sent = udp.send_to(b"native", address);
        let mut bytes = [0; 32];
        let received = sent.is_ok() && udp.recv_from(&mut bytes).is_ok();
        assert_eq!(received, allowed, "UDP kernel rule");
    }

    #[test]
    #[ignore = "requires installed running cage_nf2 and CAGE_NFAPI C API DLL"]
    fn live_native_process_rules() {
        let _exclusive = CONTROLLER.try_lock().unwrap();
        let api = Arc::new(Api::load(Path::new(&std::env::var("CAGE_NFAPI").unwrap())).unwrap());
        let driver_name = CString::new(
            std::env::var("CAGE_NF_DRIVER").unwrap_or_else(|_| DEFAULT_DRIVER_NAME.into()),
        )
        .unwrap();
        let driver = unsafe {
            api.attach(
                &driver_name,
                handler(),
                1,
                netfilter2::sys::NFF_DISABLE_AUTO_REGISTER
                    | netfilter2::sys::NFF_DISABLE_AUTO_START,
            )
        }
        .unwrap();
        // Only install rules for the test target address and test executable name without capturing other traffic.
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = std::net::UdpSocket::bind(address).unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let echo = std::thread::spawn(move || {
            let mut bytes = [0; 32];
            while let Ok((n, peer)) = udp.recv_from(&mut bytes) {
                udp.send_to(&bytes[..n], peer).unwrap();
            }
        });
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap().to_uppercase();
        for (mask, allowed, flag) in [
            (format!("\\{name}"), false, ffi::BLOCK),
            (format!("\\{name}"), true, ffi::ALLOW),
            (format!("\\{}", &name[1..]), true, ffi::BLOCK),
        ] {
            let mask: Vec<_> = mask.encode_utf16().collect();
            let mut rules = Vec::new();
            for protocol in [6, 17] {
                let mut rule = Rule {
                    protocol,
                    direction: ffi::OUT,
                    ip_family: 2,
                    remotePort: address.port().to_be(),
                    filteringFlag: flag,
                    ..Rule::default()
                };
                rule.remoteIpAddress[..4].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
                rule.remoteIpAddressMask[..4].fill(255);
                let mut process_name = [0; netfilter2::sys::MAX_PATH];
                process_name[..mask.len()].copy_from_slice(&mask);
                rule.processName = process_name;
                rules.push(rule);
            }
            driver.set_rules_ex(&rules).unwrap();
            assert!(
                std::process::Command::new(&exe)
                    .args([
                        "--ignored",
                        "--exact",
                        "netfilter::tests::native_process_client",
                        "--nocapture"
                    ])
                    .env("CAGE_NATIVE_ADDRESS", address.to_string())
                    .env("CAGE_NATIVE_ALLOWED", if allowed { "1" } else { "0" })
                    .status()
                    .unwrap()
                    .success()
            );
        }
        // Verify real kernel rules generated by application filtering, scoped strictly to the test endpoint.
        // Replace capture flags with BLOCK so the test does not depend on relays or user-space callbacks.
        for (mode, names, allowed) in [
            ("all", vec![], false),
            ("exclude", vec![name.clone()], true),
            ("include", vec![name.clone()], false),
            ("include", vec![name[1..].to_owned()], true),
            ("exclude", vec![name[1..].to_owned()], false),
            ("exclude", vec![], true),
            ("include", vec![], false),
        ] {
            let config = serde_json::from_value(serde_json::json!({
                "capture":{"apps":{"mode":mode,(if mode=="exclude"{"exclude"}else{"include"}):names}}
            }))
            .unwrap();
            let engine = engine::Engine::new(&config).unwrap();
            let rules: Vec<_> = rules_for_scope(&engine, false)
                .into_iter()
                .filter(|rule| rule.ip_family == 0)
                .map(|mut rule| {
                    if rule.filteringFlag != ffi::ALLOW {
                        rule.filteringFlag = ffi::BLOCK;
                    }
                    rule.direction = ffi::OUT;
                    rule.ip_family = 2;
                    rule.remotePort = address.port().to_be();
                    rule.remoteIpAddress[..4].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
                    rule.remoteIpAddressMask[..4].fill(255);
                    rule
                })
                .collect();
            driver.set_rules_ex(&rules).unwrap();
            assert!(
                std::process::Command::new(&exe)
                    .args([
                        "--ignored",
                        "--exact",
                        "netfilter::tests::native_process_client",
                        "--nocapture"
                    ])
                    .env("CAGE_NATIVE_ADDRESS", address.to_string())
                    .env("CAGE_NATIVE_ALLOWED", if allowed { "1" } else { "0" })
                    .status()
                    .unwrap()
                    .success(),
                "{mode} {names:?}"
            );
        }
        drop(driver);
        drop(tcp);
        echo.join().unwrap();
    }
    #[test]
    fn options_are_owned_and_allow_zero_length() {
        let mut bytes = vec![0, 0, 0, 0, 3, 0, 0, 0, 1, 2, 3];
        let copied = unsafe { copy_options(bytes.as_mut_ptr().cast()) }.unwrap();
        bytes[8] = 9;
        assert_eq!(copied[8], 1);
        bytes[4..8].copy_from_slice(&(-1i32).to_ne_bytes());
        assert!(unsafe { copy_options(bytes.as_mut_ptr().cast()) }.is_none());
        assert_eq!(unsafe { copy_options(ptr::null_mut()) }, Some(Vec::new()));
    }

    // Child is a separate PID at the same path, so driver self-exclusion cannot
    // hide a broken capture path. Servers/SOCKS live in the excluded parent.
    #[test]
    #[ignore = "helper for live_driver_tcp_udp"]
    fn client_fixture() {
        use std::io::{Read, Write};
        let addresses = std::env::var("CAGE_NF_TEST_ADDRESSES").expect("live fixture addresses");
        let addresses: Vec<SocketAddr> = addresses.split(',').map(|s| s.parse().unwrap()).collect();
        // A mapped destination uses a dual-stack socket bound to ::, since Windows
        // rejects binding directly to an IPv4-mapped IPv6 local address.
        let mapped = |address: SocketAddr| {
            SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), address.port())
        };
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        socket.set_only_v6(false).unwrap();
        socket
            .connect_timeout(&mapped(addresses[0]).into(), Duration::from_secs(5))
            .unwrap();
        let mut tcp: std::net::TcpStream = socket.into();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.write_all(b"mapped").unwrap();
        tcp.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        tcp.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"mapped");
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        socket.set_only_v6(false).unwrap();
        socket
            .bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())
            .unwrap();
        let udp: std::net::UdpSocket = socket.into();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let target = mapped(addresses[1]);
        udp.send_to(b"mapped", target).unwrap();
        let mut buf = [0; 128];
        let (n, peer) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(peer, target);
        assert_eq!(&buf[..n], b"mapped");
        for pair in addresses.chunks_exact(3) {
            let mut tcp =
                std::net::TcpStream::connect_timeout(&pair[0], Duration::from_secs(5)).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tcp.write_all(b"nf-tcp").unwrap();
            tcp.shutdown(std::net::Shutdown::Write).unwrap();
            let mut reply = Vec::new();
            tcp.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, b"nf-tcp");
            let udp = std::net::UdpSocket::bind(SocketAddr::new(pair[1].ip(), 0)).unwrap();
            udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0; 128];
            // Same endpoint, two peers; zero-length datagrams must survive.
            for (target, payload) in [
                (pair[1], b"nf-udp".as_slice()),
                (pair[2], b"".as_slice()),
                (pair[1], b"again".as_slice()),
            ] {
                udp.send_to(payload, target).unwrap();
                let (n, peer) = udp.recv_from(&mut buf).unwrap();
                assert_eq!(peer, target);
                assert_eq!(&buf[..n], payload);
            }
            udp.connect(pair[1]).unwrap();
            udp.send(b"connected").unwrap();
            let n = udp.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"connected");
            // A closed socket's delayed reply must not affect another socket.
            let old = std::net::UdpSocket::bind(SocketAddr::new(pair[1].ip(), 0)).unwrap();
            old.send_to(b"late", pair[1]).unwrap();
            drop(old);
            std::thread::sleep(Duration::from_millis(150));
            udp.send(b"healthy").unwrap();
            let n = udp.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"healthy");
            if !pair[1].ip().to_canonical().is_loopback() {
                // Per-destination bypass must not disable capture for the entire endpoint.
                let local = if pair[1].is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                };
                let mixed = std::net::UdpSocket::bind((local, 0)).unwrap();
                mixed
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let loopback = addresses[if pair[1].is_ipv4() { 1 } else { 4 }];
                for target in [loopback, pair[1], loopback, pair[2]] {
                    mixed.send_to(b"mixed", target).unwrap();
                    let (n, peer) = mixed.recv_from(&mut buf).unwrap();
                    assert_eq!(peer, target);
                    assert_eq!(&buf[..n], b"mixed");
                }
            }
        }
    }

    #[cfg(feature = "internal-diagnostics")]
    fn live_interface_ips() -> Vec<IpAddr> {
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable},
            Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred},
        };
        let mut table = ptr::null_mut();
        // SAFETY: API allocates a table; its rows remain valid until FreeMibTable.
        let status = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) };
        assert_eq!(status, 0, "enumerate local unicast addresses");
        let mut ips = Vec::new();
        unsafe {
            let rows =
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            for row in rows {
                if row.DadState != IpDadStatePreferred {
                    continue;
                }
                let ip = match row.Address.si_family {
                    AF_INET => IpAddr::V4(Ipv4Addr::from(
                        row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                    )),
                    AF_INET6 => IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                    _ => continue,
                };
                let link_local = match ip {
                    IpAddr::V4(ip) => ip.is_link_local(),
                    IpAddr::V6(ip) => ip.is_unicast_link_local(),
                };
                if !ip.is_loopback() && !ip.is_unspecified() && !link_local && !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            FreeMibTable(table.cast());
        }
        let mut selected = Vec::new();
        for ipv4 in [true, false] {
            if let Some(ip) = ips.iter().find(|ip| ip.is_ipv4() == ipv4) {
                selected.push(*ip);
            } else {
                tracing::warn!(
                    "skip non-loopback IPv{}: no preferred address",
                    if ipv4 { 4 } else { 6 }
                );
            }
        }
        assert!(
            !selected.is_empty(),
            "live capture requires a non-loopback address"
        );
        selected
    }

    #[cfg(feature = "internal-diagnostics")]
    #[test]
    #[ignore = "requires installed running netfilter2 and CAGE_NFAPI C API DLL"]
    fn live_driver_tcp_udp() {
        use std::io::{Read, Write};
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (socks, counts) = runtime.block_on(crate::fixture::start()).unwrap();
        let mut addresses = Vec::new();
        let servers_stop = Arc::new(AtomicBool::new(false));
        let mut servers = Vec::new();
        let interface_ips = live_interface_ips();
        tracing::warn!("live capture addresses: {interface_ips:?}");
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]
        .into_iter()
        .chain(interface_ips.iter().copied())
        {
            let tcp = std::net::TcpListener::bind((ip, 0)).unwrap();
            addresses.push(tcp.local_addr().unwrap());
            tcp.set_nonblocking(true).unwrap();
            let stop = servers_stop.clone();
            servers.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    if let Ok((mut stream, _)) = tcp.accept() {
                        // Accepted connections on Windows inherit the listening socket's non-blocking mode.
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut data = Vec::new();
                        stream.read_to_end(&mut data).unwrap();
                        stream.write_all(&data).unwrap();
                    } else {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }));
            for _ in 0..2 {
                let udp = std::net::UdpSocket::bind((ip, 0)).unwrap();
                addresses.push(udp.local_addr().unwrap());
                udp.set_read_timeout(Some(Duration::from_millis(100)))
                    .unwrap();
                let stop = servers_stop.clone();
                servers.push(std::thread::spawn(move || {
                    let mut bytes = [0; 128];
                    while !stop.load(Ordering::Acquire) {
                        if let Ok((n, peer)) = udp.recv_from(&mut bytes) {
                            if &bytes[..n] == b"late" {
                                std::thread::sleep(Duration::from_millis(100));
                            }
                            udp.send_to(&bytes[..n], peer).unwrap();
                        }
                    }
                }));
            }
        }
        let exe = std::env::current_exe().unwrap();
        let path = std::env::temp_dir().join(format!(
            "cage-netfilter-test-{}.json",
            std::process::id()
        ));
        let mut outcomes = Vec::new();
        for bypass in [false, true] {
            let config = serde_json::json!({
                "proxies":[{"name":"Test SOCKS","type":"socks5","server":socks.ip().to_string(),"port":socks.port()}],
                "rules":["MATCH,Test SOCKS"],
                "capture":{"bypass":{"cidrs": if bypass {
                    interface_ips.iter().map(|ip| format!("{ip}/{}", if ip.is_ipv4() {32} else {128})).collect::<Vec<_>>()
                } else {Vec::<String>::new()}}}
            });
            std::fs::write(&path, config.to_string()).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let worker_stop = stop.clone();
            let worker_config = path.clone();
            let scope = exe.clone();
            let controller =
                std::thread::spawn(move || serve(&worker_config, Some(&scope), worker_stop));
            let start = Instant::now();
            while !context().is_some_and(|c| c.ready.load(Ordering::Acquire))
                && !controller.is_finished()
                && start.elapsed() < Duration::from_secs(5)
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            let before_tcp = counts.tcp.load(Ordering::Relaxed);
            let before_udp = counts.udp.load(Ordering::Relaxed);
            let client = if context().is_some_and(|c| c.ready.load(Ordering::Acquire)) {
                Some(
                    std::process::Command::new(&exe)
                        .args([
                            "--ignored",
                            "--exact",
                            "netfilter::tests::client_fixture",
                            "--nocapture",
                        ])
                        .env(
                            "CAGE_NF_TEST_ADDRESSES",
                            addresses
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(","),
                        )
                        .status()
                        .unwrap(),
                )
            } else {
                None
            };
            stop.store(true, Ordering::Release);
            let result = controller.join().unwrap();
            outcomes.push((
                bypass,
                client,
                result,
                counts.tcp.load(Ordering::Relaxed) - before_tcp,
                counts.udp.load(Ordering::Relaxed) - before_udp,
            ));
        }
        servers_stop.store(true, Ordering::Release);
        for server in servers {
            server.join().unwrap();
        }
        std::fs::remove_file(path).unwrap();
        for (bypass, client, result, tcp, udp) in outcomes {
            tracing::warn!("bypass={bypass}, SOCKS TCP={tcp}, UDP={udp}");
            assert!(result.is_ok(), "controller: {result:?}");
            assert!(client.is_some_and(|s| s.success()), "client failed");
            if bypass {
                assert_eq!((tcp, udp), (0, 0));
            } else {
                assert_eq!(tcp, interface_ips.len() as u64);
                assert!(
                    udp >= 7 * interface_ips.len() as u64,
                    "SOCKS UDP packets: {udp}"
                );
            }
        }
        assert_eq!(counts.errors.load(Ordering::Relaxed), 0);
        assert!(context().is_none());
    }
}
