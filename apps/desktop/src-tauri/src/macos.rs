use crate::backend::{Backend, ProxyLogEvent};
use engine::BackendKind;
use runtime::{Action, Request, RuntimeStatus};
use serde::Serialize;
use std::ffi::{CString, c_char};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const EXTENSION_NAME: &str = "rs.cage.desktop.network-extension.systemextension";

unsafe extern "C" {
    fn ne_status() -> i32;
    fn ne_mode() -> i32;
    fn ne_set_mode(mode: i32) -> i32;
    fn ne_dns_preference(enabled: i32) -> i32;
    fn ne_activate() -> i32;
    fn ne_start() -> i32;
    fn ne_stop() -> i32;
    fn ne_last_error() -> *mut c_char;
    fn confirm_local_pairing(code: *const c_char, remaining_seconds: u64) -> bool;
    fn runtime_call(service_name: *const c_char, request_json: *const c_char, manage_authorizations: bool) -> *mut c_char;
    fn runtime_import_geo(service_name: *const c_char, name: *const c_char, fd: std::os::fd::RawFd) -> *mut c_char;
    #[link_name = "dns_status"]
    fn native_dns_status() -> i32;
    fn dns_set_enabled(enabled: i32) -> i32;
    fn cage_get_app_icon_base64(path: *const c_char) -> *mut c_char;
    fn free_c_string(s: *mut c_char);
}

pub use session::ConnectionSnapshot;

pub struct Connections;

impl session::management::ConnectionProvider for Connections {
    fn name(&self) -> &str {
        crate::l10n::lookup(crate::l10n::current(), "macos.extensionLabel")
            .unwrap_or("macOS Network Extension")
    }
    fn snapshot(&self) -> Result<ConnectionSnapshot, String> {
        let snapshot = get_connections();
        if snapshot.instance_id.is_empty() {
            Err(crate::l10n::text("macos.extensionUnavailable"))
        } else {
            Ok(snapshot)
        }
    }
    fn summary(&self) -> Result<ConnectionSnapshot, String> {
        let snapshot = query(Action::Stats);
        if snapshot.instance_id.is_empty() {
            Err(crate::l10n::text("macos.extensionUnavailable"))
        } else {
            Ok(snapshot)
        }
    }
    fn close(&self, local_id: u64) -> Result<(), String> {
        close_connection(&local_id.to_string())
    }
    fn close_all(&self) -> Result<(), String> {
        close_all_connections()
    }
}

pub fn get_connections() -> ConnectionSnapshot {
    query(Action::Snapshot)
}

pub fn connection_rates(id: u64, instance_id: String) -> Result<Option<Vec<session::RateSample>>, String> {
    crate::connections::decode_rates(call(Action::ConnectionRates { id, instance_id })?)
}

fn query(action: Action) -> ConnectionSnapshot {
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    if available().is_err() || unsafe { ne_status() } != CONNECTED {
        return ConnectionSnapshot::default();
    }
    call(action)
        .ok()
        .and_then(|response| response.snapshot)
        .unwrap_or_default()
}

pub fn close_connection(id: &str) -> Result<(), String> {
    let id = id
        .parse()
        .map_err(|_| crate::l10n::text("common.invalidConnectionId"))?;
    call(Action::Close { id }).map(|_| ())
}

pub fn close_all_connections() -> Result<(), String> {
    call(Action::CloseAll).map(|_| ())
}

static ICON_CACHE: std::sync::Mutex<Option<std::collections::HashMap<String, Option<String>>>> =
    std::sync::Mutex::new(None);

pub fn get_app_icon_cached(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    {
        let mut guard = ICON_CACHE.lock().unwrap();
        let cache = guard.get_or_insert_with(std::collections::HashMap::new);
        if let Some(cached) = cache.get(trimmed) {
            return cached.clone();
        }
    }

    let c_path = CString::new(trimmed).ok()?;
    let icon_opt = unsafe {
        let ptr = cage_get_app_icon_base64(c_path.as_ptr());
        if ptr.is_null() {
            None
        } else {
            let s = std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
            free_c_string(ptr);
            Some(s)
        }
    };

    let mut guard = ICON_CACHE.lock().unwrap();
    let cache = guard.get_or_insert_with(std::collections::HashMap::new);
    if cache.len() > 1000 {
        cache.clear();
    }
    cache.insert(trimmed.to_string(), icon_opt.clone());
    icon_opt
}

fn app_bundle() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .ancestors()
        .find(|path| path.extension().is_some_and(|extension| extension == "app"))
        .map(Path::to_path_buf)
}

pub(crate) fn bundled_extension(bundle: &Path) -> PathBuf {
    bundle.join("Contents/Library/SystemExtensions").join(EXTENSION_NAME)
}

/// Reads the log XPC service name declared in the bundled extension's Info.plist. Since the app bundle
/// is immutable at runtime, the result is cached to avoid spawning a subprocess on every backend request.
pub fn log_service_name() -> Option<String> {
    static NAME: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    NAME.get_or_init(read_service_name).clone()
}

fn read_service_name() -> Option<String> {
    let plist = bundled_extension(&app_bundle()?).join("Contents/Info.plist");
    let output = std::process::Command::new("/usr/bin/plutil")
        .args([
            "-extract",
            "NetworkExtension.NEMachServiceName",
            "raw",
            "-o",
            "-",
        ])
        .arg(plist)
        .output()
        .ok()?;
    let name = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (output.status.success() && !name.is_empty()).then_some(name)
}

fn available() -> Result<(), &'static str> {
    let Some(bundle) = app_bundle() else {
        return Err("macos.openFromInstalledApp");
    };
    if bundle.parent() != Some(Path::new("/Applications")) {
        return Err("macos.installInApplications");
    }
    if !bundled_extension(&bundle).is_dir() {
        return Err("macos.extensionMissing");
    }
    Ok(())
}

fn unavailable(code: &str) -> RuntimeStatus {
    idle_code("unavailable", code, false)
}

fn idle_code(phase: &str, code: &str, can_toggle: bool) -> RuntimeStatus {
    let mut status = idle(phase, &crate::l10n::text_en(code), can_toggle);
    status.message_code = Some(code.into());
    status
}

/// Transparent proxy session is connected, meaning the background service inside the extension is running.
const CONNECTED: i32 = 3;
const DISCONNECTED: i32 = 1;

fn last_error() -> Option<String> {
    // SAFETY: The bridge returns NULL or an owned NUL-terminated string, released below.
    let pointer = unsafe { ne_last_error() };
    if pointer.is_null() {
        return None;
    }
    // SAFETY: Non-null pointers from the bridge are valid C strings.
    let message = unsafe { std::ffi::CStr::from_ptr(pointer) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: The pointer came from the bridge and is released once.
    unsafe { free_c_string(pointer) };
    Some(message)
}

fn default_features() -> Vec<String> {
    proxy_host::build_features()
        .into_iter()
        .map(String::from)
        .collect()
}

/// Maintains local direct-egress information in-process while the proxy is off, without starting the extension.
fn idle_egress() -> &'static Arc<runtime::egress::Monitor> {
    static MONITOR: std::sync::OnceLock<Arc<runtime::egress::Monitor>> = std::sync::OnceLock::new();
    MONITOR.get_or_init(|| runtime::egress::Monitor::start(None, None))
}

/// Status when the background service is not running; DNS logging does not depend on the background service.
fn idle(phase: &str, message: &str, can_toggle: bool) -> RuntimeStatus {
    let monitor = idle_egress();
    let network_identity = monitor.refresh_network();
    let backend_kind = if unsafe { ne_mode() } == 1 {
        BackendKind::MacosPacket
    } else {
        BackendKind::Macos
    };
    RuntimeStatus {
        protocol_version: runtime::PROTOCOL_VERSION,
        backend_version: String::new(),
        backend: backend_kind.as_str().into(),
        instance_id: String::new(),
        revision: 0,
        phase: phase.into(),
        enabled: false,
        can_toggle,
        message: message.into(),
        message_code: None,
        message_params: std::collections::BTreeMap::new(),
        capabilities: [
            (backend_kind == BackendKind::Macos).then_some("dnsLogs"),
            engine::SCRIPT_SUPPORTED.then_some("script"),
            engine::POST_QUANTUM_SUPPORTED.then_some("postQuantum"),
            engine::TLS_FINGERPRINT_SUPPORTED.then_some("tlsFingerprint"),
            engine::TLS_FINGERPRINT_SUPPORTED.then_some("tlsFingerprintProfiles"),
            engine::ECH_SUPPORTED.then_some("ech"),
        ]
        .into_iter()
        .flatten()
        .map(str::to_owned)
        .collect(),
        tls_fingerprint_profiles: engine::tls_fingerprint_profiles(),
        features: default_features(),
        allocator: allocator::ALLOCATOR.into(),
        groups: Vec::new(),
        network_identity,
        direct_egress: monitor.current(),
    }
}

fn call(action: Action) -> Result<runtime::Response, String> {
    let service = log_service_name().ok_or_else(|| crate::l10n::text("macos.extensionMissing"))?;
    let management_authority = action.requires_management_authority();
    let request = Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: session::instance_id(),
        action,
    };
    let json = serde_json::to_string(&request).map_err(|error| error.to_string())?;
    let json = CString::new(json).map_err(|error| error.to_string())?;
    let service = CString::new(service).map_err(|error| error.to_string())?;
    // SAFETY: The linked Objective-C bridge accepts valid C strings and returns an owned string.
    let pointer = unsafe { runtime_call(service.as_ptr(), json.as_ptr(), management_authority) };
    if pointer.is_null() {
        return Err(crate::l10n::text("runtime.notRunning"));
    }
    // SAFETY: The bridge returned a valid NUL-terminated string, released below.
    let text = unsafe { std::ffi::CStr::from_ptr(pointer) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: The pointer came from the bridge and is released once.
    unsafe { free_c_string(pointer) };
    let response =
        serde_json::from_str(&text).map_err(|_| crate::l10n::text("runtime.invalidResponse"))?;
    runtime::check_response_coded(&request.request_id, response)
        .map_err(crate::l10n::render_coded_error)
}

pub fn import_geo(path: &Path) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    let service = log_service_name().ok_or_else(|| crate::l10n::text("macos.extensionNotReady"))?;
    let service =
        CString::new(service).map_err(|_| crate::l10n::text("macos.extensionUnavailable"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| crate::l10n::text("common.invalidFileName"))?;
    let name = CString::new(name).map_err(|_| crate::l10n::text("common.invalidFileName"))?;
    let file = std::fs::File::open(path).map_err(|_| crate::l10n::text("common.geoOpenFailed"))?;
    // XPC duplicates the open descriptor. The extension never opens a caller-provided path.
    let response = unsafe { runtime_import_geo(service.as_ptr(), name.as_ptr(), file.as_raw_fd()) };
    if response.is_null() {
        return Err(crate::l10n::text("macos.extensionNotReady"));
    }
    let text = unsafe { std::ffi::CStr::from_ptr(response) }.to_string_lossy().into_owned();
    unsafe { free_c_string(response) };
    if text.is_empty() { Ok(()) } else { Err(text) }
}

pub fn watch_local_pairing() {
    std::thread::spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(2));
        let Ok(response) = call(Action::NextLocalPairing) else {
            continue;
        };
        let Ok(Some(prompt)) = runtime::measurement::decode::<Option<runtime::management_auth::PairingPrompt>>(response) else {
            continue;
        };
        let Ok(code) = CString::new(prompt.code) else {
            continue;
        };
        if prompt.remaining_secs == 0 {
            continue;
        }
        // SAFETY: This worker is off the main thread. The native bridge copies the
        // code and presents the alert on the main thread before returning.
        let approve = unsafe { confirm_local_pairing(code.as_ptr(), prompt.remaining_secs) };
        if let Err(error) = call(Action::DecideLocalPairing { id: prompt.id, approve }) {
            log::warn!("failed to submit local extension pairing decision: {error}");
        }
    });
}

pub fn status() -> RuntimeStatus {
    if let Err(message) = available() {
        return unavailable(message);
    }
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    match unsafe { ne_status() } {
        CONNECTED => match call(Action::Status) {
            Ok(response) => {
                let mut status = response.status;
                if status.features.is_empty() {
                    status.features = default_features();
                }
                status
            }
            Err(error) => idle("error", &error, true),
        },
        2 | 4 => idle_code("connecting", "runtime.starting", false),
        5 => idle_code("disconnecting", "runtime.stopping", false),
        -2 => idle_code("error", "runtime.statusReadFailed", false),
        _ => idle_code("disconnected", "runtime.proxyStopped", true),
    }
}

/// Activates the extension and starts the background service; returns the corresponding status when system approval is required.
fn ensure_service() -> Result<Option<RuntimeStatus>, String> {
    // Reuse an already-running session so control writes do not trigger extension replacement.
    if unsafe { ne_status() } == CONNECTED && call(Action::Status).is_ok() {
        return Ok(None);
    }
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    match unsafe { ne_activate() } {
        0 => {}
        6 => {
            return Ok(Some(idle_code(
                "approval_required",
                "macos.approvalRequired",
                true,
            )));
        }
        7 => return Err(crate::l10n::text("macos.restartRequired")),
        code => {
            return Err(crate::l10n::format(
                "macos.enableFailedCode",
                &[("code", &code.to_string())],
            ));
        }
    }
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    if unsafe { ne_status() } != CONNECTED {
        // SAFETY: The linked Objective-C bridge accepts no pointers.
        let result = unsafe { ne_start() };
        if result < 0 {
            return Err(crate::l10n::format(
                "macos.startFailedCode",
                &[("code", &result.to_string())],
            ));
        }
    }
    let started = std::time::Instant::now();
    loop {
        // SAFETY: The linked Objective-C bridge accepts no pointers.
        let session = unsafe { ne_status() };
        if session == CONNECTED && call(Action::Status).is_ok() {
            return Ok(None);
        }
        // Session disconnected right after starting: the extension rejected startup; report its reason.
        if session == DISCONNECTED && started.elapsed() >= std::time::Duration::from_secs(1) {
            return Err(last_error().unwrap_or_else(|| crate::l10n::text("macos.startFailed")));
        }
        let deadline = started + std::time::Duration::from_secs(20);
        if std::time::Instant::now() >= deadline {
            return Err(crate::l10n::text("macos.startTimeout"));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

pub fn dns_status() -> Result<bool, String> {
    if available().is_err() {
        return Ok(false);
    }
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    match unsafe { native_dns_status() } {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(crate::l10n::text("macos.dnsLogStatusFailed")),
    }
}

pub fn set_dns_enabled(enabled: bool) -> Result<bool, String> {
    if enabled && unsafe { ne_mode() } == 1 {
        return Err(crate::l10n::text("macos.dnsLogUnsupportedInVpn"));
    }
    if available().is_err() {
        return Err(crate::l10n::text("macos.openFromApplications"));
    }
    if enabled {
        // SAFETY: The linked Objective-C bridge accepts no pointers.
        match unsafe { ne_activate() } {
            0 => {}
            6 => return Err(crate::l10n::text("macos.approvalRequired")),
            7 => return Err(crate::l10n::text("macos.restartRequired")),
            _ => return Err(crate::l10n::text("macos.enableFailed")),
        }
    }
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    match unsafe { dns_set_enabled(if enabled { 1 } else { 0 }) } {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(crate::l10n::text(if enabled {
            "macos.dnsLogEnableFailed"
        } else {
            "macos.dnsLogDisableFailed"
        })),
    }
}

static CONTROL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// UI validation reads only the mode preference without blocking on a system session query.
pub fn validate_config(config: &engine::ProxyConfig) -> Result<(), String> {
    if unsafe { ne_mode() } == 1 {
        config.validate_packet_tunnel()
    } else {
        config.validate()
    }
}

/// Mode is persisted by the host; validates config first, stops the previous session, and rolls back on failure.
pub fn set_capture_mode(mode: &str) -> Result<RuntimeStatus, String> {
    let _control = CONTROL.lock().unwrap();
    available().map_err(crate::l10n::text)?;
    let next = match mode {
        "transparent" => 0,
        "vpn" => 1,
        _ => return Err(crate::l10n::text("common.invalidCaptureMode")),
    };
    let old = unsafe { ne_mode() };
    if next == old {
        return Ok(status());
    }
    if let Some(approval) = ensure_service()? {
        return Ok(approval);
    }
    let previous = call(Action::Status)?.status;
    let was_enabled = previous.enabled || previous.phase == "error";
    let saved = call(Action::Config)?.config;
    if next == 1
        && let Some(config) = &saved
    {
        config.validate_packet_tunnel()?;
    }
    let dns_enabled = dns_status()?;
    if next == 1 {
        unsafe { ne_dns_preference(i32::from(dns_enabled)) };
    }
    shutdown()?;
    let result = (|| {
        if next == 1 && dns_enabled {
            set_dns_enabled(false)?;
        }
        if unsafe { ne_set_mode(next) } != next {
            return Err(crate::l10n::text("macos.modeSwitchFailed"));
        }
        if let Some(approval) = ensure_service()? {
            return Ok(approval);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let current = call(Action::Status)?.status;
            if current.phase == "error" {
                return Err(crate::l10n::render_status_message(&current));
            }
            if current.enabled == was_enabled {
                return Ok(current);
            }
            if std::time::Instant::now() >= deadline {
                return Err(crate::l10n::text("macos.modeRestoreTimeout"));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    })();
    if let Err(error) = result {
        // Only restore the previous mode after the new session is confirmed stopped, preventing dual capture.
        if let Err(stopped) = shutdown() {
            return Err(format!(
                "{error}{}{stopped}",
                crate::l10n::text("common.separator")
            ));
        }
        if unsafe { ne_set_mode(old) } != old {
            return Err(crate::l10n::format(
                "macos.modeRestoreFailed",
                &[("error", &error)],
            ));
        }
        let restored = ensure_service();
        if dns_enabled {
            let _ = set_dns_enabled(true);
        }
        return Err(match restored {
            Err(restore) => crate::l10n::format(
                "macos.sessionRestoreFailed",
                &[("error", &error), ("restore", &restore)],
            ),
            _ => error,
        });
    }
    if next == 0 && unsafe { ne_dns_preference(-1) } == 1 {
        set_dns_enabled(true)?;
        unsafe { ne_dns_preference(0) };
    }
    result
}

/// Starts the background service on demand when enabling; disabling only stops traffic capture while keeping the service running.
pub fn set_enabled(
    enabled: bool,
    config: Option<engine::ProxyConfig>,
    expected_revision: Option<u64>,
    expected_instance: Option<String>,
) -> Result<RuntimeStatus, String> {
    let _control = CONTROL.lock().unwrap();
    if let Err(message) = available() {
        return Ok(unavailable(message));
    }
    if enabled {
        if let Some(status) = ensure_service()? {
            return Ok(status);
        }
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    } else if unsafe { ne_status() } != CONNECTED {
        return Ok(status());
    }
    let status = call(Action::Status)?.status;
    match runtime::toggle_action(
        &status,
        enabled,
        config,
        expected_revision,
        expected_instance,
    )? {
        Some(action) => Ok(call(action)?.status),
        None => Ok(status),
    }
}

pub fn saved_config() -> Result<Option<engine::ProxyConfig>, String> {
    Ok(call(Action::Config)?.config)
}

pub fn apply(
    config: engine::ProxyConfig,
    expected_revision: Option<u64>,
    expected_instance: Option<String>,
) -> Result<RuntimeStatus, String> {
    let _control = CONTROL.lock().unwrap();
    available().map_err(crate::l10n::text)?;
    if let Some(status) = ensure_service()? {
        return Err(crate::l10n::render_status_message(&status));
    }
    let status = call(Action::Status)?.status;
    let action = runtime::apply_action(&status, config, expected_revision, expected_instance)?;
    Ok(call(action)?.status)
}

/// Resumes a paused background service after an interrupted update; called only when the transaction log indicates it was running.
pub fn resume_after_update() -> Result<(), String> {
    let _control = CONTROL.lock().unwrap();
    available().map_err(crate::l10n::text)?;
    match ensure_service()? {
        None => Ok(()),
        Some(status) => Err(crate::l10n::render_status_message(&status)),
    }
}

/// Stops the background service while preserving the proxy toggle state for upgrades.
fn shutdown() -> Result<(), String> {
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    let result = unsafe { ne_stop() };
    if result < 0 && result != -1 {
        return Err(crate::l10n::format(
            "macos.stopFailedCode",
            &[("code", &result.to_string())],
        ));
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    // SAFETY: The linked Objective-C bridge accepts no pointers.
    while matches!(unsafe { ne_status() }, 2..=5) {
        if std::time::Instant::now() >= deadline {
            return Err(crate::l10n::text("macos.stopTimeout"));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Ok(())
}

/// Network extension backend; connection logs are pushed over the extension's XPC service.
pub struct Extension {
    logs: Arc<crate::log_ipc::LogState>,
}

impl Extension {
    pub fn start() -> Arc<Self> {
        Arc::new(Self {
            logs: crate::log_ipc::LogState::start(),
        })
    }
}

impl Backend for Extension {
    fn memory_usage(&self) -> Result<runtime::memory::Snapshot, String> {
        runtime::measurement::decode(call(Action::MemoryUsage)?)
    }

    fn data_usage(&self) -> Result<runtime::DataUsage, String> {
        runtime::measurement::decode(call(Action::DataUsage)?)
    }

    fn set_management_password(&self, password: String) -> Result<(), String> {
        call(Action::SetManagementPassword { password })?;
        Ok(())
    }
    fn rule_usage(&self, request: runtime::rule_usage::Request) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name|name=="ruleUsage") { return Err(crate::l10n::unsupported_capability("ruleUsage")); }
        call(Action::RuleUsage { request })
    }
    fn application_usage(&self, request: runtime::usage::Request) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name|name=="applicationUsage") { return Err(crate::l10n::unsupported_capability("applicationUsage")); }
        call(Action::ApplicationUsage { request })
    }
    fn runtime_events(&self, request: runtime::events::Request) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name|name=="runtimeEvents") { return Err(crate::l10n::unsupported_capability("runtimeEvents")); }
        call(Action::Events { request })
    }
    fn tls_capture(&self, request: serde_json::Value) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name|name=="mitm") { return Err(crate::l10n::unsupported_capability("mitm")); }
        call(Action::TlsCapture { request })
    }
    fn network_diagnostics(&self, request: serde_json::Value) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name|name=="networkDiagnostics") { return Err(crate::l10n::unsupported_capability("networkDiagnostics")); }
        call(Action::NetworkDiagnostics { request })
    }
    fn providers(&self, request: runtime::providers::Request) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name|name=="providers") { return Err(crate::l10n::unsupported_capability("providers")); }
        call(Action::Providers { request })
    }
    fn link_check(&self, request: runtime::link_check::Request) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name|name=="linkChecks") { return Err(crate::l10n::unsupported_capability("linkChecks")); }
        call(Action::LinkCheck { request })
    }
    fn history(&self, request: runtime::history::Request) -> Result<runtime::history::Page, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name| name == "connectionHistory") {
            return Err(crate::l10n::unsupported_capability("history"));
        }
        runtime::measurement::decode(call(Action::History { request })?)
    }
    fn dns_records(&self, request: runtime::dns_records::Request) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name| name == "dnsRecords") { return Err(crate::l10n::unsupported_capability("dnsRecords")); }
        call(Action::DnsRecords { request })
    }
    fn dns_quality(&self, query: runtime::dns_quality::Query) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name| name == "dnsQualityStatistics") {
            return Err(crate::l10n::unsupported_capability("dnsQuality"));
        }
        call(Action::DnsQuality { query })
    }
    fn dns_query(&self, name: String, kind: Option<String>) -> Result<Option<String>, String> {
        Ok(call(Action::Lookup { name, kind })?.answer)
    }
    fn reset_dns_quality(&self) -> Result<(),String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name| name == "dnsQualityReset") {
            return Err(crate::l10n::unsupported_capability("resetDnsQuality"));
        }
        runtime::measurement::decode(call(Action::ResetDnsQuality)?)
    }
    fn reset_quality(&self) -> Result<(), String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name| name == "qualityReset") {
            return Err(crate::l10n::unsupported_capability("resetQuality"));
        }
        runtime::measurement::decode(call(Action::ResetQuality)?)
    }
    fn quality(&self, query: runtime::quality::Query) -> Result<runtime::Response, String> {
        if !call(Action::Status)?.status.capabilities.iter().any(|name| name == "qualityStatistics") {
            return Err(crate::l10n::unsupported_capability("quality"));
        }
        call(Action::Quality { query })
    }
    fn measure(&self, request: runtime::measurement::Request) -> Result<runtime::Response, String> {
        if matches!(
            &request,
            runtime::measurement::Request::StartLatency { .. }
                | runtime::measurement::Request::StartSpeedtest { .. }
        ) {
            if let Some(status) = ensure_service()? {
                return Err(crate::l10n::render_status_message(&status));
            }
        }
        if !call(Action::Status)?
            .status
            .capabilities
            .iter()
            .any(|name| name == "measurements")
        {
            return Err(crate::l10n::unsupported_capability("latencyTest"));
        }
        call(Action::Measure { request })
    }

    fn log_settings(
        &self,
        level: Option<runtime::logging::LogLevel>,
    ) -> Result<runtime::logging::Settings, String> {
        let answer = call(Action::LogSettings { level })?
            .answer
            .ok_or_else(|| crate::l10n::text("runtime.noLogSettings"))?;
        serde_json::from_str(&answer).map_err(|e| e.to_string())
    }
    fn read_runtime_logs(&self) -> Result<String, String> {
        call(Action::ReadLogs)?
            .answer
            .ok_or_else(|| crate::l10n::text("runtime.noRuntimeLogs"))
    }
    fn status(&self) -> Result<RuntimeStatus, String> {
        Ok(status())
    }
    fn saved_config(&self) -> Result<Option<engine::ProxyConfig>, String> {
        saved_config()
    }
    fn set_enabled(
        &self,
        enabled: bool,
        config: Option<engine::ProxyConfig>,
        expected_revision: Option<u64>,
        expected_instance: Option<String>,
    ) -> Result<RuntimeStatus, String> {
        set_enabled(enabled, config, expected_revision, expected_instance)
    }
    fn apply(
        &self,
        config: engine::ProxyConfig,
        expected_revision: Option<u64>,
        expected_instance: Option<String>,
    ) -> Result<RuntimeStatus, String> {
        apply(config, expected_revision, expected_instance)
    }
    fn validate(&self, config: &engine::ProxyConfig) -> Result<(), String> {
        validate_config(config)
    }
    fn set_capture_mode(&self, mode: &str) -> Result<RuntimeStatus, String> {
        set_capture_mode(mode)
    }
    fn dns_status(&self) -> Result<bool, String> {
        dns_status()
    }
    fn set_dns_enabled(&self, enabled: bool) -> Result<bool, String> {
        set_dns_enabled(enabled)
    }
    fn app_icon(&self, path: &str) -> Option<String> {
        get_app_icon_cached(path)
    }
    fn subscribe_logs(&self, channel: tauri::ipc::Channel<ProxyLogEvent>) -> Result<u64, String> {
        self.logs.subscribe(channel)
    }
    fn unsubscribe_logs(&self, id: u64) {
        self.logs.unsubscribe(id);
    }
}

/// Headless control entry point for development and integration testing, aligned with `cage ctl` plus extension-specific `activate`, `config`, and `restore`.
/// Prints JSON to stdout and exits non-zero on error.
pub fn run_ctl(action: crate::ctl::Action) -> i32 {
    use crate::ctl::{self, Connections};
    fn read(path: &Path) -> Result<engine::ProxyConfig, String> {
        let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
        serde_json::from_str(&text).map_err(|error| error.to_string())
    }
    fn print(value: impl Serialize) -> Result<(), String> {
        println!(
            "{}",
            serde_json::to_string(&value).map_err(|e| e.to_string())?
        );
        Ok(())
    }
    let result = match action {
        ctl::Action::Mitm { request } => serde_json::from_str(&request).map_err(|e|e.to_string())
            .and_then(|request|call(Action::TlsCapture { request }))
            .and_then(runtime::measurement::decode::<serde_json::Value>).and_then(print),
        ctl::Action::RuleUsage { request } => serde_json::from_str(&request).map_err(|e|e.to_string())
            .and_then(|request|call(Action::RuleUsage { request }))
            .and_then(runtime::measurement::decode::<serde_json::Value>).and_then(print),
        ctl::Action::ApplicationUsage { request } => serde_json::from_str(&request).map_err(|e|e.to_string())
            .and_then(|request|call(Action::ApplicationUsage { request }))
            .and_then(runtime::measurement::decode::<serde_json::Value>).and_then(print),
        ctl::Action::DnsQuality { query, reset } => {
            if reset { call(Action::ResetDnsQuality) } else {
                serde_json::from_str(&query).map_err(|e| e.to_string()).and_then(|query|call(Action::DnsQuality { query }))
            }.and_then(runtime::measurement::decode::<serde_json::Value>).and_then(print)
        },
        ctl::Action::DnsRecords { request } => serde_json::from_str(&request).map_err(|e| e.to_string())
            .and_then(|request| call(Action::DnsRecords { request }))
            .and_then(runtime::measurement::decode::<serde_json::Value>).and_then(print),
        ctl::Action::History { request } => serde_json::from_str(&request).map_err(|e| e.to_string())
            .and_then(|request| call(Action::History { request }))
            .and_then(runtime::measurement::decode::<runtime::history::Page>).and_then(print),
        // Exit 0 once macOS accepts the request; `state` distinguishes activated, approval-required, and restart-required.
        ctl::Action::Activate => match available() {
            Err(code) => Err(crate::l10n::text(code)),
            // SAFETY: The linked Objective-C bridge accepts no pointers.
            Ok(()) => match unsafe { ne_activate() } {
                0 => print(serde_json::json!({"state": "activated", "message": crate::l10n::text_en("macos.activated")})),
                6 => print(
                    serde_json::json!({"state": "approval-required", "message": crate::l10n::text_en("macos.activateApprovalRequired")}),
                ),
                7 => print(
                    serde_json::json!({"state": "restart-required", "message": crate::l10n::text_en("macos.restartRequired")}),
                ),
                code => Err(crate::l10n::format(
                    "macos.activateFailedCode",
                    &[("code", &code.to_string())],
                )),
            },
        },
        ctl::Action::Status => print(status()),
        ctl::Action::Mode { mode } => match mode {
            Some(mode) => set_capture_mode(&mode).and_then(print),
            None => print(
                serde_json::json!({"mode": if unsafe { ne_mode() } == 1 { "vpn" } else { "transparent" }}),
            ),
        },
        ctl::Action::Config => call(Action::Config)
            .and_then(|response| {
                response
                    .config
                    .ok_or_else(|| crate::l10n::text("common.noSavedConfig"))
            })
            .and_then(print),
        ctl::Action::Start { config } => config
            .as_deref()
            .map(read)
            .transpose()
            .and_then(|config| set_enabled(true, config, None, None))
            .and_then(|status| {
                let enabled = status.enabled;
                print(status)?;
                if enabled {
                    Ok(())
                } else {
                    Err(crate::l10n::text("common.proxyNotEnabled"))
                }
            }),
        ctl::Action::Apply { config } => read(&config)
            .and_then(|config| apply(config, None, None))
            .and_then(print),
        ctl::Action::Validate { config } => read(&config)
            .and_then(|config| call(Action::Validate { config }))
            .and_then(|response| print(response.status)),
        ctl::Action::Stop => set_enabled(false, None, None, None).and_then(print),
        ctl::Action::Shutdown => shutdown().and_then(|()| print(status())),
        // Start the background service and restore the proxy per the saved toggle state after an upgrade.
        ctl::Action::Restore => match available() {
            Err(code) => Err(crate::l10n::text(code)),
            Ok(()) => ensure_service().and_then(|approval| print(approval.unwrap_or_else(status))),
        },
        ctl::Action::Connections(Connections::List) => print(get_connections()),
        ctl::Action::Connections(Connections::Stats) => print(query(Action::Stats).stats),
        ctl::Action::Connections(Connections::Close { id: Some(id), .. }) => {
            close_connection(&id).and_then(|()| print(serde_json::json!({"message": crate::l10n::text_en("macos.connectionClosedNotice")})))
        }
        ctl::Action::Connections(Connections::Close { id: None, .. }) => close_all_connections()
            .and_then(|()| print(serde_json::json!({"message": crate::l10n::text_en("macos.allConnectionsClosedNotice")}))),
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_without_speed_fields_deserializes() {
        let json = r#"{"active":[{"id":"1","transport":"TCP","startTime":1,"duration":0.5,
            "appName":"a","appIdentifier":"b","appPath":"","targetHost":"h","targetPort":443,
            "route":"Proxy","status":"active","statusText":"Connected","uploadBytes":1,"downloadBytes":2}],
            "closed":[],"stats":{"totalProxiedRequests":1,"activeProxiedConnections":1,
            "totalDirectRequests":0,"totalBlockedRequests":0,"totalUploadBytes":1,"totalDownloadBytes":2}}"#;
        let snapshot: ConnectionSnapshot = serde_json::from_str(json).unwrap();
        assert_eq!(snapshot.active.len(), 1);
        assert_eq!(snapshot.stats.upload_speed, 0);
        assert!(!snapshot.active[0].zero_rtt);
        assert!(!snapshot.active[0].connection_reused);
    }

    #[test]
    fn connection_properties_survive_host_round_trip() {
        let item = serde_json::json!({
            "id": "1", "transport": "TCP", "startTime": 1, "duration": 0.5,
            "appName": "a", "appIdentifier": "b", "appPath": "",
            "targetHost": "h", "targetPort": 443, "route": "Proxy",
            "status": "active", "statusText": "Connected",
            "uploadBytes": 1, "downloadBytes": 2,
            "zeroRtt": true, "connectionReused": true,
            "matchedRule": "DOMAIN,example.com,PROXY"
        });
        let mut closed = item.clone();
        closed["status"] = serde_json::json!("closed");
        closed["endTime"] = serde_json::json!(2);
        let input = serde_json::json!({
            "active": [item], "closed": [closed],
            "stats": {"totalProxiedRequests": 1, "activeProxiedConnections": 1,
                "totalDirectRequests": 0, "totalBlockedRequests": 0,
                "totalUploadBytes": 1, "totalDownloadBytes": 2}
        });
        let snapshot: ConnectionSnapshot = serde_json::from_value(input).unwrap();
        let output = serde_json::to_value(snapshot).unwrap();
        for group in ["active", "closed"] {
            assert_eq!(output[group][0]["zeroRtt"], true);
            assert_eq!(output[group][0]["connectionReused"], true);
            assert_eq!(output[group][0]["matchedRule"], "DOMAIN,example.com,PROXY");
        }
    }
}
