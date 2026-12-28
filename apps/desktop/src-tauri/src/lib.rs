use allocator as _;

#[tauri::command]
async fn providers(state: BackendState<'_>, request: runtime::providers::Request) -> Result<serde_json::Value, String> {
    let update_geo = matches!(request, runtime::providers::Request::UpdateGeo);
    let result = blocking(state, move |backend| runtime::measurement::decode(backend.providers(request)?)).await?;
    if update_geo {
        *IP_LOOKUP.lock().unwrap() = None;
    }
    Ok(result)
}

mod app_links;
mod connections;
mod geo_status;
mod l10n;
mod nearby_devices;
mod profile_share;
mod profiles;
mod provider_login;
mod remote_management;
mod rule_detector;
mod updater;
#[cfg(target_os = "macos")]
mod certificate_trust;

#[tauri::command]
async fn install_tls_certificate(
    state: BackendState<'_>,
    expected_version: u64,
    fingerprint: String,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        blocking(state, move |backend| {
            certificate_trust::install(backend, expected_version, &fingerprint)
        }).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (state, expected_version, fingerprint);
        Err(crate::l10n::text("capability.platformNoCertTrust"))
    }
}

#[tauri::command]
async fn set_management_password(state: BackendState<'_>, password: String) -> Result<(), String> {
    blocking(state, move |backend| backend.set_management_password(password)).await
}

#[tauri::command]
async fn memory_usage(state: BackendState<'_>) -> Result<runtime::memory::Snapshot, String> {
    blocking(state, |backend| backend.memory_usage()).await
}

#[tauri::command]
async fn data_usage(state: BackendState<'_>) -> Result<runtime::DataUsage, String> {
    blocking(state, |backend| backend.data_usage()).await
}

#[tauri::command]
async fn rule_usage(state: BackendState<'_>, request: runtime::rule_usage::Request) -> Result<serde_json::Value, String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.rule_usage(request)?)).await
}

#[tauri::command]
async fn application_usage(state: BackendState<'_>, request: runtime::usage::Request) -> Result<serde_json::Value, String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.application_usage(request)?)).await
}

#[tauri::command]
async fn runtime_events(state: BackendState<'_>, request: runtime::events::Request) -> Result<serde_json::Value, String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.runtime_events(request)?)).await
}

#[tauri::command]
async fn tls_capture(state: BackendState<'_>, request: serde_json::Value) -> Result<serde_json::Value, String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.tls_capture(request)?)).await
}

#[tauri::command]
async fn network_diagnostics(state: BackendState<'_>, request: serde_json::Value) -> Result<serde_json::Value, String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.network_diagnostics(request)?)).await
}

#[tauri::command]
async fn link_check(state: BackendState<'_>, request: runtime::link_check::Request) -> Result<serde_json::Value, String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.link_check(request)?)).await
}

#[derive(serde::Serialize)]
struct DnsQueryReply {
    answer: Option<String>,
}

#[tauri::command]
async fn dns_query(
    state: BackendState<'_>,
    name: String,
    kind: Option<String>,
) -> Result<DnsQueryReply, String> {
    let answer = blocking(state, move |backend| backend.dns_query(name, kind)).await?;
    Ok(DnsQueryReply { answer })
}

#[tauri::command]
async fn dns_quality(state: BackendState<'_>, query: runtime::dns_quality::Query) -> Result<serde_json::Value,String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.dns_quality(query)?)).await
}
#[tauri::command]
async fn dns_records(state: BackendState<'_>, request: runtime::dns_records::Request) -> Result<serde_json::Value, String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.dns_records(request)?)).await
}
#[tauri::command]
async fn reset_dns_quality(state: BackendState<'_>) -> Result<(),String> {
    blocking(state, move |backend| backend.reset_dns_quality()).await
}

#[tauri::command]
async fn connection_history(state: BackendState<'_>, request: runtime::history::Request) -> Result<runtime::history::Page, String> {
    blocking(state, move |backend| backend.history(request)).await
}

#[tauri::command]
async fn proxy_quality(state: BackendState<'_>, query: runtime::quality::Query) -> Result<serde_json::Value, String> {
    blocking(state, move |backend| runtime::measurement::decode(backend.quality(query)?)).await
}

#[tauri::command]
async fn reset_proxy_quality(state: BackendState<'_>) -> Result<(), String> {
    blocking(state, move |backend| backend.reset_quality()).await
}

#[tauri::command]
async fn detect_proxy_latency(
    state: BackendState<'_>,
    config: engine::ProxyConfig,
    on_result: tauri::ipc::Channel<engine::latency::LatencyResult>,
) -> Result<Vec<engine::latency::LatencyResult>, String> {
    blocking(state, move |backend| {
        use runtime::measurement::{LatencySnapshot, Request, decode};
        let mut snapshot: LatencySnapshot =
            decode(backend.measure(Request::StartLatency { config })?)?;
        let mut reported = 0;
        while snapshot.running {
            std::thread::sleep(std::time::Duration::from_millis(100));
            snapshot = decode(backend.measure(Request::LatencyStatus { id: snapshot.id })?)?;
            // In-progress results only append; the final complete list is delivered via the return value.
            if snapshot.running {
                for result in snapshot.results.iter().flatten().skip(reported) {
                    let _ = on_result.send(result.clone());
                    reported += 1;
                }
            }
        }
        if let Some(error) = snapshot.error {
            return Err(error);
        }
        snapshot.results.ok_or_else(|| crate::l10n::text("runtime.noLinkCheckResults"))
    })
    .await
}

#[tauri::command]
async fn start_proxy_speedtest(
    state: BackendState<'_>,
    config: engine::ProxyConfig,
    name: String,
) -> Result<engine::speedtest::Snapshot, String> {
    blocking(state, move |backend| {
        runtime::measurement::decode(
            backend.measure(runtime::measurement::Request::StartSpeedtest { config, name })?,
        )
    })
    .await
}

#[tauri::command]
async fn proxy_speedtest_status(
    state: BackendState<'_>,
    id: String,
) -> Result<engine::speedtest::Snapshot, String> {
    blocking(state, move |backend| {
        runtime::measurement::decode(
            backend.measure(runtime::measurement::Request::SpeedtestStatus { id })?,
        )
    })
    .await
}

#[tauri::command]
async fn stop_proxy_speedtest(state: BackendState<'_>, id: String) -> Result<(), String> {
    blocking(state, move |backend| {
        runtime::measurement::decode(
            backend.measure(runtime::measurement::Request::CancelSpeedtest { id })?,
        )
    })
    .await
}
mod backend;
mod bridge;
mod capture_backend;
mod capture_platform;
mod capture_runtime;
mod capture_settings;
#[cfg(target_os = "macos")]
mod ctl;
#[cfg(target_os = "macos")]
mod log_ipc;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod menu_bar;
// Commands are platform-agnostic; platforms without a menu bar or tray do not start sampling.
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
mod tray;
#[cfg(target_os = "windows")]
mod tray_geometry;
#[cfg(windows)]
mod windows_icon;
#[cfg(target_os = "windows")]
mod windows_tray;
#[cfg(target_os = "windows")]
mod windows_vpn;
mod netfilter_component;
use backend::{Backend, ProxyLogEvent};
use runtime::RuntimeStatus;
use std::sync::Arc;
use tauri::Manager;

type BackendState<'a> = tauri::State<'a, backend::Shared>;

fn hydrate_providers(backend: &dyn backend::Backend, config: &mut engine::ProxyConfig) -> Result<(), String> {
    if config.providers.is_empty() { return Ok(()); }
    let snapshots: Vec<runtime::providers::Snapshot> = runtime::measurement::decode(backend.providers(runtime::providers::Request::Read)?)?;
    for snapshot in snapshots {
        if snapshot.last_updated_at.is_some() && config.providers.iter().any(|p| p.id == snapshot.id && p.url == snapshot.url) {
            config.provider_resources.insert(snapshot.id, snapshot.resources);
        }
    }
    Ok(())
}

/// Backend calls may block on subprocesses or system extensions, so run them on the blocking thread pool.
async fn blocking<T: Send + 'static>(
    state: BackendState<'_>,
    call: impl FnOnce(&dyn Backend) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let backend = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || call(&*backend))
        .await
        .map_err(|error| error.to_string())?
}

fn monitor(app: &tauri::AppHandle) -> Option<Arc<tray::Monitor>> {
    app.try_state::<Arc<tray::Monitor>>()
        .map(|state| state.inner().clone())
}

#[tauri::command]
async fn proxy_status(state: BackendState<'_>) -> Result<RuntimeStatus, String> {
    blocking(state, |backend| backend.status()).await
}

#[tauri::command]
async fn saved_config(state: BackendState<'_>) -> Result<Option<engine::ProxyConfig>, String> {
    blocking(state, |backend| backend.saved_config()).await
}

#[tauri::command]
async fn set_proxy_enabled(
    app: tauri::AppHandle,
    state: BackendState<'_>,
    enabled: bool,
    config: Option<engine::ProxyConfig>,
    expected_revision: Option<u64>,
    expected_instance: Option<String>,
) -> Result<RuntimeStatus, String> {
    let result = blocking(state, move |backend| {
        backend.set_enabled(enabled, config, expected_revision, expected_instance)
    })
    .await;
    if let Some(monitor) = monitor(&app) {
        monitor.refresh();
    }
    result
}

#[tauri::command]
async fn reload_config(
    state: BackendState<'_>,
    config: engine::ProxyConfig,
    expected_revision: Option<u64>,
    expected_instance: Option<String>,
) -> Result<RuntimeStatus, String> {
    blocking(state, move |backend| {
        backend.apply(config, expected_revision, expected_instance)
    })
    .await
}

#[tauri::command]
async fn capture_settings(
    state: tauri::State<'_, Arc<capture_backend::CaptureBackend>>,
    config: engine::ProxyConfig,
) -> Result<capture_backend::CaptureStatus, String> {
    state.capture_status(&config)
}

#[tauri::command]
async fn set_capture_settings(
    state: tauri::State<'_, Arc<capture_backend::CaptureBackend>>,
    settings: capture_settings::Settings,
    config: engine::ProxyConfig,
) -> Result<RuntimeStatus, String> {
    let backend = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || backend.set_capture_settings(settings, config))
        .await
        .map_err(|error| error.to_string())?
}

/// Validates proxy and rule configuration without network access.
#[tauri::command]
fn validate_config(state: BackendState<'_>, config: engine::ProxyConfig) -> Result<(), String> {
    state.validate(&config)
}

#[tauri::command]
fn edit_outbound(request: engine::outbound_edit::Edit) -> Result<engine::outbound_edit::ResultDocument, String> {
    engine::outbound_edit::edit(request, None)
}

#[tauri::command]
fn parse_proxy_uris(text: String) -> Vec<engine::UriImportItem> {
    engine::parse_proxy_uris(&text)
}

#[tauri::command]
fn share_proxy_uri(proxy: engine::ProxyNode) -> engine::ShareUri {
    engine::share_proxy_uri(&proxy)
}

#[tauri::command]
fn subscribe_logs(
    state: BackendState<'_>,
    on_event: tauri::ipc::Channel<ProxyLogEvent>,
) -> Result<u64, String> {
    state.subscribe_logs(on_event)
}

#[tauri::command]
async fn runtime_log_settings(
    state: BackendState<'_>,
    level: Option<runtime::logging::LogLevel>,
) -> Result<runtime::logging::Settings, String> {
    blocking(state, move |backend| backend.log_settings(level)).await
}

#[tauri::command]
async fn read_runtime_logs(state: BackendState<'_>) -> Result<String, String> {
    blocking(state, |backend| backend.read_runtime_logs()).await
}

#[tauri::command]
fn unsubscribe_logs(state: BackendState<'_>, id: u64) {
    state.unsubscribe_logs(id);
}

#[tauri::command]
async fn dns_status(state: BackendState<'_>) -> Result<bool, String> {
    blocking(state, |backend| backend.dns_status()).await
}

#[tauri::command]
async fn set_dns_enabled(state: BackendState<'_>, enabled: bool) -> Result<bool, String> {
    blocking(state, move |backend| backend.set_dns_enabled(enabled)).await
}

#[tauri::command]
async fn get_app_icon(state: BackendState<'_>, path: String) -> Result<Option<String>, String> {
    blocking(state, move |backend| Ok(backend.app_icon(&path))).await
}

#[tauri::command]
fn config_warnings(config: engine::ProxyConfig) -> Vec<String> {
    config.bypass_warnings()
}

/// Coalesces sampling with the menu bar, tray, and log push; see [`connections::sample`].
#[tauri::command]
async fn get_connections() -> Result<session::ConnectionSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| connections::sample().0)
        .await
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn get_connection_rates(id: String, instance_id: String) -> Result<Option<Vec<session::RateSample>>, String> {
    tauri::async_runtime::spawn_blocking(move || connections::rates(instance_id, id))
        .await
        .map_err(|error| error.to_string())?
}

/// Menu bar toggles reuse the configuration currently being edited in the main window.
#[tauri::command]
fn set_menu_config(config: engine::ProxyConfig, app: tauri::AppHandle) {
    if let Some(monitor) = monitor(&app) {
        monitor.set_config(config);
    }
}

#[tauri::command]
fn tray_view(app: tauri::AppHandle) -> Result<tray::View, String> {
    monitor(&app)
        .map(|monitor| monitor.view())
        .ok_or_else(|| crate::l10n::text("capability.platformNoTrayPanel"))
}

#[tauri::command]
fn tray_toggle(app: tauri::AppHandle) {
    if let Some(monitor) = monitor(&app) {
        monitor.toggle();
    }
}

#[tauri::command]
async fn traffic_panel_style(app: tauri::AppHandle, style: Option<u8>) -> Result<u8, String> {
    #[cfg(target_os = "macos")]
    {
        menu_bar::traffic_panel_style(&app, style).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, style);
        Err(crate::l10n::text("capability.platformNoTrafficPanel"))
    }
}

#[tauri::command]
fn set_locale(app: tauri::AppHandle, preference: String, locale: Option<String>) {
    l10n::set_preference(&app, &preference, locale.as_deref());
    #[cfg(target_os = "macos")]
    menu_bar::apply_locale(&app);
    if let Some(monitor) = monitor(&app) {
        monitor.refresh();
    }
}

#[tauri::command]
fn tray_show_main(app: tauri::AppHandle) {
    show_window(&app);
}

#[tauri::command]
fn tray_quit(app: tauri::AppHandle) {
    app.exit(0);
}

/// Shows the main window and hides the tray panel; on macOS, participates in the Dock and app switcher while open and returns to menu-bar-only mode when closed.
pub(crate) fn show_window(app: &tauri::AppHandle) {
    if let Some(panel) = app.get_webview_window("tray-panel") {
        let _ = set_shown(&panel, false);
    }
    if let Some(window) = app.get_webview_window("main") {
        #[cfg(target_os = "macos")]
        let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
        let _ = window.unminimize();
        let _ = set_shown(&window, true);
        let _ = window.set_focus();
    }
}

/// Shows or hides a window. WebView2 visibility is host-driven and does not follow window hide/minimize,
/// so Windows must toggle the webview explicitly for the page to enter the hidden state and pause polling; WebKit tracks window visibility automatically.
pub(crate) fn set_shown(window: &tauri::WebviewWindow, shown: bool) -> tauri::Result<()> {
    if shown {
        window.show()?;
        #[cfg(target_os = "windows")]
        window.as_ref().show()?;
        Ok(())
    } else {
        #[cfg(target_os = "windows")]
        window.as_ref().hide()?;
        window.hide()
    }
}

#[tauri::command]
async fn close_connection(id: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || connections::close(&id))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn close_all_connections() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(connections::close_all)
        .await
        .map_err(|error| error.to_string())?
}

/// Local network services for interface selection; `available` indicates the interface is currently up.
#[derive(serde::Serialize)]
struct NetworkService {
    name: String,
    device: String,
    available: bool,
}

#[tauri::command]
async fn list_network_services() -> Vec<NetworkService> {
    tauri::async_runtime::spawn_blocking(|| {
        outbound::interfaces::network_services()
            .into_iter()
            .map(|service| NetworkService {
                available: outbound::interface_index(&service.device).is_some(),
                name: service.name,
                device: service.device,
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

/// All categories in the current GEOSITE database for rule selection.
#[tauri::command]
async fn list_geosite_categories() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(|| geo::site_categories_with(&geo_status::files()))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
}

#[derive(serde::Serialize)]
struct IpInfo {
    lan: bool,
    country: Option<String>,
    asn: Option<u32>,
    organization: Option<String>,
    network: Option<String>,
}

/// GeoIP region and ASN lookup; databases are loaded lazily on first query.
static IP_LOOKUP: std::sync::Mutex<Option<geo::IpLookup>> = std::sync::Mutex::new(None);

#[tauri::command]
async fn ip_info(ip: std::net::IpAddr) -> Result<IpInfo, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut lookup = IP_LOOKUP.lock().unwrap();
        if lookup.is_none() {
            *lookup = Some(geo::IpLookup::from_files(&geo_status::files()));
        }
        let info = lookup.as_ref().unwrap().lookup(ip);
        Ok(IpInfo {
            lan: info.lan,
            country: info.country,
            asn: info.asn,
            organization: info.organization,
            network: info.network,
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn import_geo_data(request: tauri::ipc::Request<'_>) -> Result<Option<String>, String> {
    let name = request.headers().get("x-cage-geo-file")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| crate::l10n::text("common.invalidFileName"))?
        .to_owned();
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else {
        return Err(crate::l10n::text("common.geoReadFailed"));
    };
    if bytes.len() > geo::MAX_IMPORT_BYTES {
        return Err(crate::l10n::text("common.geoTooLarge"));
    }
    let bytes = bytes.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _path = geo::import_data(&name, bytes.as_slice())?;
        *IP_LOOKUP.lock().unwrap() = None;
        #[cfg(target_os = "macos")]
        if let Err(error) = macos::import_geo(&_path) {
            return Ok(Some(error));
        }
        Ok(None)
    })
    .await
    .map_err(|error| error.to_string())?
}

/// Headless CLI control entry point (`desktop ctl ...`); `args` starts at `ctl`.
///
/// System extension activation callbacks run on the main queue, so work executes on a background thread while the main thread runs the dispatch loop.
#[cfg(target_os = "macos")]
pub fn ctl(args: impl IntoIterator<Item = std::ffi::OsString>) -> ! {
    let ctl = <ctl::Ctl as clap::Parser>::parse_from(args);
    unsafe extern "C" {
        fn dispatch_main() -> !;
    }
    std::thread::spawn(move || std::process::exit(macos::run_ctl(ctl.action)));
    // SAFETY: This function never returns; the worker thread above terminates the process.
    unsafe { dispatch_main() }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "macos")]
    menu_bar::prefer_overlay_scrollbars();

    let builder = tauri::Builder::default().invoke_handler(tauri::generate_handler![
        app_links::take_app_link,
        provider_login::provider_sign_in,
        provider_login::cancel_provider_sign_in,
        updater::update_status,
        updater::update_preferences,
        updater::set_update_preferences,
        updater::open_update_release_url,
        updater::check_update,
        updater::download_update,
        updater::apply_update,
        proxy_status,
        memory_usage,
        data_usage,
        proxy_quality,
        runtime_events,
        application_usage,
        rule_usage,
        providers,
        link_check,
        network_diagnostics,
        tls_capture,
        install_tls_certificate,
        dns_quality,
        dns_query,
        reset_dns_quality,
        dns_records,
        reset_proxy_quality,
        connection_history,
        capture_settings,
        set_capture_settings,
        netfilter_component::netfilter_component_status,
        netfilter_component::pick_netfilter_source,
        netfilter_component::scan_netfilter_component,
        netfilter_component::clear_netfilter_stage,
        netfilter_component::install_netfilter_component,
        netfilter_component::remove_netfilter_component,
        subscribe_logs,
        unsubscribe_logs,
        runtime_log_settings,
        read_runtime_logs,
        set_management_password,
        remote_management::remote_list,
        remote_management::remote_connect,
        remote_management::remote_request,
        remote_management::remote_forget,
        remote_management::remote_open,
        dns_status,
        set_dns_enabled,
        set_proxy_enabled,
        reload_config,
        saved_config,
        validate_config,
        profiles::profile_command,
        profiles::profile_sync,
        profiles::profile_credentials,
        nearby_devices::nearby_devices,
        profile_share::decode_profile_share,
        #[cfg(target_os = "macos")]
        profile_share::browse_profile_shares,
        #[cfg(target_os = "macos")]
        profile_share::share_profile_airdrop,
        #[cfg(target_os = "macos")]
        profile_share::pending_profile_share,
        #[cfg(target_os = "macos")]
        profile_share::dismiss_profile_share,
        edit_outbound,
        parse_proxy_uris,
        share_proxy_uri,
        rule_detector::detect_rules,
        rule_detector::detect_dns,
        rule_detector::validate_dns_rule,
        detect_proxy_latency,
        start_proxy_speedtest,
        proxy_speedtest_status,
        stop_proxy_speedtest,
        config_warnings,
        get_app_icon,
        list_network_services,
        list_geosite_categories,
        geo_status::geo_data_status,
        ip_info,
        import_geo_data,
        get_connections,
        get_connection_rates,
        set_menu_config,
        tray_view,
        tray_toggle,
        traffic_panel_style,
        set_locale,
        tray_show_main,
        tray_quit,
        close_connection,
        close_all_connections
    ]);

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _| {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if args.iter().any(|arg| arg == "--maintenance-exit") {
            app.exit(0);
            return;
        }
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if args.iter().any(|arg| arg == "--maintenance-cancelled") {
            updater::handoff_cancelled(app);
            return;
        }
        show_window(app);
        app_links::receive(app, args.iter().skip(1).map(String::as_str));
    }));
    #[cfg(target_os = "linux")]
    let builder = builder.plugin(tauri_plugin_deep_link::init());

    #[allow(unused_mut)]
    let mut context = tauri::generate_context!();
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    for window in &mut context.config_mut().app.windows {
        window.visible = false;
        #[cfg(target_os = "windows")]
        {
            window.decorations = false;
        }
    }

    #[cfg(target_os = "macos")]
    let builder = builder.manage(profile_share::Inbox::default());

    builder
        .manage(app_links::Inbox::default())
        .manage(provider_login::PendingLogin::default())
        .manage(updater::State::default())
        .manage(netfilter_component::StageGuard::default())
        .manage(remote_management::CredentialWrites::default())
        .setup(|app| {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            if std::env::args()
                .any(|arg| arg == "--maintenance-exit" || arg == "--maintenance-cancelled")
            {
                app.handle().exit(0);
                return Ok(());
            }
            #[cfg(target_os = "macos")]
            updater::recover_interrupted();
            #[cfg(windows)]
            updater::cleanup_startup_cache();
            l10n::init(app.handle());
            geo::set_data_directory(app.path().app_data_dir()?.join("geo"));
            app.manage(nearby_devices::Discovery::start());
            #[cfg(target_os = "macos")]
            let backend: backend::Shared = macos::Extension::start();
            #[cfg(not(target_os = "macos"))]
            let backend: backend::Shared =
                bridge::Bridge::new(app).map_err(std::io::Error::other)?;
            let capture = capture_backend::CaptureBackend::new(backend, &app.path().app_data_dir()?)
                .map_err(std::io::Error::other)?;
            let backend: backend::Shared = capture.clone();
            app.manage(capture);
            app.manage(backend.clone());
            #[cfg(target_os = "windows")]
            app.manage(windows_tray::start(app.handle(), backend)?);
            #[cfg(target_os = "macos")]
            {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                app.manage(menu_bar::start(app.handle(), backend)?);
                macos::watch_local_pairing();
            }
            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            app_links::setup(app.handle());
            Ok(())
        })
        .on_window_event(|window, event| {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            if let tauri::WindowEvent::CloseRequested { api, .. } = event
                && !window.label().starts_with("remote-")
            {
                api.prevent_close();
                let hidden = match window.get_webview_window(window.label()) {
                    Some(webview) => set_shown(&webview, false),
                    None => window.hide(),
                };
                #[cfg(target_os = "macos")]
                if window.label() == "main" && hidden.is_ok() {
                    let _ = window
                        .app_handle()
                        .set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
                #[cfg(target_os = "windows")]
                let _ = hidden;
            }
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            if window.label() == "tray-panel"
                && matches!(event, tauri::WindowEvent::Focused(false))
                && let Some(panel) = window.get_webview_window("tray-panel")
            {
                let _ = set_shown(&panel, false);
                #[cfg(target_os = "macos")]
                menu_bar::panel_hidden();
            }
            // Minimizing reports a zero window size; toggle webview visibility accordingly.
            #[cfg(target_os = "windows")]
            if let tauri::WindowEvent::Resized(size) = event
                && window.label() == "main"
                && let Some(webview) = window.get_webview_window("main")
            {
                let _ = if size.width > 0 && size.height > 0 {
                    webview.as_ref().show()
                } else {
                    webview.as_ref().hide()
                };
            }
            #[cfg(target_os = "windows")]
            if matches!(event, tauri::WindowEvent::ThemeChanged(_))
                && window.label() == "main"
                && let Some(monitor) = monitor(window.app_handle())
            {
                monitor.refresh();
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let _ = (window, event);
        })
        .build(context)
        .expect("error while building tauri application")
        .run(|app, event| match event {
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Opened { urls } => {
                app_links::receive(app, urls.iter().map(tauri::Url::as_str));
                profile_share::opened(app, urls);
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => show_window(app),
            tauri::RunEvent::Exit => {
                if let Some(discovery) = app.try_state::<nearby_devices::Discovery>() {
                    discovery.stop();
                }
                if let Some(backend) = app.try_state::<backend::Shared>() {
                    backend.shutdown();
                }
                if let Some(monitor) = monitor(app) {
                    monitor.stop();
                }
            }
            _ => {}
        });
}
