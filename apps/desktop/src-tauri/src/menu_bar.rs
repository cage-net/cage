//! macOS menu bar: left-click opens the tray panel, right-click opens the menu; state sampling and toggles live in [`crate::tray::Monitor`].
use crate::tray::{Monitor, View, format_speed, status_label};
use std::ffi::{CString, c_char};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::window::{Effect, EffectState, EffectsBuilder};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

/// Logical dimensions of the tray panel.
const PANEL_SIZE: (f64, f64) = (300.0, 444.0);

#[repr(C)]
struct TrafficPanelStrings {
    window_title: *const c_char,
    loading_status: *const c_char,
    switching_status: *const c_char,
    proxy_label: *const c_char,
    hide_tooltip: *const c_char,
    download_label: *const c_char,
    upload_label: *const c_char,
    connections_label: *const c_char,
}

#[repr(C)]
struct MenuBarStrings {
    loading_status: *const c_char,
    proxy: *const c_char,
    show_main_window: *const c_char,
    show_live_rates: *const c_char,
    show_traffic_panel: *const c_char,
    quit_app: *const c_char,
    switching: *const c_char,
    status_summary_format: *const c_char,
    pairing_title: *const c_char,
    pairing_body_format: *const c_char,
    deny: *const c_char,
    allow: *const c_char,
    toggle_failed_title: *const c_char,
    ok: *const c_char,
    traffic_panel: TrafficPanelStrings,
}

unsafe extern "C" {
    #[link_name = "prefer_overlay_scrollbars"]
    fn native_prefer_overlay_scrollbars();
    fn menu_create(callback: extern "C" fn(i32));
    fn menu_set_strings(strings: *const MenuBarStrings);
    #[link_name = "traffic_panel_style"]
    fn native_traffic_panel_style(requested: i32) -> i32;
    fn menu_update(
        up: *const c_char,
        down: *const c_char,
        connections: *const c_char,
        label: *const c_char,
        message: *const c_char,
        enabled: bool,
        can_toggle: bool,
        busy: bool,
        appearance: i32,
    );
    fn menu_error(message: *const c_char);
    /// Computes the panel top-left origin in points relative to the primary display's top-left corner, based on the status item's screen.
    fn menu_panel_origin(width: f64, height: f64, x: *mut f64, y: *mut f64) -> bool;
}

static APP: OnceLock<tauri::AppHandle> = OnceLock::new();
static MONITOR: OnceLock<Arc<Monitor>> = OnceLock::new();
/// Timestamp when the panel hid on blur; clicking the status item blurs first, so an immediate click is treated as closing it.
static PANEL_HIDDEN_AT: Mutex<Option<Instant>> = Mutex::new(None);

/// Forces overlay scrollbars before AppKit and WebView initialize so external mice or system settings do not show wide persistent scroll tracks.
pub fn prefer_overlay_scrollbars() {
    // SAFETY: Configures in-memory process defaults on startup before AppKit caches scroller style.
    unsafe { native_prefer_overlay_scrollbars() };
}

pub async fn traffic_panel_style(app: &tauri::AppHandle, style: Option<u8>) -> Result<u8, String> {
    let requested = match style {
        Some(style @ 0..=2) => i32::from(style),
        Some(_) => return Err(crate::l10n::text("trafficPanel.invalidStyle")),
        None => -1,
    };
    let (reply, mut result) = tauri::async_runtime::channel(1);
    app.run_on_main_thread(move || {
        // SAFETY: The native panel and its preferences are accessed on the main thread.
        let _ = reply.try_send(unsafe { native_traffic_panel_style(requested) });
    })
    .map_err(|_| crate::l10n::text("trafficPanel.unavailable"))?;
    result
        .recv()
        .await
        .and_then(|style| u8::try_from(style).ok())
        .ok_or_else(|| crate::l10n::text("trafficPanel.unavailable"))
}

/// Records the timestamp when the panel hides on blur.
pub fn panel_hidden() {
    *PANEL_HIDDEN_AT.lock().unwrap() = Some(Instant::now());
}

fn toggle_panel(app: &tauri::AppHandle) {
    let Some(panel) = app.get_webview_window("tray-panel") else {
        return;
    };
    if panel.is_visible().unwrap_or(false) {
        let _ = crate::set_shown(&panel, false);
        return;
    }
    if PANEL_HIDDEN_AT
        .lock()
        .unwrap()
        .is_some_and(|hidden| hidden.elapsed() < Duration::from_millis(300))
    {
        return;
    }
    let (mut x, mut y) = (0.0, 0.0);
    // SAFETY: Called on the AppKit main thread from the status item action.
    if unsafe { menu_panel_origin(PANEL_SIZE.0, PANEL_SIZE.1, &mut x, &mut y) } {
        let _ = panel.set_position(tauri::LogicalPosition::new(x, y));
    }
    let _ = crate::set_shown(&panel, true);
    let _ = panel.set_focus();
}

extern "C" fn action(action: i32) {
    let Some(app) = APP.get() else { return };
    match action {
        1 => crate::show_window(app),
        2 => {
            if let Some(monitor) = MONITOR.get() {
                monitor.toggle();
            }
        }
        3 => app.exit(0),
        5 => toggle_panel(app),
        _ => {}
    }
}

fn push_strings_on_main_thread() {
    let s = crate::l10n::strings();
    let loading_status = CString::new(s.loading_status).unwrap();
    let proxy = CString::new(s.proxy).unwrap();
    let show_main_window = CString::new(s.show_main_window).unwrap();
    let show_live_rates = CString::new(s.show_live_rates).unwrap();
    let show_traffic_panel = CString::new(s.show_traffic_panel).unwrap();
    let quit_app = CString::new(s.quit_app).unwrap();
    let switching = CString::new(s.switching).unwrap();
    let status_summary_format = CString::new(s.status_summary_format).unwrap();
    let pairing_title = CString::new(s.pairing_title).unwrap();
    let pairing_body_format = CString::new(s.pairing_body_format).unwrap();
    let deny = CString::new(s.deny).unwrap();
    let allow = CString::new(s.allow).unwrap();
    let toggle_failed_title = CString::new(s.toggle_failed_title).unwrap();
    let ok = CString::new(s.ok).unwrap();
    let window_title = CString::new(s.traffic_panel_title).unwrap();
    let hide_tooltip = CString::new(s.hide_panel).unwrap();
    let download_label = CString::new(s.download).unwrap();
    let upload_label = CString::new(s.upload).unwrap();
    let connections_label = CString::new(s.proxied_connections).unwrap();

    let payload = MenuBarStrings {
        loading_status: loading_status.as_ptr(),
        proxy: proxy.as_ptr(),
        show_main_window: show_main_window.as_ptr(),
        show_live_rates: show_live_rates.as_ptr(),
        show_traffic_panel: show_traffic_panel.as_ptr(),
        quit_app: quit_app.as_ptr(),
        switching: switching.as_ptr(),
        status_summary_format: status_summary_format.as_ptr(),
        pairing_title: pairing_title.as_ptr(),
        pairing_body_format: pairing_body_format.as_ptr(),
        deny: deny.as_ptr(),
        allow: allow.as_ptr(),
        toggle_failed_title: toggle_failed_title.as_ptr(),
        ok: ok.as_ptr(),
        traffic_panel: TrafficPanelStrings {
            window_title: window_title.as_ptr(),
            loading_status: loading_status.as_ptr(),
            switching_status: switching.as_ptr(),
            proxy_label: proxy.as_ptr(),
            hide_tooltip: hide_tooltip.as_ptr(),
            download_label: download_label.as_ptr(),
            upload_label: upload_label.as_ptr(),
            connections_label: connections_label.as_ptr(),
        },
    };
    // SAFETY: Executes on the AppKit main thread; pointers stay alive until `menu_set_strings` returns.
    unsafe { menu_set_strings(&payload) };
}

pub fn apply_locale(app: &tauri::AppHandle) {
    let _ = app.run_on_main_thread(push_strings_on_main_thread);
}

pub fn start(
    app: &tauri::AppHandle,
    backend: crate::backend::Shared,
) -> tauri::Result<Arc<Monitor>> {
    let _ = APP.set(app.clone());
    // Pre-create and hide the panel so opening it requires no page load; use native popover vibrancy material.
    WebviewWindowBuilder::new(
        app,
        "tray-panel",
        WebviewUrl::App("index.html?view=tray".into()),
    )
    .title("Cage")
    .inner_size(PANEL_SIZE.0, PANEL_SIZE.1)
    .visible(false)
    .decorations(false)
    .resizable(false)
    .skip_taskbar(true)
    .always_on_top(true)
    .transparent(true)
    .effects(
        EffectsBuilder::new()
            .effect(Effect::Popover)
            .state(EffectState::Active)
            .radius(18.0)
            .build(),
    )
    .build()?;
    // SAFETY: Setup executes on the AppKit main thread; callback has process lifetime.
    unsafe { menu_create(action) };
    push_strings_on_main_thread();
    let handle = app.clone();
    let on_error = move |error: String| {
        let app = handle.clone();
        let _ = handle.run_on_main_thread(move || {
            crate::show_window(&app);
            if let Ok(message) = CString::new(error) {
                // SAFETY: The bridge copies this string during the call, on the main thread.
                unsafe { menu_error(message.as_ptr()) };
            }
        });
    };
    let handle = app.clone();
    let render = move |view: &View| {
        let speed = |value: Option<u64>| {
            CString::new(value.map(format_speed).unwrap_or_else(|| "—".into())).unwrap()
        };
        let up = speed(view.upload);
        let down = speed(view.download);
        let connections = CString::new(
            view.active_connections.map_or_else(|| "—".into(), |count| count.to_string()),
        ).unwrap();
        let label = CString::new(
            view.status
                .as_ref()
                .map_or_else(|| crate::l10n::strings().status_unavailable, status_label),
        )
        .unwrap();
        let message = view
            .status
            .as_ref()
            .map(crate::l10n::render_status_message)
            .or_else(|| view.error.clone())
            .unwrap_or_default();
        let message = CString::new(message.replace('\0', "")).unwrap();
        let enabled = view.status.as_ref().is_some_and(|status| status.enabled);
        let can_toggle = view.can_toggle;
        let busy = view.busy;
        let appearance = match view.status.as_ref().map(|status| status.phase.as_str()) {
            None | Some("error" | "unavailable" | "approval_required") => 2,
            _ if enabled => 1,
            _ => 0,
        };
        let _ = handle.run_on_main_thread(move || {
            // SAFETY: Main thread only; strings remain valid throughout the call and are copied.
            unsafe {
                menu_update(
                    up.as_ptr(),
                    down.as_ptr(),
                    connections.as_ptr(),
                    label.as_ptr(),
                    message.as_ptr(),
                    enabled,
                    can_toggle,
                    busy,
                    appearance,
                )
            };
        });
    };
    let monitor = Monitor::start(backend, on_error, render);
    let _ = MONITOR.set(monitor.clone());
    Ok(monitor)
}
