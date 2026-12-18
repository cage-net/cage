//! Windows tray icon and panel; state sampling and toggles live in [`crate::tray::Monitor`], and the panel reads cached state only.
use crate::tray::{Monitor, format_speed, status_label};
use std::sync::{Arc, Mutex};
use tauri::{
    Manager, WebviewUrl, WebviewWindowBuilder,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

/// Last clicked tray icon position; used to anchor the panel when a toggle fails.
static ANCHOR: Mutex<Option<tauri::PhysicalPosition<f64>>> = Mutex::new(None);

fn show_panel(app: &tauri::AppHandle, position: tauri::PhysicalPosition<f64>) {
    let Some(panel) = app.get_webview_window("tray-panel") else {
        return;
    };
    if let Ok(Some(monitor)) = panel.monitor_from_point(position.x, position.y) {
        let scale = monitor.scale_factor();
        let area = monitor.work_area();
        let width = 300.0 * scale;
        let height = 444.0 * scale;
        let left = area.position.x as f64;
        let top = area.position.y as f64;
        // Use the clicked monitor's scale factor and work area to support bottom, top, and side taskbars.
        let (x, y) = crate::tray_geometry::panel_position(
            (position.x, position.y),
            (left, top, area.size.width as f64, area.size.height as f64),
            (width, height),
            8.0 * scale,
        );
        let _ = panel.set_size(tauri::PhysicalSize::new(width as u32, height as u32));
        let _ = panel.set_position(tauri::PhysicalPosition::new(x, y));
    }
    let _ = crate::set_shown(&panel, true);
    let _ = panel.set_focus();
}

pub fn start(
    app: &tauri::AppHandle,
    backend: crate::backend::Shared,
) -> tauri::Result<Arc<Monitor>> {
    WebviewWindowBuilder::new(
        app,
        "tray-panel",
        WebviewUrl::App("index.html?view=tray".into()),
    )
    .title("Cage")
    .inner_size(300.0, 444.0)
    .visible(false)
    .decorations(false)
    .transparent(true)
    .shadow(false)
    .resizable(false)
    .skip_taskbar(true)
    .always_on_top(true)
    .build()?
    // The window starts hidden while WebView2 defaults to visible; hide the webview too so it does not poll before being opened.
    .as_ref()
    .hide()?;
    let strings = crate::l10n::strings();
    let label = MenuItem::with_id(app, "tray-status", strings.loading_status, false, None::<&str>)?;
    let toggle_item = MenuItem::with_id(app, "tray-toggle", strings.enable_proxy, false, None::<&str>)?;
    let show = MenuItem::with_id(app, "tray-show", strings.show_main_window, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "tray-quit", strings.quit_app, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&label, &toggle_item, &show, &quit])?;
    let builder = TrayIconBuilder::with_id("cage")
        .icon(tauri::image::Image::from_bytes(include_bytes!(
            "../icons/tray.png"
        ))?)
        .tooltip("Cage")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "tray-toggle" => app.state::<Arc<Monitor>>().toggle(),
            "tray-show" => crate::show_window(app),
            "tray-quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { position, .. } = &event {
                *ANCHOR.lock().unwrap() = Some(*position);
            }
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                position,
                ..
            } = event
            {
                show_panel(tray.app_handle(), position);
            }
        });
    let tray = builder.build(app)?;
    // The panel reads the error message from the view; this callback only shows the panel.
    let handle = app.clone();
    let on_error = move |_: String| {
        let anchor = *ANCHOR.lock().unwrap();
        let app = handle.clone();
        let _ = handle.run_on_main_thread(move || match anchor {
            Some(anchor) => show_panel(&app, anchor),
            None => crate::show_window(&app),
        });
    };
    let render = move |view: &crate::tray::View| {
        let strings = crate::l10n::strings();
        let text = view
            .status
            .as_ref()
            .map_or(strings.status_unavailable, status_label);
        let _ = label.set_text(text);
        let _ = toggle_item.set_text(if view.status.as_ref().is_some_and(|s| s.enabled) {
            strings.disable_proxy
        } else {
            strings.enable_proxy
        });
        let _ = show.set_text(strings.show_main_window);
        let _ = quit.set_text(strings.quit_app);
        let _ = toggle_item.set_enabled(view.can_toggle);
        let speed = |value: Option<u64>| value.map(format_speed).unwrap_or_else(|| "—".into());
        let _ = tray.set_tooltip(Some(format!(
            "Cage · {text}\n{} {}\n{} {}",
            strings.upload,
            speed(view.upload),
            strings.download,
            speed(view.download)
        )));
    };
    Ok(Monitor::start(backend, on_error, render))
}
