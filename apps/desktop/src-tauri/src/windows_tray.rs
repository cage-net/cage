//! Windows tray icon and panel; state sampling and toggles live in [`crate::tray::Monitor`], and the panel reads cached state only.
use crate::tray::{Appearance, Monitor, appearance, format_speed, status_label};
use std::sync::{Arc, Mutex};
use tauri::{
    Manager, WebviewUrl, WebviewWindowBuilder,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

const TRAY_ICON_PNG: &[u8] = include_bytes!("../icons/tray.png");

/// Last clicked tray icon position; used to anchor the panel when a toggle fails.
static ANCHOR: Mutex<Option<tauri::PhysicalPosition<f64>>> = Mutex::new(None);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskbarTheme {
    Light,
    Dark,
}

/// Reads Windows taskbar light/dark preference (`SystemUsesLightTheme`), defaulting to dark when unavailable.
fn taskbar_theme() -> TaskbarTheme {
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW},
    };
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: `RegGetValueW` writes at most `size` bytes into `value` when `RRF_RT_REG_DWORD` succeeds.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            windows_sys::w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            windows_sys::w!("SystemUsesLightTheme"),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    if status == ERROR_SUCCESS && value != 0 {
        TaskbarTheme::Light
    } else {
        TaskbarTheme::Dark
    }
}

/// Straight-alpha RGBA tint for each tray state, matching macOS menu bar semantics and Windows taskbar contrast.
fn icon_color(appearance: Appearance, theme: TaskbarTheme) -> [u8; 4] {
    match (appearance, theme) {
        (Appearance::Active, TaskbarTheme::Light) => [0x14, 0x17, 0x20, 0xFF],
        (Appearance::Active, TaskbarTheme::Dark) => [0xFF, 0xFF, 0xFF, 0xFF],
        (Appearance::Inactive, TaskbarTheme::Light) => [0x14, 0x17, 0x20, 0x6B],
        (Appearance::Inactive, TaskbarTheme::Dark) => [0xFF, 0xFF, 0xFF, 0x6B],
        (Appearance::Warning, TaskbarTheme::Light) => [0xE6, 0x76, 0x00, 0xFF],
        (Appearance::Warning, TaskbarTheme::Dark) => [0xFF, 0x9F, 0x0A, 0xFF],
    }
}

/// Alpha mask decoded once from `tray.png` so each state and taskbar theme can be tinted dynamically.
struct IconMask {
    width: u32,
    height: u32,
    alpha: Vec<u8>,
}

impl IconMask {
    fn from_png(bytes: &[u8]) -> tauri::Result<Self> {
        let image = tauri::image::Image::from_bytes(bytes)?;
        let alpha = image.rgba().chunks_exact(4).map(|pixel| pixel[3]).collect();
        Ok(Self {
            width: image.width(),
            height: image.height(),
            alpha,
        })
    }

    fn tint(&self, [r, g, b, a]: [u8; 4]) -> tauri::image::Image<'static> {
        let mut rgba = Vec::with_capacity(self.alpha.len() * 4);
        for &mask_alpha in &self.alpha {
            let out_alpha = ((u16::from(mask_alpha) * u16::from(a) + 127) / 255) as u8;
            if out_alpha == 0 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                rgba.extend_from_slice(&[r, g, b, out_alpha]);
            }
        }
        tauri::image::Image::new_owned(rgba, self.width, self.height)
    }
}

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
    let mask = IconMask::from_png(TRAY_ICON_PNG)?;
    let initial_icon = (Appearance::Inactive, taskbar_theme());
    let strings = crate::l10n::strings();
    let label = MenuItem::with_id(app, "tray-status", strings.loading_status, false, None::<&str>)?;
    let toggle_item = MenuItem::with_id(app, "tray-toggle", strings.enable_proxy, false, None::<&str>)?;
    let show = MenuItem::with_id(app, "tray-show", strings.show_main_window, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "tray-quit", strings.quit_app, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&label, &toggle_item, &show, &quit])?;
    let builder = TrayIconBuilder::with_id("cage")
        .icon(mask.tint(icon_color(initial_icon.0, initial_icon.1)))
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
    let last_icon = Mutex::new(Some(initial_icon));
    let render = move |view: &crate::tray::View| {
        let next_icon = (appearance(view), taskbar_theme());
        let mut applied = last_icon.lock().unwrap();
        if *applied != Some(next_icon)
            && tray
                .set_icon(Some(mask.tint(icon_color(next_icon.0, next_icon.1))))
                .is_ok()
        {
            *applied = Some(next_icon);
        }
        drop(applied);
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

#[cfg(test)]
mod tests {
    use super::{IconMask, TRAY_ICON_PNG, TaskbarTheme, icon_color};
    use crate::tray::Appearance;

    #[test]
    fn tints_tray_mask_with_straight_alpha_and_preserves_transparency() {
        let mask = IconMask::from_png(TRAY_ICON_PNG).unwrap();
        assert_eq!((mask.width, mask.height), (32, 32));

        let active_light = mask.tint(icon_color(Appearance::Active, TaskbarTheme::Light));
        let inactive_light = mask.tint(icon_color(Appearance::Inactive, TaskbarTheme::Light));
        let active_dark = mask.tint(icon_color(Appearance::Active, TaskbarTheme::Dark));
        let warning_light = mask.tint(icon_color(Appearance::Warning, TaskbarTheme::Light));

        let solid_idx = mask
            .alpha
            .iter()
            .position(|&a| a == 255)
            .expect("tray mask has opaque pixels");
        let empty_idx = mask
            .alpha
            .iter()
            .position(|&a| a == 0)
            .expect("tray mask has transparent pixels");
        let edge_idx = mask
            .alpha
            .iter()
            .position(|&a| a > 0 && a < 255)
            .expect("tray mask has antialiased edge pixels");

        fn pixel<'a>(img: &'a tauri::image::Image<'_>, idx: usize) -> &'a [u8] {
            let offset = idx * 4;
            &img.rgba()[offset..offset + 4]
        }

        assert_eq!(pixel(&active_light, solid_idx), &[0x14, 0x17, 0x20, 0xFF]);
        assert_eq!(pixel(&inactive_light, solid_idx), &[0x14, 0x17, 0x20, 0x6B]);
        assert_eq!(pixel(&active_dark, solid_idx), &[0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(pixel(&warning_light, solid_idx), &[0xE6, 0x76, 0x00, 0xFF]);
        let edge_alpha = mask.alpha[edge_idx];
        assert_eq!(
            pixel(&active_light, edge_idx),
            &[0x14, 0x17, 0x20, edge_alpha]
        );
        let expected_inactive_edge = ((u16::from(edge_alpha) * 0x6B + 127) / 255) as u8;
        assert_eq!(
            pixel(&inactive_light, edge_idx),
            &[0x14, 0x17, 0x20, expected_inactive_edge]
        );
        for img in [&active_light, &inactive_light, &active_dark, &warning_light] {
            assert_eq!(pixel(img, empty_idx), &[0, 0, 0, 0]);
        }
    }
}
