use std::sync::Mutex;
use subscription::app_link::AppLink;
use tauri::{Emitter, Manager};

#[derive(Default)]
pub struct Inbox(Mutex<Option<AppLink>>);

#[tauri::command]
pub fn take_app_link(
    window: tauri::WebviewWindow,
    inbox: tauri::State<'_, Inbox>,
) -> Option<AppLink> {
    if window.label() != "main" {
        return None;
    }
    inbox
        .0
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take()
}

pub fn receive<'a>(app: &tauri::AppHandle, urls: impl IntoIterator<Item = &'a str>) {
    let Some(link) = urls.into_iter().filter_map(AppLink::parse).last() else {
        return;
    };
    let inbox = app.state::<Inbox>();
    *inbox.0.lock().unwrap_or_else(|error| error.into_inner()) = Some(link);
    crate::show_window(app);
    let _ = app.emit_to("main", "app-link-received", ());
}

pub fn setup(app: &tauri::AppHandle) {
    #[cfg(target_os = "linux")]
    {
        use tauri_plugin_deep_link::DeepLinkExt;
        if app.env().appimage.is_some()
            && let Err(error) = app.deep_link().register_all()
        {
            log::warn!("could not register the Cage URI scheme: {error}");
        }
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    receive(app, args.iter().filter_map(|arg| arg.to_str()));
}
