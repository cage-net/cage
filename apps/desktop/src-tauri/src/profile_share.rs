use profile::share;
use serde_json::Value;

#[tauri::command]
pub async fn decode_profile_share(file: String, current: Value) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let config = share::decode(&file, &current)?;
        serde_json::from_value::<engine::ProxyConfig>(config.clone())
            .map_err(|_| crate::l10n::text("profileShare.unsupportedSettings"))?;
        Ok(config)
    })
    .await
    .map_err(|_| crate::l10n::text("profileShare.openFailed"))?
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::collections::{BTreeSet, VecDeque};
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::io::Read;
    use std::sync::Mutex;
    use tauri::{Emitter, Manager};

    #[derive(Clone, serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Received {
        id: u64,
        content: Result<String, String>,
    }

    #[derive(Default)]
    pub struct Inbox(Mutex<(u64, VecDeque<Received>)>);

    unsafe extern "C" {
        fn share_profile(bytes: *const u8, length: usize) -> i32;
        #[link_name = "browse_profile_shares"]
        fn native_browse_profile_shares(
            callback: unsafe extern "C" fn(*mut c_void, u32, c_int, *const c_char),
            context: *mut c_void,
        ) -> i32;
    }

    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct NearbyProfileShare {
        name: String,
        interface_index: u32,
    }

    unsafe extern "C" fn discovered(
        context: *mut c_void,
        interface_index: u32,
        added: c_int,
        name: *const c_char,
    ) {
        type Shares = BTreeSet<(String, u32)>;
        // SAFETY: The native scan is synchronous and owns neither pointer.
        let shares = unsafe { &mut *context.cast::<Shares>() };
        let Ok(name) = unsafe { CStr::from_ptr(name) }.to_str() else {
            return;
        };
        let key = (name.to_owned(), interface_index);
        if added == 0 {
            shares.remove(&key);
        } else if shares.len() < 128 {
            shares.insert(key);
        }
    }

    #[tauri::command]
    pub async fn browse_profile_shares(
        window: tauri::WebviewWindow,
    ) -> Result<Vec<NearbyProfileShare>, String> {
        if window.label() != "main" {
            return Err(crate::l10n::text("profileShare.discoveryFailed"));
        }
        tauri::async_runtime::spawn_blocking(|| {
            let mut shares = BTreeSet::<(String, u32)>::new();
            // SAFETY: The callback is invoked on this thread before the scan returns.
            let status = unsafe {
                native_browse_profile_shares(discovered, std::ptr::from_mut(&mut shares).cast())
            };
            if status != 0 {
                log::warn!("Profile share discovery failed: {status}");
                return Err(crate::l10n::text("profileShare.discoveryFailed"));
            }
            Ok(shares
                .into_iter()
                .map(|(name, interface_index)| NearbyProfileShare {
                    name,
                    interface_index,
                })
                .collect())
        })
        .await
        .map_err(|_| crate::l10n::text("profileShare.discoveryFailed"))?
    }

    #[tauri::command]
    pub async fn share_profile_airdrop(app: tauri::AppHandle, config: Value) -> Result<(), String> {
        let file = tauri::async_runtime::spawn_blocking(move || share::encode(&config))
            .await
            .map_err(|_| crate::l10n::text("profileShare.createFailed"))??;
        let (sender, mut receiver) = tauri::async_runtime::channel(1);
        app.run_on_main_thread(move || {
            // SAFETY: AppKit runs on this thread and copies the bytes during the call.
            let result = unsafe { share_profile(file.as_ptr(), file.len()) };
            let _ = sender.try_send(result);
        })
        .map_err(|_| crate::l10n::text("profileShare.airdropFailed"))?;
        match receiver.recv().await {
            Some(1) => Ok(()),
            Some(2) => Err(crate::l10n::text("profileShare.airdropBusy")),
            _ => Err(crate::l10n::text("profileShare.airdropFailed")),
        }
    }

    #[tauri::command]
    pub fn pending_profile_share(
        window: tauri::WebviewWindow,
        inbox: tauri::State<'_, Inbox>,
    ) -> Option<Received> {
        if window.label() != "main" {
            return None;
        }
        inbox.0.lock().ok()?.1.front().cloned()
    }

    #[tauri::command]
    pub fn dismiss_profile_share(
        window: tauri::WebviewWindow,
        inbox: tauri::State<'_, Inbox>,
        id: u64,
    ) {
        if window.label() != "main" {
            return;
        }
        if let Ok(mut inbox) = inbox.0.lock()
            && inbox.1.front().is_some_and(|item| item.id == id)
        {
            inbox.1.pop_front();
        }
    }

    fn read(path: &std::path::Path) -> Result<String, String> {
        if !path.is_file() {
            return Err(crate::l10n::text("profileShare.readFailed"));
        }
        let file =
            std::fs::File::open(path).map_err(|_| crate::l10n::text("profileShare.readFailed"))?;
        let mut bytes = Vec::new();
        file.take((share::MAX_FILE_SIZE + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| crate::l10n::text("profileShare.readFailed"))?;
        if bytes.len() > share::MAX_FILE_SIZE {
            return Err(crate::l10n::text("profileShare.tooLarge"));
        }
        String::from_utf8(bytes).map_err(|_| crate::l10n::text("profileShare.readFailed"))
    }

    pub fn opened(app: &tauri::AppHandle, urls: Vec<tauri::Url>) {
        let paths = urls
            .into_iter()
            .filter_map(|url| url.to_file_path().ok())
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case(share::EXTENSION))
            });
        let inbox = app.state::<Inbox>();
        let Ok(mut queue) = inbox.0.lock() else {
            return;
        };
        let mut received = false;
        for path in paths {
            let id = queue.0;
            queue.0 += 1;
            queue.1.push_back(Received {
                id,
                content: read(&path),
            });
            received = true;
        }
        drop(queue);
        if received {
            crate::show_window(app);
            let _ = app.emit_to("main", "profile-share-received", ());
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::*;
