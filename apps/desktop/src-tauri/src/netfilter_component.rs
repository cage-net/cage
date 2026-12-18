//! Desktop Tauri commands for scanning, installing, and removing Windows external NetFilter2
//! components (`nfapi.dll` + renamed `cage_nf2.sys`) via a single `.zip` or folder input.

#[cfg(not(windows))]
use serde::Serialize;
use std::sync::Mutex;

#[derive(Default)]
pub struct StageGuard(Mutex<Option<tempfile::TempDir>>);

#[cfg(windows)]
pub type ComponentStatus = maintenance::windows::netfilter::ExternalStatus;

#[cfg(not(windows))]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentStatus {
    pub installed: bool,
    pub service_registered: bool,
    pub service_running: bool,
    pub driver_name: String,
    pub version: Option<String>,
    pub signer_cn: Option<String>,
    pub api_path: Option<String>,
    pub driver_path: Option<String>,
    pub needs_restart: bool,
    pub message: Option<String>,
}

#[cfg(windows)]
pub type ScannedComponent = maintenance::netfilter_scan::ScannedComponent;

#[cfg(not(windows))]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedComponent {
    pub source_kind: String,
    pub api_path: String,
    pub driver_path: String,
    pub api_display: String,
    pub driver_display: String,
    pub version: String,
    pub api_sha256: String,
    pub driver_sha256: String,
    pub signer_cn: Option<String>,
}

#[cfg(windows)]
pub type ActionReply = maintenance::windows::netfilter::WorkerReply;

#[cfg(not(windows))]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionReply {
    pub ok: bool,
    pub status: ComponentStatus,
    pub needs_restart: bool,
    pub error: Option<String>,
}

#[tauri::command]
pub async fn netfilter_component_status() -> ComponentStatus {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(maintenance::windows::netfilter::inspect_status)
            .await
            .unwrap_or_else(|_| ComponentStatus {
                installed: false,
                service_registered: false,
                service_running: false,
                driver_name: maintenance::netfilter_scan::DRIVER_SERVICE_NAME.into(),
                version: None,
                signer_cn: None,
                api_path: None,
                driver_path: None,
                needs_restart: false,
                message: Some(crate::l10n::text("netfilter.statusReadFailed")),
            })
    }
    #[cfg(not(windows))]
    {
        ComponentStatus {
            installed: false,
            service_registered: false,
            service_running: false,
            driver_name: "cage_nf2".into(),
            version: None,
            signer_cn: None,
            api_path: None,
            driver_path: None,
            needs_restart: false,
            message: Some(crate::l10n::text("netfilter.unsupportedOs")),
        }
    }
}

#[tauri::command]
pub async fn pick_netfilter_source(pick_folder: bool) -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || {
            maintenance::windows::netfilter::pick_local_path(pick_folder)
                .map(|opt| opt.map(|p| p.display().to_string()))
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = pick_folder;
        Err(crate::l10n::text("netfilter.importWindowsOnly"))
    }
}

#[tauri::command]
pub async fn scan_netfilter_component(
    path: String,
    stage: tauri::State<'_, StageGuard>,
) -> Result<ScannedComponent, String> {
    #[cfg(windows)]
    {
        let source = std::path::PathBuf::from(path);
        let temp = tempfile::Builder::new()
            .prefix("cage-nf-stage-")
            .tempdir()
            .map_err(|e| crate::l10n::format("netfilter.tempDirFailed", &[("detail", &e.to_string())]))?;
        let staging_path = temp.path().to_path_buf();
        let scanned = tauri::async_runtime::spawn_blocking(move || {
            maintenance::windows::netfilter::scan_local_source(&source, &staging_path)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;

        let mut guard = stage.0.lock().unwrap();
        if scanned.source_kind == maintenance::netfilter_scan::SourceKind::ZipArchive {
            *guard = Some(temp);
        } else {
            *guard = None;
        }
        Ok(scanned)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, stage);
        Err(crate::l10n::text("netfilter.scanWindowsOnly"))
    }
}

#[tauri::command]
pub fn clear_netfilter_stage(stage: tauri::State<'_, StageGuard>) {
    *stage.0.lock().unwrap() = None;
}

#[tauri::command]
pub async fn install_netfilter_component(
    api_path: String,
    driver_path: String,
    api_sha256: String,
    driver_sha256: String,
    stage: tauri::State<'_, StageGuard>,
) -> Result<ActionReply, String> {
    #[cfg(windows)]
    {
        use maintenance::windows::netfilter::{WorkerRequest, invoke_elevated};
        let req = WorkerRequest::Install {
            api_path: std::path::PathBuf::from(api_path),
            driver_path: std::path::PathBuf::from(driver_path),
            expected_api_sha256: api_sha256,
            expected_driver_sha256: driver_sha256,
        };
        let reply = tauri::async_runtime::spawn_blocking(move || {
            invoke_elevated(req).map_err(|e| {
                if e.0 == "elevation-cancelled" {
                    crate::l10n::text("common.elevationCancelled")
                } else {
                    e.to_string()
                }
            })
        })
        .await
        .map_err(|e| e.to_string())??;
        if reply.ok {
            *stage.0.lock().unwrap() = None;
        }
        Ok(reply)
    }
    #[cfg(not(windows))]
    {
        let _ = (api_path, driver_path, api_sha256, driver_sha256, stage);
        Err(crate::l10n::text("netfilter.installWindowsOnly"))
    }
}

#[tauri::command]
pub async fn remove_netfilter_component(
    stage: tauri::State<'_, StageGuard>,
) -> Result<ActionReply, String> {
    #[cfg(windows)]
    {
        use maintenance::windows::netfilter::{WorkerRequest, invoke_elevated};
        *stage.0.lock().unwrap() = None;
        tauri::async_runtime::spawn_blocking(move || {
            invoke_elevated(WorkerRequest::Remove).map_err(|e| {
                if e.0 == "elevation-cancelled" {
                    crate::l10n::text("common.elevationCancelled")
                } else {
                    e.to_string()
                }
            })
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = stage;
        Err(crate::l10n::text("netfilter.removeWindowsOnly"))
    }
}
