//! Self-managed Windows external NetFilter2 component (`cage_nf2` isolated driver service).
//!
//! Stores user-supplied `nfapi.dll` and renamed `cage_nf2.sys` under ACL-protected
//! `%ProgramData%\Cage\drivers\` so Cage never reuses, overwrites, or collides with
//! another application's `netfilter2` service, and persists cleanly across Cage updates.

use super::*;
use crate::{
    Result, inspect_directory,
    netfilter_scan::{
        API_FILENAME, DRIVER_FILENAME, DRIVER_SERVICE_NAME, ScannedComponent, scan_source,
        verify_pair_files,
    },
    reject,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, FreeLibrary},
    Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
    System::LibraryLoader::{GetProcAddress, LoadLibraryExW},
};

const METADATA_FILENAME: &str = "netfilter-component.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComponentRecord {
    driver_name: String,
    version: String,
    api_sha256: String,
    driver_sha256: String,
    signer_cn: Option<String>,
    imported_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalStatus {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "camelCase")]
pub enum WorkerRequest {
    Install {
        api_path: PathBuf,
        driver_path: PathBuf,
        expected_api_sha256: String,
        expected_driver_sha256: String,
    },
    Remove,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerReply {
    pub ok: bool,
    pub status: ExternalStatus,
    pub needs_restart: bool,
    pub error: Option<String>,
}

pub fn managed_dir() -> Result<PathBuf> {
    let program_data = std::env::var_os("ProgramData")
        .ok_or_else(|| reject("ProgramData environment variable is unavailable"))?;
    let dir = PathBuf::from(program_data).join("Cage").join("drivers");
    if !dir.as_os_str().is_ascii() {
        return Err(reject("NetFilter managed directory path must be ASCII"));
    }
    Ok(dir)
}

fn verify_driver_authenticode(path: &Path) -> Result<Option<String>> {
    match inspect_authenticode(path, &[]) {
        AuthenticodeState::TrustedPublisher(signer) => Ok(signer.subject_cn),
        AuthenticodeState::ConfirmedUnsigned => Err(reject(
            "driver file does not have a valid Authenticode signature",
        )),
        AuthenticodeState::Failed(reason) => Err(reject(reason)),
    }
}

/// Scan a local folder or `.zip` archive (unprivileged) for a matched x64 C-API `nfapi.dll`
/// and validly signed `netfilter2.sys` pair.
pub fn scan_local_source(source: &Path, staging_dir: &Path) -> Result<ScannedComponent> {
    scan_source(source, staging_dir, verify_driver_authenticode)
}

/// Native Win32 `IFileOpenDialog` picker for either a `.zip` archive or a folder.
pub fn pick_local_path(pick_folder: bool) -> Result<Option<PathBuf>> {
    use ::windows::{
        Win32::{
            Foundation::ERROR_CANCELLED,
            System::Com::*,
            UI::Shell::{Common::COMDLG_FILTERSPEC, *},
        },
        core::w,
    };
    let initialized = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let should_uninit = initialized.is_ok();
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }
    let _guard = ComGuard(should_uninit);

    let dialog: IFileOpenDialog =
        unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| reject(e.to_string()))?;
    unsafe {
        let mut options = dialog.GetOptions().map_err(|e| reject(e.to_string()))?;
        options |= FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_FILEMUSTEXIST;
        if pick_folder {
            options |= FOS_PICKFOLDERS;
            dialog
                .SetTitle(w!("Select folder containing NetFilter2 components"))
                .map_err(|e| reject(e.to_string()))?;
        } else {
            let filters = [COMDLG_FILTERSPEC {
                pszName: w!("ZIP Archive (*.zip)"),
                pszSpec: w!("*.zip"),
            }];
            dialog
                .SetFileTypes(&filters)
                .map_err(|e| reject(e.to_string()))?;
            dialog
                .SetTitle(w!("Select ZIP archive containing NetFilter2 components"))
                .map_err(|e| reject(e.to_string()))?;
        }
        dialog
            .SetOptions(options)
            .map_err(|e| reject(e.to_string()))?;
        match dialog.Show(None) {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_CANCELLED.to_hresult() => return Ok(None),
            Err(err) => return Err(reject(err.to_string())),
        }
        let item = dialog.GetResult().map_err(|e| reject(e.to_string()))?;
        let display = item
            .GetDisplayName(SIGDN_FILESYSPATH)
            .map_err(|e| reject(e.to_string()))?;
        let text = display.to_string().map_err(|e| reject(e.to_string()))?;
        CoTaskMemFree(Some(display.0.cast()));
        Ok(Some(PathBuf::from(text)))
    }
}

fn query_cage_driver_service() -> Result<Option<(PathBuf, bool)>> {
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let handle = unsafe {
        OpenServiceW(
            manager.0,
            wide(DRIVER_SERVICE_NAME).as_ptr(),
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
        )
    };
    if handle.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(None);
        }
        return Err(error.into());
    }
    let handle = ServiceHandle(handle);
    let mut needed = 0;
    unsafe {
        QueryServiceConfigW(handle.0, null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 1024 * 1024 {
        return Err(reject("failed to read driver service configuration"));
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    if unsafe { QueryServiceConfigW(handle.0, config, needed, &mut needed) } == 0 {
        return Err(last_error());
    }
    let raw_path = unsafe { read_wide((*config).lpBinaryPathName) };
    let path = super::deployment::resolve_driver_path_checked(&raw_path)?;
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    let running = unsafe { QueryServiceStatus(handle.0, &mut status) } != 0
        && status.dwCurrentState == SERVICE_RUNNING;
    Ok(Some((path, running)))
}

/// Inspect the current self-managed `cage_nf2` external component state (safe when unprivileged).
pub fn inspect_status() -> ExternalStatus {
    let mut out = ExternalStatus {
        installed: false,
        service_registered: false,
        service_running: false,
        driver_name: DRIVER_SERVICE_NAME.into(),
        version: None,
        signer_cn: None,
        api_path: None,
        driver_path: None,
        needs_restart: false,
        message: None,
    };
    let Ok(dir) = managed_dir() else {
        out.message = Some("unable to locate protected component directory".into());
        return out;
    };
    out.needs_restart = super::cleanup::removal_requires_restart(&dir).unwrap_or(false);

    let api_file = dir.join(API_FILENAME);
    let drv_file = dir.join(DRIVER_FILENAME);
    if api_file.is_file() {
        out.api_path = Some(api_file.display().to_string());
    }
    if drv_file.is_file() {
        out.driver_path = Some(drv_file.display().to_string());
    }

    if let Ok(Some((svc_path, running))) = query_cage_driver_service() {
        out.service_registered = true;
        out.service_running = running;
        if out.driver_path.is_none() {
            out.driver_path = Some(svc_path.display().to_string());
        }
    }

    let record: Option<ComponentRecord> = fs::read(dir.join(METADATA_FILENAME))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());

    if api_file.is_file() && drv_file.is_file() {
        match verify_pair_files(&api_file, &drv_file) {
            Ok((ver, api_sha, drv_sha)) => {
                out.version = Some(ver.to_string());
                if let Some(rec) = record
                    && rec.api_sha256 == api_sha
                    && rec.driver_sha256 == drv_sha
                {
                    out.signer_cn = rec.signer_cn;
                } else if let Ok(signer) = verify_driver_authenticode(&drv_file) {
                    out.signer_cn = signer;
                }
                if out.service_registered {
                    out.installed = true;
                } else {
                    out.message = Some(
                        "component files exist but driver service is not registered; re-import"
                            .into(),
                    );
                }
            }
            Err(err) => {
                out.message = Some(format!("deployed component verification failed: {err}"));
            }
        }
    } else if out.service_registered {
        out.message =
            Some("driver service exists but managed files are missing; re-import or remove".into());
    } else {
        out.message = Some("external NetFilter2 components have not been imported".into());
    }
    out
}

fn call_driver_reg_api(api_dll: &Path, directory: &Path, remove: bool) -> Result<()> {
    let module = unsafe {
        LoadLibraryExW(
            super::security::path_wide(api_dll).as_ptr(),
            null_mut(),
            0x1100,
        )
    };
    if module.is_null() {
        return Err(last_error());
    }
    struct Module(windows_sys::Win32::Foundation::HMODULE);
    impl Drop for Module {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
    let module = Module(module);
    let name = if remove {
        c"nf_unRegisterDriver"
    } else {
        c"nf_registerDriverEx"
    };
    let function = unsafe { GetProcAddress(module.0, name.as_ptr().cast()) }
        .ok_or_else(|| reject("nfapi.dll is missing driver registration export"))?;
    if !directory.as_os_str().is_ascii() {
        return Err(reject("NetFilter driver directory path must be ASCII"));
    }
    let drv_name = CString::new(DRIVER_SERVICE_NAME).unwrap();
    let dir_c = CString::new(directory.to_string_lossy().as_bytes())
        .map_err(|_| reject("invalid driver directory path"))?;
    let code = if remove {
        let func: unsafe extern "C" fn(*const i8) -> i32 = unsafe { std::mem::transmute(function) };
        unsafe { func(drv_name.as_ptr()) }
    } else {
        let func: unsafe extern "C" fn(*const i8, *const i8) -> i32 =
            unsafe { std::mem::transmute(function) };
        unsafe { func(drv_name.as_ptr(), dir_c.as_ptr()) }
    };
    if code != 0 {
        return Err(reject(format!(
            "NetFilter driver service operation failed (error code {code})"
        )));
    }
    Ok(())
}

fn stop_and_delete_cage_driver_service(delete_service: bool) -> Result<()> {
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let access = SERVICE_STOP | SERVICE_QUERY_STATUS | if delete_service { 0x0001_0000 } else { 0 };
    let service = unsafe { OpenServiceW(manager.0, wide(DRIVER_SERVICE_NAME).as_ptr(), access) };
    if service.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(());
        }
        return Err(error.into());
    }
    let service = ServiceHandle(service);
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
            return Err(reject(format!(
                "restart-required: cannot stop {DRIVER_SERVICE_NAME} driver service: {error}"
            )));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
            return Err(last_error());
        }
        if status.dwCurrentState == SERVICE_STOPPED {
            break;
        }
        if Instant::now() >= deadline {
            return Err(reject("restart-required: kernel driver stop timed out"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if delete_service && unsafe { DeleteService(service.0) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(1072) {
            return Err(error.into());
        }
    }
    Ok(())
}

fn start_cage_driver_service() -> Result<()> {
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let service = unsafe {
        OpenServiceW(
            manager.0,
            wide(DRIVER_SERVICE_NAME).as_ptr(),
            SERVICE_START | SERVICE_QUERY_STATUS,
        )
    };
    if service.is_null() {
        return Err(last_error());
    }
    let service = ServiceHandle(service);
    if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Err(error.into());
        }
    }
    wait(&service, SERVICE_RUNNING, Duration::from_secs(20))
}

fn remove_or_schedule_reboot(path: &Path) -> Result<bool> {
    inspect_directory(path)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) if matches!(err.raw_os_error(), Some(5 | 32)) => {
            if unsafe {
                MoveFileExW(
                    super::security::path_wide(path).as_ptr(),
                    null(),
                    MOVEFILE_DELAY_UNTIL_REBOOT,
                )
            } == 0
            {
                return Err(last_error());
            }
            Ok(true)
        }
        Err(err) => Err(err.into()),
    }
}

/// Elevated install/replace of user-supplied NetFilter2 files into `%ProgramData%\Cage\drivers\`
/// as isolated `cage_nf2.sys` + `nfapi.dll`, with TOCTOU hash verification, Authenticode check,
/// `DT_WFP` + empty-rules smoke probe, and automatic rollback on failure.
pub fn install_external(
    api_src: &Path,
    driver_src: &Path,
    expected_api_sha256: &str,
    expected_driver_sha256: &str,
) -> Result<ExternalStatus> {
    if !is_elevated()? {
        return Err(reject(
            "administrator privileges are required to install the kernel driver",
        ));
    }
    inspect_directory(api_src)?;
    inspect_directory(driver_src)?;

    let dir = managed_dir()?;
    let state_root = dir
        .parent()
        .ok_or_else(|| reject("invalid managed directory"))?
        .to_path_buf();
    secure_directory(&state_root, false)?;
    secure_directory(&dir, true)?;

    // Reject if a foreign service already claimed our reserved driver name outside our managed dir.
    let final_api = dir.join(API_FILENAME);
    let final_drv = dir.join(DRIVER_FILENAME);
    if let Some((existing_path, _)) = query_cage_driver_service()?
        && !existing_path.starts_with(&dir)
    {
        return Err(reject(format!(
            "driver service {DRIVER_SERVICE_NAME} already points to another directory: {}",
            existing_path.display()
        )));
    }

    // Pause Cage service during driver mutation so the driver is not held open.
    let cage_service_was_running = service_snapshot()?.is_some_and(|s| s.running);
    if cage_service_was_running {
        stop_service_for_maintenance()?;
    }

    // Back up existing managed files if replacing an older version.
    let backup_dir = state_root
        .join("maintenance")
        .join(format!("netfilter-backup-{}", uuid::Uuid::new_v4()));
    let had_previous = final_api.is_file() && final_drv.is_file();
    if had_previous {
        secure_directory(&backup_dir, false)?;
        let _ = fs::copy(&final_api, backup_dir.join(API_FILENAME));
        let _ = fs::copy(&final_drv, backup_dir.join(DRIVER_FILENAME));
        let _ = fs::copy(
            dir.join(METADATA_FILENAME),
            backup_dir.join(METADATA_FILENAME),
        );
    }

    let install_result = (|| -> Result<()> {
        let staged_api = dir.join(format!(".{API_FILENAME}.staging"));
        let staged_drv = dir.join(format!(".{DRIVER_FILENAME}.staging"));
        let _ = fs::remove_file(&staged_api);
        let _ = fs::remove_file(&staged_drv);

        fs::copy(api_src, &staged_api)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&staged_api)?
            .sync_all()?;
        fs::copy(driver_src, &staged_drv)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&staged_drv)?
            .sync_all()?;

        // Post-copy TOCTOU verification inside the ACL-protected directory.
        let (version, actual_api_sha, actual_drv_sha) =
            verify_pair_files(&staged_api, &staged_drv)?;
        if !actual_api_sha.eq_ignore_ascii_case(expected_api_sha256)
            || !actual_drv_sha.eq_ignore_ascii_case(expected_driver_sha256)
        {
            let _ = fs::remove_file(&staged_api);
            let _ = fs::remove_file(&staged_drv);
            return Err(reject(
                "component files changed during authorization; installation aborted",
            ));
        }
        let signer_cn = verify_driver_authenticode(&staged_drv)?;

        // Stop existing cage_nf2 driver before replacing files.
        let service_existed = query_cage_driver_service()?.is_some();
        if service_existed {
            stop_and_delete_cage_driver_service(false)?;
        }

        crate::transaction::replace(&staged_api, &final_api)?;
        crate::transaction::replace(&staged_drv, &final_drv)?;

        if service_existed {
            start_cage_driver_service()?;
        } else {
            call_driver_reg_api(&final_api, &dir, false)?;
        }

        // Smoke probe: attach -> verify DT_WFP -> set_rules_ex(&[]) -> detach.
        let drv_c = CString::new(DRIVER_SERVICE_NAME).unwrap();
        netfilter2::Api::probe(&final_api, &drv_c)
            .map_err(|e| reject(format!("driver load self-check failed: {e}")))?;

        let imported_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let record = ComponentRecord {
            driver_name: DRIVER_SERVICE_NAME.into(),
            version: version.to_string(),
            api_sha256: actual_api_sha,
            driver_sha256: actual_drv_sha,
            signer_cn,
            imported_at,
        };
        crate::transaction::write_json(&dir.join(METADATA_FILENAME), &record)?;
        Ok(())
    })();

    if let Err(err) = install_result {
        // Best-effort rollback to previous working state or clean removal.
        let _ = stop_and_delete_cage_driver_service(!had_previous);
        if had_previous {
            let _ = fs::copy(backup_dir.join(API_FILENAME), &final_api);
            let _ = fs::copy(backup_dir.join(DRIVER_FILENAME), &final_drv);
            let _ = fs::copy(
                backup_dir.join(METADATA_FILENAME),
                dir.join(METADATA_FILENAME),
            );
            let _ = start_cage_driver_service();
        } else {
            let _ = fs::remove_file(&final_api);
            let _ = fs::remove_file(&final_drv);
            let _ = fs::remove_file(dir.join(METADATA_FILENAME));
        }
        let _ = fs::remove_dir_all(&backup_dir);
        if cage_service_was_running {
            let _ = start_service();
        }
        return Err(err);
    }

    let _ = fs::remove_dir_all(&backup_dir);
    if cage_service_was_running {
        let _ = start_service();
    }
    Ok(inspect_status())
}

/// Elevated removal of Cage's isolated `cage_nf2` driver and managed files.
/// Never touches any third-party `netfilter2` service.
pub fn remove_external(restart_cage_service: bool) -> Result<bool> {
    if !is_elevated()? {
        return Err(reject(
            "administrator privileges are required to remove the kernel driver",
        ));
    }
    let dir = managed_dir()?;
    let final_api = dir.join(API_FILENAME);
    let cage_service_was_running = service_snapshot()?.is_some_and(|s| s.running);
    if cage_service_was_running {
        let _ = stop_service_for_maintenance();
    }

    let mut needs_restart = false;
    if let Ok(Some((existing_path, _))) = query_cage_driver_service()
        && existing_path.starts_with(&dir)
        && (!final_api.is_file() || call_driver_reg_api(&final_api, &dir, true).is_err())
        && let Err(err) = stop_and_delete_cage_driver_service(true)
    {
        if err.0.starts_with("restart-required") {
            needs_restart = true;
        } else {
            return Err(err);
        }
    }

    if dir.is_dir() {
        for name in [API_FILENAME, DRIVER_FILENAME, METADATA_FILENAME] {
            let file = dir.join(name);
            if file.exists() {
                needs_restart |= remove_or_schedule_reboot(&file)?;
            }
        }
        let _ = fs::remove_dir(&dir);
    }

    if restart_cage_service && cage_service_was_running {
        let _ = start_service();
    }
    Ok(needs_restart)
}

/// Execute a privileged NetFilter component operation, triggering UAC via the same executable
/// (`--netfilter-worker`) when currently unprivileged.
pub fn invoke_elevated(request: WorkerRequest) -> Result<WorkerReply> {
    if is_elevated()? {
        return Ok(execute_worker_request(request));
    }
    let sid = current_user_sid()?;
    let name = format!(r"\\.\pipe\cage-maintenance-{}", uuid::Uuid::new_v4());
    let mut pipe = channel::create(&name, &sid)?;
    let worker = channel::elevate_with_flag(
        &std::env::current_exe()?,
        "--netfilter-worker",
        &name,
        std::process::id(),
    )?;
    pipe.accept(&worker)?;
    pipe.send(&request)?;
    let reply: WorkerReply = pipe.receive(Duration::from_secs(120), Some(&worker))?;
    Ok(reply)
}

fn execute_worker_request(request: WorkerRequest) -> WorkerReply {
    match request {
        WorkerRequest::Install {
            api_path,
            driver_path,
            expected_api_sha256,
            expected_driver_sha256,
        } => match install_external(
            &api_path,
            &driver_path,
            &expected_api_sha256,
            &expected_driver_sha256,
        ) {
            Ok(status) => WorkerReply {
                ok: true,
                needs_restart: status.needs_restart,
                status,
                error: None,
            },
            Err(err) => WorkerReply {
                ok: false,
                needs_restart: err.0.starts_with("restart-required"),
                status: inspect_status(),
                error: Some(err.0),
            },
        },
        WorkerRequest::Remove => match remove_external(true) {
            Ok(needs_restart) => WorkerReply {
                ok: true,
                status: inspect_status(),
                needs_restart,
                error: None,
            },
            Err(err) => WorkerReply {
                ok: false,
                needs_restart: err.0.starts_with("restart-required"),
                status: inspect_status(),
                error: Some(err.0),
            },
        },
    }
}

/// Entry point for elevated `<exe> --netfilter-worker <pipe> <host_pid>` worker processes.
pub fn run_worker(args: &[String]) -> i32 {
    if args.len() != 4 || !is_elevated().unwrap_or(false) {
        return 2;
    }
    let Ok(pid) = args[3].parse::<u32>() else {
        return 2;
    };
    let Ok(mut pipe) = channel::connect(&args[2], pid) else {
        return 2;
    };
    let reply = match pipe.receive::<WorkerRequest>(Duration::from_secs(30), None) {
        Ok(req) => execute_worker_request(req),
        Err(err) => WorkerReply {
            ok: false,
            status: inspect_status(),
            needs_restart: false,
            error: Some(err.0),
        },
    };
    let exit_code = if reply.ok { 0 } else { 1 };
    let _ = pipe.send(&reply);
    exit_code
}
