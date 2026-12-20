use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};
use tauri::{Emitter, Manager};

pub(crate) fn parse_explicit_locale(raw: &str) -> Option<&'static str> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized == "en" || normalized.starts_with("en-") || normalized.starts_with("en_") {
        Some("en")
    } else if normalized == "zh" || normalized.starts_with("zh-") || normalized.starts_with("zh_") {
        Some("zh-CN")
    } else {
        None
    }
}

fn desktop_locale_preference(app: &tauri::AppHandle) -> Option<String> {
    let path = app
        .path()
        .config_dir()
        .ok()?
        .join("rs.cage.desktop")
        .join("locale");
    let raw = std::fs::read_to_string(path).ok()?;
    parse_explicit_locale(&raw).map(str::to_owned)
}

#[cfg(windows)]
fn embedded_payload() -> Option<&'static maintenance::overlay::PayloadArchive> {
    static CACHE: std::sync::OnceLock<Option<maintenance::overlay::PayloadArchive>> =
        std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let executable = std::env::current_exe().ok()?;
            let archive = maintenance::overlay::open(&executable).ok()??;
            (archive.manifest().version == env!("CARGO_PKG_VERSION")).then_some(archive)
        })
        .as_ref()
}

#[cfg(not(windows))]
fn embedded_payload() -> Option<&'static maintenance::overlay::PayloadArchive> {
    None
}

#[cfg(windows)]
pub fn webview_bootstrapper() -> Option<Vec<u8>> {
    embedded_payload()?
        .read_file("installer/MicrosoftEdgeWebview2Setup.exe")
        .ok()
        .flatten()
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Context {
    preview: bool,
    available: bool,
    version: String,
    current_version: Option<String>,
    directory: String,
    mode: String,
    auto_start: bool,
    apply_immediately: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    unavailable_code: String,
    unavailable_message: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub phase: String,
    pub progress: u8,
    pub can_cancel: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub message: String,
}

impl Progress {
    pub(crate) fn with_code(
        phase: &str,
        progress: u8,
        can_cancel: bool,
        code: &str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            phase: phase.into(),
            progress,
            can_cancel,
            code: Some(code.into()),
            version: None,
            message: message.into(),
        }
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn with_version(
        phase: &str,
        progress: u8,
        code: &str,
        version: &str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            phase: phase.into(),
            progress,
            can_cancel: false,
            code: Some(code.into()),
            version: Some(version.into()),
            message: message.into(),
        }
    }
    pub(crate) fn running(progress: u8, can_cancel: bool, code: &str, message: &str) -> Self {
        Self::with_code("running", progress, can_cancel, code, message)
    }
    pub(crate) fn error(code: &str, message: impl Into<String>) -> Self {
        Self::with_code("error", 0, false, code, message)
    }
}

pub struct State {
    running: Arc<AtomicBool>,
    cancel: Arc<AtomicU8>,
    progress: Arc<Mutex<Option<Progress>>>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(AtomicU8::new(0)),
            progress: Arc::new(Mutex::new(None)),
        }
    }
}

fn default_root() -> PathBuf {
    if let Ok(executable) = std::env::current_exe()
        && executable.file_name().is_some_and(|s| s == "Cage.exe")
        && let Some(parent) = executable.parent()
        && parent.join("versions").is_dir()
    {
        return parent.to_owned();
    }
    #[cfg(windows)]
    if let Ok(Some(path)) = maintenance::windows::installation_location() {
        return path;
    }
    PathBuf::from(std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into()))
        .join("Cage")
}

#[tauri::command]
pub fn maintenance_context(app: tauri::AppHandle) -> Context {
    let locale = desktop_locale_preference(&app);
    #[cfg(target_os = "macos")]
    if let Some(request) = crate::macos::request() {
        let release = request.release();
        return Context {
            preview: false,
            available: release.is_ok(),
            version: release.as_ref().map_or_else(
                |_| env!("CARGO_PKG_VERSION").into(),
                |(release, _)| release.version.clone(),
            ),
            current_version: release.as_ref().ok().map(|(_, current)| current.clone()),
            directory: request.app.to_string_lossy().into(),
            mode: "update".into(),
            auto_start: false,
            apply_immediately: std::env::args().any(|a| a == "--apply"),
            locale,
            unavailable_code: "invalid_update_file".into(),
            unavailable_message: "Invalid update files. Download the update again in Cage.".into(),
        };
    }
    let root = default_root();
    let record = root.join("installation.json");
    let current = std::fs::read(record)
        .ok()
        .filter(|v| v.len() < 1024 * 1024)
        .and_then(|b| serde_json::from_slice::<maintenance::Installation>(&b).ok());
    Context {
        preview: std::env::args().any(|a| a == "--preview"),
        available: cfg!(windows) && embedded_payload().is_some(),
        version: env!("CARGO_PKG_VERSION").into(),
        current_version: current.as_ref().map(|r| r.manifest.version.clone()),
        directory: root.to_string_lossy().into(),
        mode: if std::env::args().any(|a| a == "--uninstall") {
            "uninstall"
        } else if current.is_some() || std::env::args().any(|a| a == "--update") {
            "update"
        } else {
            "install"
        }
        .into(),
        auto_start: {
            #[cfg(windows)]
            {
                maintenance::windows::login_start_enabled(&root).unwrap_or(false)
            }
            #[cfg(not(windows))]
            {
                false
            }
        },
        apply_immediately: std::env::args().any(|a| a == "--apply"),
        locale,
        unavailable_code: "missing_payload".into(),
        unavailable_message: "This installer does not include application files. Download the full installer again.".into(),
    }
}

#[tauri::command]
pub fn maintenance_progress(state: tauri::State<'_, State>) -> Option<Progress> {
    state.progress.lock().unwrap().clone()
}

#[tauri::command]
pub fn maintenance_cancel(state: tauri::State<'_, State>) -> Result<(), String> {
    if !state
        .progress
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|p| p.can_cancel)
    {
        return Err("finishing".into());
    }
    state
        .cancel
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| "finishing".to_string())?;
    Ok(())
}

#[tauri::command]
pub fn maintenance_start(
    app: tauri::AppHandle,
    state: tauri::State<'_, State>,
    directory: String,
    shortcut: bool,
    auto_start: bool,
) -> Result<(), String> {
    // macOS updates use the downloaded application archive instead of an embedded payload.
    if !cfg!(target_os = "macos") && embedded_payload().is_none() {
        return Err("missing_payload".into());
    }
    if state.running.swap(true, Ordering::AcqRel) {
        return Err("already_running".into());
    }
    state.cancel.store(0, Ordering::Release);
    let running = state.running.clone();
    let cancel = state.cancel.clone();
    let progress = state.progress.clone();
    let emit = move |event: Progress| {
        *progress.lock().unwrap() = Some(event.clone());
        let _ = app.emit("maintenance-progress", &event);
    };
    std::thread::spawn(move || {
        #[cfg(windows)]
        let result = {
            emit(Progress::running(
                1,
                true,
                "prompt_elevation",
                "Approve the system prompt to continue.",
            ));
            host(
                PathBuf::from(directory),
                shortcut,
                auto_start,
                &cancel,
                &emit,
            )
        };
        #[cfg(target_os = "macos")]
        let result = {
            let _ = (directory, shortcut, auto_start);
            emit(Progress::running(
                1,
                true,
                "preparing_update",
                "Preparing update…",
            ));
            crate::macos::request()
                .ok_or_else(|| maintenance::Error("update request missing".into()))
                .and_then(|request| crate::macos::host(&request, &cancel, &emit))
        };
        #[cfg(not(any(windows, target_os = "macos")))]
        let result: maintenance::Result<()> = {
            let _ = (directory, shortcut, auto_start, cancel);
            Err(maintenance::Error("unsupported platform".into()))
        };
        if let Err(error) = result {
            // Diagnostics contain maintenance errors only, never configuration contents.
            eprintln!("maintenance failed: {error}");
            save_failure_report(&error);
            emit(if cfg!(target_os = "macos") {
                Progress::error(
                    "macos_update_failed",
                    "Update could not be completed. Try again in Cage.",
                )
            } else if error.0.contains("configuration preflight failed:") {
                Progress::error(
                    "configuration_preflight_failed",
                    "The new version could not validate your saved configuration. The current service was left unchanged.",
                )
            } else {
                Progress::error(
                    "windows_failed",
                    "Operation could not be completed. Run the installer again to recover or retry.",
                )
            });
        }
        #[cfg(target_os = "macos")]
        crate::macos::remove_own_copy();
        running.store(false, Ordering::Release);
    });
    Ok(())
}

pub(crate) fn save_failure_report(error: &maintenance::Error) {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("Cage-install-{}.log", uuid::Uuid::new_v4()));
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
    {
        let _ = writeln!(
            file,
            "Cage installer {}\ntime: {:?}\nerror: {error}",
            env!("CARGO_PKG_VERSION"),
            std::time::SystemTime::now()
        );
        let _ = file.sync_all();
    }
}

#[cfg(windows)]
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    root: PathBuf,
    control_sid: String,
    removing: bool,
}

#[cfg(windows)]
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Message {
    Progress(Progress),
    Prepared,
    Done { needs_restart: bool, removed: bool },
    Cancelled,
    Failed { message: String },
}

#[cfg(windows)]
fn host(
    root: PathBuf,
    shortcut: bool,
    auto_start: bool,
    cancel: &AtomicU8,
    emit: &impl Fn(Progress),
) -> maintenance::Result<()> {
    use maintenance::windows::{channel, current_user_sid};
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::Duration;
    maintenance::inspect_directory(&root)?;
    let sid = current_user_sid()?;
    struct Handoff {
        root: PathBuf,
        closed: bool,
        complete: bool,
    }
    impl Drop for Handoff {
        fn drop(&mut self) {
            if self.closed && !self.complete && self.root.join("installation.json").is_file() {
                let _ = std::process::Command::new(self.root.join("Cage.exe")).spawn();
            }
        }
    }
    let mut handoff = Handoff {
        root: root.clone(),
        closed: false,
        complete: false,
    };
    // Keep the authenticated Setup path immutable through the second (UAC) launch.
    let _image_lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(std::env::current_exe()?)?;
    let name = format!(r"\\.\pipe\cage-maintenance-{}", uuid::Uuid::new_v4());
    let mut pipe = channel::create(&name, &sid)?;
    let worker = match channel::elevate(&std::env::current_exe()?, &name, std::process::id()) {
        Ok(worker) => worker,
        Err(error) if error.0 == "elevation-cancelled" => {
            let _ = maintenance::windows::notify_update_cancelled(&root);
            emit(Progress::with_code(
                "ready",
                0,
                false,
                "cancelled",
                "Operation cancelled. You can start again anytime.",
            ));
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    pipe.accept(&worker)
        .map_err(|error| maintenance::Error(format!("worker connection: {error}")))?;
    pipe.send(&Request {
        root: root.clone(),
        control_sid: sid.clone(),
        removing: std::env::args().any(|a| a == "--uninstall"),
    })?;
    loop {
        match pipe
            .receive::<Message>(Duration::from_secs(180), Some(&worker))
            .map_err(|error| maintenance::Error(format!("receive worker result: {error}")))?
        {
            Message::Progress(progress) => emit(progress),
            Message::Prepared => {
                if cancel.load(Ordering::Acquire) == 0 {
                    emit(Progress::running(
                        35,
                        true,
                        "closing_current_keep_service",
                        "Closing the current version. The network service will keep running.",
                    ));
                    handoff.closed = maintenance::windows::shutdown_desktop(&root)
                        .map_err(|error| maintenance::Error(format!("close desktop: {error}")))?;
                }
                let action = if cancel
                    .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    "apply"
                } else {
                    "cancel"
                };
                if action == "apply" {
                    emit(Progress::running(
                        40,
                        false,
                        "applying_changes",
                        "Updating Cage. Keep this window open.",
                    ));
                }
                pipe.send(&action)?;
            }
            Message::Done {
                needs_restart,
                removed,
            } => {
                handoff.complete = true;
                if removed {
                    if let Err(error) = maintenance::windows::remove_user_shell(&root, &sid) {
                        save_failure_report(&maintenance::Error(format!(
                            "remove user shortcuts: {error}"
                        )));
                    }
                    emit(if needs_restart {
                        Progress::with_code(
                            "restart-required",
                            95,
                            false,
                            "uninstall_restart_required",
                            "Uninstallation complete. Restart your computer to remove remaining files. Your settings were kept.",
                        )
                    } else {
                        Progress::with_code(
                            "done",
                            100,
                            false,
                            "uninstall_done",
                            "Cage has been uninstalled. Your settings were kept.",
                        )
                    });
                    return Ok(());
                }
                // This process retains the original user token; shell integration and
                // application launch must never be delegated to the elevated worker.
                let options = user_options(&root, &sid, shortcut, auto_start);
                if let Err(error) = &options {
                    save_failure_report(&maintenance::Error(format!(
                        "configure user shortcuts and login preferences: {error}"
                    )));
                }
                let (code, message) = if options.is_ok() {
                    ("ready", "Cage is ready to use.")
                } else {
                    (
                        "installed_options_incomplete",
                        "Cage was installed, but shortcuts or launch-at-login could not be configured.",
                    )
                };
                // The original UI can already be elevated with UAC disabled.
                // Preserve its user token; never launch from the UAC worker.
                std::process::Command::new(root.join("Cage.exe")).spawn()?;
                emit(Progress::with_code("done", 100, false, code, message));
                return Ok(());
            }
            Message::Cancelled => {
                let _ = maintenance::windows::notify_update_cancelled(&root);
                emit(Progress::with_code(
                    "ready",
                    0,
                    false,
                    "cancelled",
                    "Operation cancelled. You can start again anytime.",
                ));
                return Ok(());
            }
            Message::Failed { message } if message == "restart-required" => {
                emit(Progress::with_code(
                    "restart-required",
                    95,
                    false,
                    "restart_before_continuing",
                    "Restart your computer before continuing.",
                ));
                return Ok(());
            }
            Message::Failed { message } => {
                let _ = maintenance::windows::notify_update_cancelled(&root);
                return Err(maintenance::Error(message));
            }
        }
    }
}

/// Worker dispatch runs before Tauri/WebView creation. It is the same Setup EXE.
#[cfg(windows)]
pub fn worker(args: &[String]) -> i32 {
    use maintenance::windows::{channel, is_elevated};
    if args.len() != 4 || !is_elevated().unwrap_or(false) {
        return 2;
    }
    let Ok(pid) = args[3].parse() else {
        return 2;
    };
    let Ok(mut pipe) = channel::connect(&args[2], pid) else {
        return 2;
    };
    let mut stage = "read installation request";
    let result = run_worker(&mut pipe, &mut stage);
    if let Err(error) = result {
        save_failure_report(&maintenance::Error(format!("{stage}: {error}")));
        let _ = pipe.send(&Message::Failed {
            message: if (error.0 == "restart-required" || error.0.starts_with("restart-required:"))
                && !error.0.contains("recovery incomplete:")
            {
                "restart-required".into()
            } else {
                format!("{stage}: {error}")
            },
        });
        return 1;
    }
    0
}

#[cfg(windows)]
fn run_worker(
    pipe: &mut maintenance::windows::channel::Pipe,
    stage: &mut &'static str,
) -> maintenance::Result<()> {
    use maintenance::{
        Phase, Transaction,
        windows::{WindowsBackend, publish_launcher, secure_directory, validate_install_root},
    };
    use std::time::Duration;
    let request: Request = pipe.receive(Duration::from_secs(30), None)?;
    let archive = maintenance::overlay::open(&std::env::current_exe()?)?
        .ok_or_else(|| maintenance::Error("embedded application payload missing".into()))?;
    let manifest = archive.manifest().clone();
    if manifest.version != env!("CARGO_PKG_VERSION") {
        return Err(maintenance::Error(
            "installer/payload version mismatch".into(),
        ));
    }
    manifest.validate()?;
    // The actual payload is embedded in the elevated executable, never read from
    // a caller-controlled path after UAC.
    let state = PathBuf::from(
        std::env::var_os("ProgramData")
            .ok_or_else(|| maintenance::Error("ProgramData unavailable".into()))?,
    )
    .join("Cage");
    if request.root == state || state.starts_with(&request.root) || request.root.starts_with(&state)
    {
        return Err(maintenance::Error(
            "program and state directories overlap".into(),
        ));
    }
    *stage = "validate installation directories";
    validate_install_root(&request.root, &state)?;
    let mut backend = WindowsBackend::new(
        manifest.clone(),
        request.root.clone(),
        state.clone(),
        request.control_sid,
    )?;
    *stage = "secure installation directories";
    secure_directory(&request.root, true)?;
    secure_directory(&state, false)?;
    let journal = state.join("maintenance");
    secure_directory(&journal, false)?;
    *stage = "open installation transaction";
    let transaction = Transaction::open_with_state(&request.root, &journal)?;
    if !request.removing {
        maintenance::windows::ensure_disk_space(
            &request.root,
            &state,
            manifest.files.iter().map(|file| file.size).sum(),
            std::fs::metadata(std::env::current_exe()?)?.len(),
        )?;
    }
    let mut send = |event: maintenance::Event| {
        let phase = if matches!(event.phase, Phase::RollingBack | Phase::RecoveryRequired) {
            "rolling-back"
        } else {
            "running"
        };
        let (code, message) = match event.phase {
            Phase::Preparing => ("preparing_files", "Preparing application files."),
            Phase::Prepared => ("prepared", "Ready to apply changes."),
            Phase::Switching => ("applying_changes", "Updating Cage. Keep this window open."),
            Phase::Verifying => ("verifying", "Checking application and network service."),
            Phase::RollingBack => ("rolling_back", "Restoring previous version."),
            Phase::RecoveryRequired => (
                "recovery_required",
                "Recovery is not complete. Run the installer again.",
            ),
            _ => ("finishing_setup", "Finishing setup."),
        };
        let _ = pipe.send(&Message::Progress(Progress::with_code(
            phase,
            event.progress,
            event.can_cancel,
            code,
            message,
        )));
    };
    *stage = "recover interrupted installation";
    transaction.recover(&mut backend, &mut send)?;
    *stage = "extract embedded payload";
    let source = journal.join(format!("payload-{}", uuid::Uuid::new_v4()));
    secure_directory(&source, false)?;
    archive.extract_all(&source)?;
    *stage = "prepare and verify payload";
    if request.removing {
        transaction.prepare_removal(&mut send)?;
    } else {
        transaction.prepare(&manifest, &source, &mut backend, &mut send)?;
    }
    drop(send);
    pipe.send(&Message::Prepared)?;
    let action: String = pipe.receive(Duration::from_secs(30), None)?;
    if action != "apply" {
        transaction.cancel(|_| {})?;
        pipe.send(&Message::Cancelled)?;
        return Ok(());
    }
    // Persist a stable launcher using the same program; it selects installation.json.
    *stage = "publish application launcher";
    let launcher = request.root.join("Cage.exe");
    maintenance::inspect_directory(&launcher)?;
    if !request.removing {
        publish_launcher(&std::env::current_exe()?, &launcher)?;
    }
    let mut send = |event: maintenance::Event| {
        let (phase, code, message) = if event.phase == Phase::RollingBack {
            ("rolling-back", "rolling_back", "Restoring previous version.")
        } else {
            (
                "running",
                "applying_changes",
                "Updating Cage. Keep this window open.",
            )
        };
        let _ = pipe.send(&Message::Progress(Progress::with_code(
            phase,
            event.progress,
            false,
            code,
            message,
        )));
    };
    *stage = "apply and verify installation";
    transaction.apply(&mut backend, &mut send)?;
    let needs_restart = if request.removing {
        let mut restart = maintenance::windows::cleanup_uninstalled(&request.root)?;
        restart |= maintenance::windows::netfilter::remove_external(false)?;
        restart
    } else {
        false
    };
    pipe.send(&Message::Done {
        needs_restart,
        removed: request.removing,
    })?;
    Ok(())
}

#[cfg(windows)]
fn user_options(
    root: &std::path::Path,
    original_sid: &str,
    shortcut: bool,
    auto_start: bool,
) -> maintenance::Result<()> {
    maintenance::windows::configure_user_shell(root, original_sid, shortcut, auto_start)
}

#[cfg(windows)]
pub fn launch_installed(uri: Option<&str>) -> bool {
    let Ok(executable) = std::env::current_exe() else {
        return false;
    };
    if executable.file_name().is_none_or(|s| s != "Cage.exe") {
        return false;
    }
    let Some(root) = executable.parent() else {
        return false;
    };
    if !root.join("installation.json").exists() {
        return false;
    }
    if !crate::bootstrap::ensure(webview_bootstrapper().as_deref()) {
        return true;
    }
    let result = (|| -> maintenance::Result<()> {
        let record: maintenance::Installation =
            serde_json::from_slice(&std::fs::read(root.join("installation.json"))?)?;
        uuid::Uuid::parse_str(&record.release)
            .map_err(|_| maintenance::Error("invalid installed release".into()))?;
        record.manifest.validate()?;
        let target = root
            .join("versions")
            .join(record.release)
            .join("desktop.exe");
        maintenance::inspect_directory(&target)?;
        std::process::Command::new(target).args(uri).spawn()?;
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("cannot launch installed application: {error}");
    }
    true
}

#[cfg(test)]
mod tests {
    use super::parse_explicit_locale;

    #[test]
    fn parses_explicit_desktop_locale_preferences() {
        assert_eq!(parse_explicit_locale("en"), Some("en"));
        assert_eq!(parse_explicit_locale("en-US\n"), Some("en"));
        assert_eq!(parse_explicit_locale("zh-CN"), Some("zh-CN"));
        assert_eq!(parse_explicit_locale("zh_Hans"), Some("zh-CN"));
        assert_eq!(parse_explicit_locale("system"), None);
        assert_eq!(parse_explicit_locale("ja-JP"), None);
    }
}
