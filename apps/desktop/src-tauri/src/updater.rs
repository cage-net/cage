//! Ordinary-user update discovery, configurable source selection, download, and handoff.
//!
//! All state transitions are bound to a monotonic `operation_id` so stale background tasks,
//! late cancellation signals, or exited maintenance child processes can never corrupt state
//! or leave the UI permanently stuck in `handoff`.

use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tauri::Emitter;
#[cfg(any(windows, target_os = "macos"))]
use tauri::Manager;

#[cfg(any(windows, target_os = "macos"))]
pub fn handoff_cancelled(app: &tauri::AppHandle) {
    let state = app.state::<State>();
    let mut inner = state.inner().0.lock().unwrap();
    if inner.status.phase == "handoff" {
        inner.operation_id = inner.operation_id.wrapping_add(1);
        inner.status.phase = "ready".into();
        inner.status.error_code = None;
        inner.status.set_code("updater.cancelled");
        drop(inner);
        state.emit(app);
    }
}

#[cfg(windows)]
pub fn cleanup_startup_cache() {
    std::thread::spawn(|| {
        if let Some(local) = std::env::var_os("LocalAppData") {
            let cache = std::path::PathBuf::from(local).join("Cage/updates");
            if let Err(err) =
                maintenance::windows::cleanup_update_cache(&cache, env!("CARGO_PKG_VERSION"), None)
            {
                log::warn!("windows update cache cleanup skipped: {err}");
            }
        }
    });
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub enabled: bool,
    pub disabled_reason: Option<String>,
    pub version: String,
    pub phase: String,
    pub release_version: Option<String>,
    pub notes: String,
    pub progress: u8,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_code: Option<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub message_params: std::collections::BTreeMap<String, String>,
    pub error_code: Option<String>,
    pub release_url: Option<String>,
    pub active_source_label: Option<String>,
}

impl Status {
    fn set_code(&mut self, code: &str) {
        self.message = crate::l10n::text_en(code);
        self.message_code = Some(code.into());
        self.message_params.clear();
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn set_code_params(&mut self, code: &str, params: &[(&str, &str)]) {
        self.message = crate::l10n::format_en(code, params);
        self.message_code = Some(code.into());
        self.message_params = params
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
    }

    fn clear_message(&mut self) {
        self.message.clear();
        self.message_code = None;
        self.message_params.clear();
    }

    fn rendered_message(&self) -> String {
        crate::l10n::render_code(
            self.message_code.as_deref(),
            &self.message_params,
            &self.message,
        )
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinSourceView {
    pub id: String,
    pub label: String,
    pub kind: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreferencesView {
    pub mode: String,
    pub source_id: String,
    pub custom_mirror_url: Option<String>,
    pub builtin_sources: Vec<BuiltinSourceView>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
pub struct PreferencesInput {
    pub mode: String,
    pub source_id: String,
    pub custom_mirror_url: Option<String>,
}

struct Inner {
    operation_id: u64,
    status: Status,
    #[cfg(any(windows, target_os = "macos"))]
    release: Option<maintenance::update::Release>,
    #[cfg(any(windows, target_os = "macos"))]
    selected_sources: Vec<maintenance::update::ResolvedSource>,
    /// Signed metadata, re-authenticated offline by the macOS maintenance program.
    #[cfg(target_os = "macos")]
    metadata: Vec<u8>,
    #[cfg(any(windows, target_os = "macos"))]
    downloaded: Option<std::path::PathBuf>,
}

/// The installed bundle; updates require the embedded maintenance program.
#[cfg(target_os = "macos")]
fn application() -> Option<std::path::PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let app = executable.parent()?.parent()?.parent()?;
    (app.parent() == Some(std::path::Path::new("/Applications"))
        && maintenance::macos::maintenance_program(app).is_file())
    .then(|| app.to_path_buf())
}

#[derive(Clone)]
pub struct State(Arc<Mutex<Inner>>);

impl Default for State {
    fn default() -> Self {
        let (enabled, disabled_reason, message_code) = compute_initial_availability();
        Self(Arc::new(Mutex::new(Inner {
            operation_id: 0,
            status: Status {
                enabled,
                disabled_reason: disabled_reason.map(str::to_owned),
                version: env!("CARGO_PKG_VERSION").into(),
                phase: "idle".into(),
                release_version: None,
                notes: String::new(),
                progress: 0,
                message: crate::l10n::text_en(message_code),
                message_code: Some(message_code.into()),
                message_params: std::collections::BTreeMap::new(),
                error_code: None,
                release_url: None,
                active_source_label: None,
            },
            #[cfg(any(windows, target_os = "macos"))]
            release: None,
            #[cfg(any(windows, target_os = "macos"))]
            selected_sources: Vec::new(),
            #[cfg(target_os = "macos")]
            metadata: Vec::new(),
            #[cfg(any(windows, target_os = "macos"))]
            downloaded: None,
        })))
    }
}

fn compute_initial_availability() -> (bool, Option<&'static str>, &'static str) {
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        return (
            false,
            Some("unsupported_platform"),
            "updater.unsupportedPlatform",
        );
    }
    #[cfg(target_os = "macos")]
    {
        if application().is_none() {
            return (
                false,
                Some("not_in_applications"),
                "updater.moveToApplications",
            );
        }
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        if !maintenance::update::updates_compiled_in() {
            return (false, Some("dev_build"), "updater.devBuildDisabled");
        }
        match maintenance::update::embedded_config() {
            Ok(cfg) if cfg.is_configured() => (true, None, "updater.readyToCheck"),
            _ => (
                false,
                Some("missing_trust_root"),
                "updater.missingTrustRoot",
            ),
        }
    }
}

impl State {
    fn emit(&self, app: &tauri::AppHandle) {
        let _ = app.emit("update-progress", self.0.lock().unwrap().status.clone());
    }

    fn begin(&self, phase: &str) -> Result<u64, String> {
        let mut inner = self.0.lock().unwrap();
        if !inner.status.enabled {
            return Err(inner.status.rendered_message());
        }
        if matches!(
            inner.status.phase.as_str(),
            "checking" | "downloading" | "applying" | "handoff"
        ) {
            return Err(crate::l10n::text("updater.busy"));
        }
        inner.operation_id = inner.operation_id.wrapping_add(1);
        let op_id = inner.operation_id;
        inner.status.phase = phase.into();
        inner.status.progress = 0;
        inner.status.clear_message();
        inner.status.error_code = None;
        if phase == "checking" {
            inner.status.release_version = None;
            inner.status.notes.clear();
            inner.status.release_url = None;
            #[cfg(any(windows, target_os = "macos"))]
            {
                inner.release = None;
                inner.selected_sources.clear();
                inner.downloaded = None;
            }
            #[cfg(target_os = "macos")]
            inner.metadata.clear();
        }
        Ok(op_id)
    }

    fn fail_if_current(
        &self,
        app: &tauri::AppHandle,
        op_id: u64,
        error_code: &str,
        message_code: &str,
        release_url: Option<String>,
    ) {
        let mut inner = self.0.lock().unwrap();
        if inner.operation_id != op_id {
            return;
        }
        inner.status.phase = "error".into();
        inner.status.error_code = Some(error_code.into());
        inner.status.set_code(message_code);
        inner.status.release_url = release_url;
        drop(inner);
        self.emit(app);
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn fail_if_current_params(
        &self,
        app: &tauri::AppHandle,
        op_id: u64,
        error_code: &str,
        message_code: &str,
        params: &[(&str, &str)],
        release_url: Option<String>,
    ) {
        let mut inner = self.0.lock().unwrap();
        if inner.operation_id != op_id {
            return;
        }
        inner.status.phase = "error".into();
        inner.status.error_code = Some(error_code.into());
        inner.status.set_code_params(message_code, params);
        inner.status.release_url = release_url;
        drop(inner);
        self.emit(app);
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn preferences_path(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|d| d.join("updater-preferences.json"))
        .map_err(|_| crate::l10n::text("updater.dataDirFailed"))
}

#[cfg(any(windows, target_os = "macos"))]
fn high_water_path(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|d| d.join("updater-state.json"))
        .map_err(|_| crate::l10n::text("updater.dataDirFailed"))
}

#[cfg(any(windows, target_os = "macos"))]
fn prefs_to_view(
    prefs: &maintenance::update::UpdatePreferences,
    config: &maintenance::update::UpdateConfig,
) -> PreferencesView {
    PreferencesView {
        mode: match prefs.mode {
            maintenance::update::SourceMode::Builtin => "builtin".into(),
            maintenance::update::SourceMode::Custom => "custom".into(),
        },
        source_id: prefs.source_id.clone(),
        custom_mirror_url: prefs.custom_mirror_url.clone(),
        builtin_sources: config
            .sources
            .iter()
            .map(|s| BuiltinSourceView {
                id: s.id.clone(),
                label: s.label.clone(),
                kind: match s.kind {
                    maintenance::update::SourceKind::GithubReleases => "github-releases".into(),
                    maintenance::update::SourceKind::Mirror => "mirror".into(),
                },
            })
            .collect(),
    }
}

#[tauri::command]
pub fn update_status(state: tauri::State<'_, State>) -> Status {
    state.inner().0.lock().unwrap().status.clone()
}

#[tauri::command]
pub fn update_preferences(app: tauri::AppHandle) -> Result<PreferencesView, String> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let config = maintenance::update::embedded_config().map_err(|e| e.to_string())?;
        let path = preferences_path(&app)?;
        let prefs = maintenance::update::load_preferences(&path, &config);
        Ok(prefs_to_view(&prefs, &config))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = app;
        Ok(PreferencesView {
            mode: "builtin".into(),
            source_id: "auto".into(),
            custom_mirror_url: None,
            builtin_sources: Vec::new(),
        })
    }
}

#[tauri::command]
pub fn set_update_preferences(
    app: tauri::AppHandle,
    state: tauri::State<'_, State>,
    preferences: PreferencesInput,
) -> Result<PreferencesView, String> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let config = maintenance::update::embedded_config().map_err(|e| e.to_string())?;
        let mode = match preferences.mode.as_str() {
            "builtin" => maintenance::update::SourceMode::Builtin,
            "custom" => maintenance::update::SourceMode::Custom,
            _ => return Err(crate::l10n::text("updater.invalidSourceMode")),
        };
        let candidate = maintenance::update::UpdatePreferences {
            schema: 1,
            mode,
            source_id: preferences.source_id,
            custom_mirror_url: preferences.custom_mirror_url,
        };
        let mut inner = state.inner().0.lock().unwrap();
        if matches!(
            inner.status.phase.as_str(),
            "checking" | "downloading" | "applying" | "handoff"
        ) {
            return Err(crate::l10n::text("updater.sourceBusy"));
        }
        let path = preferences_path(&app)?;
        let saved =
            maintenance::update::save_preferences(&path, &candidate, &config).map_err(|e| {
                crate::l10n::format("updater.invalidSourceConfig", &[("detail", &e.to_string())])
            })?;

        // Invalidate any cached candidate from a previous source immediately.
        inner.operation_id = inner.operation_id.wrapping_add(1);
        inner.release = None;
        inner.selected_sources.clear();
        inner.downloaded = None;
        #[cfg(target_os = "macos")]
        inner.metadata.clear();
        if inner.status.enabled {
            inner.status.phase = "idle".into();
            inner.status.release_version = None;
            inner.status.notes.clear();
            inner.status.progress = 0;
            inner.status.error_code = None;
            inner.status.release_url = None;
            inner.status.active_source_label = None;
            inner.status.set_code("updater.sourceChanged");
        }
        drop(inner);
        state.emit(&app);
        Ok(prefs_to_view(&saved, &config))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (app, state, preferences);
        Err(crate::l10n::text("updater.sourceUnsupportedPlatform"))
    }
}

#[tauri::command]
pub fn open_update_release_url(state: tauri::State<'_, State>) -> Result<(), String> {
    let url = state
        .inner()
        .0
        .lock()
        .unwrap()
        .status
        .release_url
        .clone()
        .ok_or_else(|| crate::l10n::text("updater.noReleaseUrl"))?;
    if !url.starts_with("https://") {
        return Err(crate::l10n::text("updater.releaseUrlHttpsOnly"));
    }
    open::that_detached(&url).map_err(|_| crate::l10n::text("common.browserOpenFailed"))
}

#[cfg(target_os = "macos")]
mod macos_http {
    use maintenance::update::{
        HopKind, MAX_ENVELOPE_BYTES, Release, RequestPolicy, UpdateError, sanitize_url_for_log,
    };
    use std::{
        ffi::{CStr, CString, c_char, c_void},
        fs,
        io::Write,
        path::{Path, PathBuf},
    };

    type RedirectValidatorFn =
        extern "C" fn(*mut c_void, *const c_char, *const c_char, usize) -> bool;
    type ChunkFn = extern "C" fn(*mut c_void, *const u8, usize) -> bool;

    unsafe extern "C" {
        fn cage_macos_http_get(
            initial_url: *const c_char,
            max_bytes: u64,
            resource_timeout_secs: f64,
            ctx: *mut c_void,
            on_redirect: RedirectValidatorFn,
            on_chunk: ChunkFn,
            error_buf: *mut c_char,
            error_buf_len: usize,
        ) -> i32;
    }

    struct TransferCtx<'a> {
        policy: &'a RequestPolicy,
        kind: HopKind,
        on_data: &'a mut dyn FnMut(&[u8]) -> bool,
    }

    extern "C" fn on_redirect_cb(
        raw_ctx: *mut c_void,
        current_c: *const c_char,
        location_c: *const c_char,
        hop: usize,
    ) -> bool {
        if raw_ctx.is_null() || current_c.is_null() || location_c.is_null() {
            return false;
        }
        let ctx = unsafe { &*(raw_ctx as *const TransferCtx<'_>) };
        let Ok(current_str) = unsafe { CStr::from_ptr(current_c) }.to_str() else {
            return false;
        };
        let Ok(location_str) = unsafe { CStr::from_ptr(location_c) }.to_str() else {
            return false;
        };
        match ctx
            .policy
            .validate_redirect_hop_and_ip(current_str, location_str, ctx.kind, hop)
        {
            Ok(_) => true,
            Err(err) => {
                log::warn!(
                    "macOS updater rejected redirect from {}: {err}",
                    sanitize_url_for_log(current_str)
                );
                false
            }
        }
    }

    extern "C" fn on_chunk_cb(raw_ctx: *mut c_void, bytes: *const u8, len: usize) -> bool {
        if raw_ctx.is_null() || bytes.is_null() {
            return false;
        }
        let ctx = unsafe { &mut *(raw_ctx as *mut TransferCtx<'_>) };
        let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
        (ctx.on_data)(slice)
    }

    fn http_get(
        initial_url: &str,
        policy: &RequestPolicy,
        kind: HopKind,
        max_bytes: u64,
        timeout_secs: f64,
        on_data: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<(), UpdateError> {
        let validated = policy.validate_initial_hop_and_ip(initial_url, kind)?;
        let c_url = CString::new(validated.as_str())
            .map_err(|_| UpdateError::InvalidPolicy("URL contains NUL".into()))?;
        let mut ctx = TransferCtx {
            policy,
            kind,
            on_data,
        };
        let mut err_buf = [0u8; 512];
        let code = unsafe {
            cage_macos_http_get(
                c_url.as_ptr(),
                max_bytes,
                timeout_secs,
                (&mut ctx as *mut TransferCtx<'_>).cast(),
                on_redirect_cb,
                on_chunk_cb,
                err_buf.as_mut_ptr().cast(),
                err_buf.len(),
            )
        };
        if code == 0 {
            return Ok(());
        }
        let msg = CStr::from_bytes_until_nul(&err_buf)
            .ok()
            .and_then(|s| s.to_str().ok())
            .unwrap_or("macOS NSURLSession request failed")
            .to_owned();
        match code {
            2 => Err(UpdateError::InvalidPolicy(msg)),
            3 => Err(UpdateError::VerificationFailed(msg)),
            _ => Err(UpdateError::Network(msg)),
        }
    }

    pub fn fetch_metadata(url: &str, policy: &RequestPolicy) -> Result<Vec<u8>, UpdateError> {
        let mut bytes = Vec::new();
        http_get(
            url,
            policy,
            HopKind::Feed,
            MAX_ENVELOPE_BYTES as u64,
            60.0,
            &mut |chunk| {
                bytes.extend_from_slice(chunk);
                true
            },
        )?;
        Ok(bytes)
    }

    pub fn download_release(
        release: &Release,
        source_url: &str,
        policy: &RequestPolicy,
        cache: &Path,
        mut progress: impl FnMut(u8),
    ) -> Result<PathBuf, UpdateError> {
        release.validate()?;
        maintenance::inspect_directory(cache)
            .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
        fs::create_dir_all(cache).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
        let target = cache.join(format!("{}-{}", release.version, release.file));
        if target.exists() && maintenance::macos::verify_download(release, &target).is_ok() {
            progress(100);
            return Ok(target);
        }
        let temporary = cache.join(format!("download-{}.partial", uuid::Uuid::new_v4()));
        let outcome = (|| {
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temporary)
                .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
            let mut total = 0u64;
            let mut last_percent = 0u8;
            http_get(
                source_url,
                policy,
                HopKind::Asset,
                release.size,
                1800.0,
                &mut |chunk| {
                    if file.write_all(chunk).is_err() {
                        return false;
                    }
                    total = total.saturating_add(chunk.len() as u64);
                    let pct = ((total * 99) / release.size.max(1)).min(99) as u8;
                    if pct != last_percent {
                        last_percent = pct;
                        progress(pct);
                    }
                    true
                },
            )?;
            file.sync_all()
                .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
            drop(file);
            maintenance::macos::verify_download(release, &temporary)?;
            fs::rename(&temporary, &target)
                .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
            progress(100);
            Ok(target)
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        outcome
    }
}

#[cfg(windows)]
fn current_windows_signing_floor(
    publishers: &[maintenance::update::WindowsPublisherPolicy],
) -> maintenance::windows::OsSigningFloor {
    let Ok(exe) = std::env::current_exe() else {
        return maintenance::windows::OsSigningFloor::None;
    };
    match maintenance::windows::inspect_authenticode(&exe, publishers) {
        maintenance::windows::AuthenticodeState::TrustedPublisher(_) => {
            maintenance::windows::OsSigningFloor::Authenticode
        }
        _ => maintenance::windows::OsSigningFloor::None,
    }
}

#[tauri::command]
pub fn check_update(app: tauri::AppHandle, state: tauri::State<'_, State>) -> Result<(), String> {
    let op_id = state.begin("checking")?;
    state.emit(&app);
    let state = state.inner().clone();
    std::thread::spawn(move || {
        #[cfg(any(windows, target_os = "macos"))]
        {
            use maintenance::update::{
                AuthenticateOptions, Release, ResolvedSource, UpdateError, UpdateHighWaterMark,
                compare_release_freshness, current_unix_seconds, embedded_config, load_preferences,
                resolve_sources, sanitize_url_for_log,
            };
            let run = (|| -> Result<
                Option<(Release, Vec<ResolvedSource>, Vec<u8>, String)>,
                UpdateError,
            > {
                let config = embedded_config()?;
                let prefs_path =
                    preferences_path(&app).map_err(UpdateError::InvalidPolicy)?;
                let prefs = load_preferences(&prefs_path, &config);
                let sources = resolve_sources(&config, &prefs)?;
                let hw_path =
                    high_water_path(&app).map_err(UpdateError::InvalidPolicy)?;
                let mut high_water = UpdateHighWaterMark::load(&hw_path);
                let now_unix = current_unix_seconds();

                #[cfg(windows)]
                let platform = maintenance::update::WINDOWS_X64;
                #[cfg(target_os = "macos")]
                let platform = {
                    let bundle = application().ok_or_else(|| UpdateError::InvalidPolicy("maintenance program missing".into()))?;
                    maintenance::macos::update_platform(&bundle)
                        .map_err(|e| UpdateError::InvalidPolicy(e.to_string()))?
                };

                let mut best: Option<(
                    Option<Release>,
                    u64,
                    String,
                    usize,
                    Vec<u8>,
                )> = None;
                let mut last_error: Option<UpdateError> = None;

                for (idx, source) in sources.iter().enumerate() {
                    #[cfg(windows)]
                    let fetch_res =
                        maintenance::windows::fetch_update_metadata(&source.feed_url, &source.policy);
                    #[cfg(target_os = "macos")]
                    let fetch_res = macos_http::fetch_metadata(&source.feed_url, &source.policy);

                    let bytes = match fetch_res {
                        Ok(b) => b,
                        Err(err) => {
                            log::warn!(
                                "update check failed on source '{}' ({}): {err}",
                                source.id,
                                sanitize_url_for_log(&source.feed_url)
                            );
                            last_error = Some(err);
                            continue;
                        }
                    };
                    let opts = AuthenticateOptions {
                        current_version: env!("CARGO_PKG_VERSION"),
                        platform: &platform,
                        expected_channel: "stable",
                        now_unix,
                        min_release_seq: high_water.highest_release_seq,
                        custom_mirror_origin: source.custom_mirror_origin.as_deref(),
                    };
                    match Release::authenticate(&bytes, &config, &opts) {
                        Ok(Some(rel)) => {
                            let ver = rel.version.clone();
                            let seq = rel.release_seq;
                            let better = match &best {
                                None => true,
                                Some((None, _, _, _, _)) => true,
                                Some((Some(_), best_seq, best_ver, _, _)) => {
                                    compare_release_freshness(&ver, seq, best_ver, *best_seq)
                                        .is_gt()
                                }
                            };
                            if better {
                                best = Some((Some(rel), seq, ver, idx, bytes));
                            }
                        }
                        Ok(None) => {
                            if best.is_none() {
                                best = Some((
                                    None,
                                    high_water.highest_release_seq,
                                    String::from("0.0.0"),
                                    idx,
                                    bytes,
                                ));
                            }
                        }
                        Err(err @ UpdateError::ManualUpgradeRequired { .. }) => {
                            return Err(err);
                        }
                        Err(err) => {
                            log::warn!(
                                "update manifest rejected from source '{}' ({}): {err}",
                                source.id,
                                sanitize_url_for_log(&source.feed_url)
                            );
                            last_error = Some(err);
                        }
                    }
                }

                let Some((maybe_release, best_seq, _, winning_idx, winning_bytes)) = best else {
                    return Err(last_error
                        .unwrap_or_else(|| UpdateError::Network("all update sources failed".into())));
                };
                if let Some(rel) = maybe_release {
                    let _ = high_water.record(&hw_path, best_seq, &rel.version);
                    let label = sources[winning_idx].label.clone();
                    let mut ordered = Vec::with_capacity(sources.len());
                    ordered.push(sources[winning_idx].clone());
                    for (i, src) in sources.into_iter().enumerate() {
                        if i != winning_idx {
                            ordered.push(src);
                        }
                    }
                    Ok(Some((rel, ordered, winning_bytes, label)))
                } else {
                    Ok(None)
                }
            })();

            match run {
                Ok(Some((release, ordered_sources, raw_metadata, source_label))) => {
                    let mut inner = state.0.lock().unwrap();
                    if inner.operation_id != op_id {
                        return;
                    }
                    inner.downloaded = None;
                    inner.status.phase = "available".into();
                    inner.status.release_version = Some(release.version.clone());
                    inner.status.notes = release.notes.clone();
                    inner.status.error_code = None;
                    inner.status.release_url = Some(release.release_url.clone());
                    inner.status.active_source_label = Some(source_label);
                    inner.status.set_code("updater.updateAvailable");
                    inner.release = Some(release);
                    inner.selected_sources = ordered_sources;
                    #[cfg(target_os = "macos")]
                    {
                        inner.metadata = raw_metadata;
                    }
                    #[cfg(not(target_os = "macos"))]
                    let _ = raw_metadata;
                    drop(inner);
                    state.emit(&app);
                }
                Ok(None) => {
                    let mut inner = state.0.lock().unwrap();
                    if inner.operation_id != op_id {
                        return;
                    }
                    inner.status.phase = "current".into();
                    inner.status.release_version = None;
                    inner.status.notes.clear();
                    inner.status.error_code = None;
                    inner.status.set_code("updater.upToDate");
                    drop(inner);
                    state.emit(&app);
                }
                Err(UpdateError::ManualUpgradeRequired {
                    minimum_version,
                    release_url,
                }) => {
                    state.fail_if_current_params(
                        &app,
                        op_id,
                        "manual_upgrade_required",
                        "updater.versionTooOld",
                        &[("minimumVersion", &minimum_version)],
                        Some(release_url),
                    );
                }
                Err(err) => {
                    let msg_code = match err {
                        UpdateError::SignatureRejected(_) | UpdateError::ExpiredOrReplay(_) => {
                            "updater.manifestVerifyFailed"
                        }
                        UpdateError::Network(_) => "updater.sourceConnectFailed",
                        _ => "updater.verifyFailed",
                    };
                    state.fail_if_current(&app, op_id, err.error_code(), msg_code, None);
                }
            }
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        state.fail_if_current(
            &app,
            op_id,
            "verification_failed",
            "updater.unsupportedPlatform",
            None,
        );
    });
    Ok(())
}

#[tauri::command]
pub fn download_update(
    app: tauri::AppHandle,
    state: tauri::State<'_, State>,
) -> Result<(), String> {
    #[cfg(any(windows, target_os = "macos"))]
    let (release, sources) = {
        let inner = state.inner().0.lock().unwrap();
        let rel = inner
            .release
            .clone()
            .ok_or_else(|| crate::l10n::text("updater.checkFirst"))?;
        let srcs = inner.selected_sources.clone();
        if srcs.is_empty() {
            return Err(crate::l10n::text("updater.checkFirst"));
        }
        (rel, srcs)
    };
    let op_id = state.begin("downloading")?;
    state.emit(&app);
    let state = state.inner().clone();
    std::thread::spawn(move || {
        #[cfg(any(windows, target_os = "macos"))]
        {
            use maintenance::update::{UpdateError, embedded_config, sanitize_url_for_log};
            let run = (|| -> Result<std::path::PathBuf, UpdateError> {
                let config = embedded_config()?;
                let mut progress = |pct: u8| {
                    let mut inner = state.0.lock().unwrap();
                    if inner.operation_id == op_id {
                        inner.status.progress = pct;
                        drop(inner);
                        state.emit(&app);
                    }
                };
                #[cfg(windows)]
                let cache = std::path::PathBuf::from(std::env::var_os("LocalAppData").ok_or_else(
                    || UpdateError::VerificationFailed("LocalAppData unavailable".into()),
                )?)
                .join("Cage/updates");
                #[cfg(target_os = "macos")]
                let cache =
                    std::path::PathBuf::from(std::env::var_os("HOME").ok_or_else(|| {
                        UpdateError::VerificationFailed("HOME unavailable".into())
                    })?)
                    .join("Library/Caches")
                    .join(maintenance::macos::BUNDLE_ID)
                    .join("updates");

                #[cfg(windows)]
                {
                    let target =
                        cache.join(format!("CageSetup-{}-windows-x64.exe", release.version));
                    let _ = maintenance::windows::cleanup_update_cache(
                        &cache,
                        env!("CARGO_PKG_VERSION"),
                        Some(&target),
                    );
                }

                #[cfg(windows)]
                let floor = current_windows_signing_floor(&config.windows_publishers);

                let mut last_err: Option<UpdateError> = None;
                for source in &sources {
                    let asset_url = match source.asset_url(&release) {
                        Ok(u) => u,
                        Err(err) => {
                            last_err = Some(err);
                            continue;
                        }
                    };
                    #[cfg(windows)]
                    let res = maintenance::windows::download_release(
                        &release,
                        &asset_url,
                        &source.policy,
                        &cache,
                        floor,
                        &config.windows_publishers,
                        &mut progress,
                    );
                    #[cfg(target_os = "macos")]
                    let res = macos_http::download_release(
                        &release,
                        &asset_url,
                        &source.policy,
                        &cache,
                        &mut progress,
                    );
                    match res {
                        Ok(path) => return Ok(path),
                        Err(err) => {
                            log::warn!(
                                "update download failed from source '{}' ({}): {err}",
                                source.id,
                                sanitize_url_for_log(&asset_url)
                            );
                            // Signature/verification failures are fatal; only retry other built-in sources on network errors.
                            let retryable = matches!(err, UpdateError::Network(_));
                            last_err = Some(err);
                            if !retryable {
                                break;
                            }
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| UpdateError::Network("download failed".into())))
            })();

            match run {
                Ok(path) => {
                    let mut inner = state.0.lock().unwrap();
                    if inner.operation_id != op_id {
                        return;
                    }
                    inner.downloaded = Some(path);
                    inner.status.phase = "ready".into();
                    inner.status.progress = 100;
                    inner.status.error_code = None;
                    inner.status.set_code("updater.downloadComplete");
                    drop(inner);
                    state.emit(&app);
                }
                Err(err) => {
                    let msg_code = match err {
                        UpdateError::Network(_) => "updater.downloadNetworkFailed",
                        _ => "updater.packageVerifyFailed",
                    };
                    state.fail_if_current(&app, op_id, err.error_code(), msg_code, None);
                }
            }
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        state.fail_if_current(
            &app,
            op_id,
            "verification_failed",
            "updater.unsupportedPlatform",
            None,
        );
    });
    Ok(())
}

#[tauri::command]
pub fn apply_update(app: tauri::AppHandle, state: tauri::State<'_, State>) -> Result<(), String> {
    #[cfg(any(windows, target_os = "macos"))]
    let (release, path) = {
        let inner = state.inner().0.lock().unwrap();
        (
            inner
                .release
                .clone()
                .ok_or_else(|| crate::l10n::text("updater.downloadFirst"))?,
            inner
                .downloaded
                .clone()
                .ok_or_else(|| crate::l10n::text("updater.downloadFirst"))?,
        )
    };
    #[cfg(target_os = "macos")]
    let metadata = state.inner().0.lock().unwrap().metadata.clone();
    let op_id = state.begin("applying")?;
    state.emit(&app);
    let state = state.inner().clone();
    std::thread::spawn(move || {
        #[cfg(windows)]
        let spawned = (|| -> maintenance::Result<std::process::Child> {
            use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
            let config =
                maintenance::update::embedded_config().map_err(maintenance::Error::from)?;
            let floor = current_windows_signing_floor(&config.windows_publishers);
            // Hold a deny-write/delete handle across verification and CreateProcess.
            let locked = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&path)?;
            maintenance::windows::verify_download(
                &release,
                &path,
                floor,
                &config.windows_publishers,
            )
            .map_err(maintenance::Error::from)?;
            let child = std::process::Command::new(&path)
                .args(["--update", "--apply"])
                .creation_flags(0x08000000)
                .spawn()?;
            drop(locked);
            Ok(child)
        })();
        #[cfg(target_os = "macos")]
        let spawned = (|| -> maintenance::Result<std::process::Child> {
            maintenance::macos::verify_download(&release, &path)
                .map_err(maintenance::Error::from)?;
            let bundle = application()
                .ok_or_else(|| maintenance::Error("maintenance program missing".into()))?;
            let signed = path.with_file_name(format!("update-{}.json", release.version));
            std::fs::write(&signed, &metadata)?;
            let program = maintenance::macos::prepare_maintenance_program(&bundle)?;
            let child = std::process::Command::new(program)
                .args(["--update", "--apply", "--app"])
                .arg(&bundle)
                .arg("--archive")
                .arg(&path)
                .arg("--metadata")
                .arg(&signed)
                .spawn()?;
            Ok(child)
        })();
        #[cfg(not(any(windows, target_os = "macos")))]
        let spawned: Result<std::process::Child, String> = Err("unsupported platform".into());

        match spawned {
            Err(err) => {
                log::warn!("failed to launch maintenance updater: {err}");
                state.fail_if_current(&app, op_id, "handoff_failed", "updater.launchFailed", None);
            }
            Ok(mut child) => {
                {
                    let mut inner = state.0.lock().unwrap();
                    if inner.operation_id != op_id {
                        return;
                    }
                    inner.status.phase = "handoff".into();
                    inner.status.error_code = None;
                    inner.status.set_code("updater.windowOpened");
                }
                state.emit(&app);

                // Monitor maintenance child exit so closing/crashing the updater never leaves
                // the desktop stuck forever in `handoff`.
                let _ = child.wait();
                let mut inner = state.0.lock().unwrap();
                if inner.operation_id == op_id && inner.status.phase == "handoff" {
                    inner.operation_id = inner.operation_id.wrapping_add(1);
                    inner.status.phase = "ready".into();
                    inner.status.set_code("updater.windowClosed");
                    drop(inner);
                    state.emit(&app);
                }
            }
        }
    });
    Ok(())
}

/// Resume a backend paused by an update whose maintenance program did not finish.
#[cfg(target_os = "macos")]
pub fn recover_interrupted() {
    let Ok(Some(journal)) = maintenance::macos::Journal::interrupted() else {
        return;
    };
    std::thread::spawn(move || {
        if journal.backend_stopped
            && let Err(error) = crate::macos::resume_after_update()
        {
            log::warn!("resume after interrupted update: {error}");
            return;
        }
        let _ = maintenance::macos::Journal::clear();
    });
}
