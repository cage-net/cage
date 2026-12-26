//! macOS update. This program runs from a copy outside the bundle it replaces,
//! re-authenticates the downloaded release with its own keys and exchanges the
//! whole application. The network extension is paused and re-activated only
//! when its version changes; otherwise the running session is left untouched.
use crate::maintenance::{Progress, save_failure_report};
use maintenance::{
    Error, Result, macos,
    update::{
        AuthenticateOptions, MAX_ENVELOPE_BYTES, Release, embedded_config, read_bounded_file,
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};

pub struct Request {
    pub app: PathBuf,
    archive: PathBuf,
    metadata: PathBuf,
}

pub fn request() -> Option<Request> {
    let args: Vec<_> = std::env::args_os().collect();
    if !args.iter().any(|arg| arg == "--update") {
        return None;
    }
    let value = |flag: &str| {
        let index = args.iter().position(|arg| arg == flag)?;
        args.get(index + 1).map(PathBuf::from)
    };
    Some(Request {
        app: value("--app")?,
        archive: value("--archive")?,
        metadata: value("--metadata")?,
    })
}

impl Request {
    /// The release and the installed version, authenticated with the keys built
    /// into this program rather than trusting the caller's earlier check.
    pub fn release(&self) -> Result<(Release, String)> {
        if self.app.parent() != Some(Path::new("/Applications"))
            || self
                .app
                .extension()
                .is_none_or(|extension| extension != "app")
        {
            return Err(Error("invalid application path".into()));
        }
        let current = macos::bundle_version(&self.app)?;
        let bytes = read_bounded_file(&self.metadata, MAX_ENVELOPE_BYTES)?;
        let config = embedded_config().map_err(Error::from)?;
        let platform = macos::update_platform(&self.app)?;
        let options = AuthenticateOptions::stable(&current, &platform);
        let release = Release::authenticate(&bytes, &config, &options)
            .map_err(Error::from)?
            .ok_or_else(|| Error("no newer release".into()))?;
        Ok((release, current))
    }
}

/// Removes the staging directory unless it holds the only copy of an application.
struct Staging {
    path: PathBuf,
    keep: bool,
}
impl Drop for Staging {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn status(phase: &str, progress: u8, code: &str, message: &str) -> Progress {
    Progress::with_code(phase, progress, false, code, message)
}

fn cancelled() -> Progress {
    status(
        "ready",
        0,
        "macos_update_cancelled",
        "Update cancelled. You can keep using the current version.",
    )
}

/// Put the previous application back into service after an aborted switch.
/// The journal stays when the backend cannot be resumed, so the host retries on launch.
fn resume(installed: &Path, restore_backend: bool) {
    match restore_backend.then(|| macos::control(installed, &["restore"])) {
        Some(Err(error)) => {
            save_failure_report(&Error(format!("restore previous backend: {error}")))
        }
        _ => {
            let _ = macos::Journal::clear();
        }
    }
    let _ = macos::launch(installed);
}

/// Wait until the new backend reports the release version and the saved proxy switch.
fn verify_backend(installed: &Path, release: &Release, enabled: bool) -> Result<()> {
    macos::control(installed, &["restore"])?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let current = macos::control(installed, &["status"])?;
        if current["backendVersion"] == release.version.as_str()
            && current["enabled"].as_bool() == Some(enabled)
        {
            return Ok(());
        }
        if current["phase"] == "error" || Instant::now() >= deadline {
            return Err(Error(format!("backend not ready: {current}")));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

pub fn host(request: &Request, cancel: &AtomicU8, emit: &impl Fn(Progress)) -> Result<()> {
    let installed = &request.app;
    let folder = installed
        .parent()
        .ok_or_else(|| Error("invalid application path".into()))?;
    // The application folder normally belongs to administrators; staging beside
    // it allows an atomic exchange, otherwise the switch needs authorization.
    let direct = macos::writable(folder);
    let mut staging = Staging {
        path: if direct {
            folder.join(format!(".Cage-update-{}", uuid::Uuid::new_v4()))
        } else {
            macos::temporary_directory()?.join(format!("Cage-update-{}", uuid::Uuid::new_v4()))
        },
        keep: false,
    };
    let prepared = (|| -> Result<(Release, PathBuf, macos::Change)> {
        emit(Progress::running(
            5,
            true,
            "verifying_update_files",
            "Verifying update files.",
        ));
        let (release, _) = request.release()?;
        emit(Progress::running(
            15,
            true,
            "staging_new_version",
            "Preparing new version.",
        ));
        let candidate = macos::stage(&release, &request.archive, &staging.path)?;
        emit(Progress::running(
            25,
            true,
            "inspecting_new_version",
            "Checking new version.",
        ));
        let change = macos::compare(
            macos::inspect_application(installed)?,
            macos::inspect_application(&candidate)?,
            &release,
        )?;
        Ok((release, candidate, change))
    })();
    let (release, candidate, change) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            let _ = macos::notify(installed, "--maintenance-cancelled");
            return Err(error);
        }
    };
    if cancel
        .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        let _ = macos::notify(installed, "--maintenance-cancelled");
        emit(cancelled());
        return Ok(());
    }

    // The switch can no longer be cancelled; every failure restores the previous version.
    let (exit_code, exit_message) =
        if change.extension() || change.previous.extension_version.is_none() {
            ("closing_current", "Closing the current version.")
        } else {
            (
                "closing_current_keep_service",
                "Closing the current version. The network service will keep running.",
            )
        };
    emit(Progress::running(35, false, exit_code, exit_message));
    if let Err(error) = macos::request_exit(installed, Duration::from_secs(20)) {
        let _ = macos::notify(installed, "--maintenance-cancelled");
        return Err(error);
    }
    let mut restore_backend = false;
    let mut enabled = false;
    let paused = (|| -> Result<()> {
        if !change.extension() {
            return Ok(());
        }
        let current = macos::control(installed, &["status"])?;
        if current["backendVersion"].as_str().is_none_or(str::is_empty) {
            return Ok(());
        }
        enabled = current["enabled"].as_bool() == Some(true);
        macos::Journal {
            owner: std::process::id(),
            application: installed.clone(),
            backend_stopped: true,
            phase: "paused".into(),
            previous: None,
        }
        .save()?;
        restore_backend = true;
        emit(Progress::running(
            45,
            false,
            "pausing_network_service",
            "Pausing network service.",
        ));
        macos::control(installed, &["shutdown"]).map(drop)
    })();
    if let Err(error) = paused {
        resume(installed, restore_backend);
        return Err(error);
    }

    emit(Progress::running(
        55,
        false,
        "applying_changes",
        "Updating Cage. Keep this window open.",
    ));
    let helper_exe = std::env::current_exe()?;
    let switched = if direct {
        macos::exchange(&candidate, installed).map(|()| candidate.clone())
    } else {
        macos::authorized_replace(
            &candidate,
            installed,
            &helper_exe,
            &change.next.cdhash_hex(),
        )
    };
    let previous = match switched {
        Ok(previous) => previous,
        Err(error) => {
            resume(installed, restore_backend);
            if error.0 == "authorization-cancelled" {
                emit(cancelled());
                return Ok(());
            }
            return Err(error);
        }
    };
    if restore_backend {
        let _ = macos::Journal {
            owner: std::process::id(),
            application: installed.clone(),
            backend_stopped: true,
            phase: "swapped".into(),
            previous: Some(previous.clone()),
        }
        .save();
    }

    let activated = (|| -> Result<Option<Progress>> {
        if macos::inspect_application(installed)? != change.next {
            return Err(Error(
                "installed application differs from the candidate".into(),
            ));
        }
        if !change.extension() {
            return Ok(None);
        }
        emit(Progress::running(
            70,
            false,
            "updating_network_extension",
            "Updating network extension.",
        ));
        match macos::control(installed, &["activate"])?["state"].as_str() {
            Some("activated") => Ok(None),
            Some("approval-required") => Ok(Some(status(
                "approval-required",
                95,
                "approval_required",
                "Allow Cage's network extension in System Settings to finish updating.",
            ))),
            Some("restart-required") => Ok(Some(status(
                "restart-required",
                95,
                "restart_to_finish_update",
                "Restart your Mac to finish updating.",
            ))),
            _ => Err(Error("unexpected extension activation result".into())),
        }
    })();
    let pending = match activated {
        Ok(pending) => pending,
        Err(error) => {
            // A failed activation leaves the previous extension in place.
            save_failure_report(&error);
            emit(status(
                "rolling-back",
                60,
                "rolling_back",
                "Restoring previous version.",
            ));
            let restored = if direct {
                macos::exchange(&previous, installed)
            } else {
                macos::authorized_restore(installed, &previous, &helper_exe)
            };
            if let Err(restore) = restored {
                staging.keep = direct;
                save_failure_report(&restore);
                emit(Progress::error(
                    "rollback_failed",
                    "Could not restore the previous version. Download and install Cage again.",
                ));
                return Ok(());
            }
            resume(installed, restore_backend);
            emit(Progress::error(
                "update_failed_restored",
                "Update could not be completed. The previous version has been restored.",
            ));
            return Ok(());
        }
    };

    // The new version stays installed from here; the previous one is kept aside.
    let finish = |outcome: Progress| {
        let _ = macos::launch(installed);
        if direct && let Err(error) = macos::retain_previous(&previous, &change.previous.version) {
            save_failure_report(&error);
        }
        let _ = fs::remove_file(&request.archive);
        let _ = fs::remove_file(&request.metadata);
        emit(outcome);
    };
    if let Some(outcome) = pending {
        // The journal lets the new version resume the backend once the system finishes.
        finish(outcome);
        return Ok(());
    }
    if restore_backend {
        emit(Progress::running(
            85,
            false,
            "restoring_network_service",
            "Restoring network service.",
        ));
        if let Err(error) = verify_backend(installed, &release, enabled) {
            save_failure_report(&error);
            let _ = macos::Journal::clear();
            finish(Progress::with_version(
                "error",
                0,
                "updated_service_restore_failed",
                &release.version,
                format!(
                    "Updated to {}, but the network service could not restart automatically. Turn on the proxy again in Cage.",
                    release.version
                ),
            ));
            return Ok(());
        }
    }
    macos::Journal::clear()?;
    emit(Progress::running(95, false, "opening_app", "Opening Cage."));
    finish(Progress::with_version(
        "done",
        100,
        "updated_done",
        &release.version,
        format!("Cage has been updated to {}.", release.version),
    ));
    Ok(())
}

/// The copy of this application lives in its own temporary directory created by
/// the host; removing it is safe while the process keeps running.
pub fn remove_own_copy() {
    let (Ok(executable), Ok(temporary)) = (std::env::current_exe(), macos::temporary_directory())
    else {
        return;
    };
    if let Some(directory) = executable.ancestors().find(|path| {
        path.parent() == Some(temporary.as_path())
            && path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("Cage-maintenance-"))
    }) {
        let _ = fs::remove_dir_all(directory);
    }
}
