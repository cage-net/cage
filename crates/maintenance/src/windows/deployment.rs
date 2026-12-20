use super::*;
use crate::{Backend, Deployment, Manifest, inspect_directory};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use windows_sys::Win32::{
    Foundation::FreeLibrary,
    System::LibraryLoader::{GetProcAddress, LoadLibraryExW},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ownership {
    root: PathBuf,
    control_sid: String,
    driver_managed: bool,
    #[serde(default)]
    os_signing_floor: OsSigningFloor,
}

/// Read the persisted OS signing floor from `%ProgramData%\Cage\maintenance\ownership.json`.
pub fn read_persisted_signing_floor(state: &Path) -> Result<OsSigningFloor> {
    let path = state.join("maintenance/ownership.json");
    inspect_directory(&path)?;
    match fs::read(path) {
        Ok(bytes) => {
            let owner: Ownership = serde_json::from_slice(&bytes)?;
            Ok(owner.os_signing_floor)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(OsSigningFloor::None),
        Err(error) => Err(error.into()),
    }
}

pub struct WindowsBackend {
    manifest: Manifest,
    root: PathBuf,
    state: PathBuf,
    control_sid: String,
    next_signing_floor: OsSigningFloor,
}

impl WindowsBackend {
    pub fn new(
        manifest: Manifest,
        root: PathBuf,
        state: PathBuf,
        control_sid: String,
    ) -> Result<Self> {
        if !native_x64()? {
            return Err(reject("unsupported Windows kernel architecture"));
        }
        manifest.validate()?;
        if !is_elevated()? || !valid_control_sid(&control_sid) {
            return Err(reject(
                "maintenance requires elevation and an original user identity",
            ));
        }
        if !manifest
            .files
            .iter()
            .any(|f| f.path == "cage.exe" && f.component == crate::Component::Runtime)
            || !manifest
                .files
                .iter()
                .any(|f| f.path == "desktop.exe" && f.component == crate::Component::Desktop)
        {
            return Err(reject(
                "the Windows package must include desktop and runtime",
            ));
        }
        let has_nf_api = manifest.files.iter().any(|f| f.path == "nfapi.dll");
        let has_nf_driver = manifest
            .files
            .iter()
            .any(|f| f.path == "driver/cage_nf2.sys" && f.component == crate::Component::Driver);
        if has_nf_api != has_nf_driver {
            return Err(reject(
                "the Windows package must include both nfapi.dll and driver/cage_nf2.sys, or neither",
            ));
        }
        inspect_directory(&root)?;
        inspect_directory(&state)?;
        let this = Self {
            manifest,
            root,
            state,
            control_sid,
            next_signing_floor: OsSigningFloor::None,
        };
        if let Some(owner) = this.owner()? {
            if owner.root != this.root || owner.control_sid != this.control_sid {
                return Err(reject(
                    "installation ownership or control identity mismatch",
                ));
            }
        } else if let Some(service) = service_snapshot()? {
            this.check_owned_service(&service)?;
            let active = this.state.join("maintenance/active.json");
            let journal: Value = serde_json::from_slice(&fs::read(active).map_err(|_| {
                reject("existing service requires an explicit legacy installation migration")
            })?)?;
            if !matches!(
                journal["phase"].as_str(),
                Some("switching" | "verifying" | "rolling-back" | "recovery-required")
            ) {
                return Err(reject(
                    "existing service requires an explicit legacy installation migration",
                ));
            }
        }
        Ok(this)
    }

    fn has_bundled_driver(&self) -> bool {
        self.manifest.files.iter().any(|f| f.path == "nfapi.dll")
            && self
                .manifest
                .files
                .iter()
                .any(|f| f.path == "driver/cage_nf2.sys" && f.component == crate::Component::Driver)
    }

    fn owner(&self) -> Result<Option<Ownership>> {
        let path = self.state.join("maintenance/ownership.json");
        inspect_directory(&path)?;
        match fs::read(path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn backup(&self, deployment: &Deployment) -> PathBuf {
        self.state
            .join("maintenance/snapshots")
            .join(&deployment.transaction)
    }
    fn service_command(&self, executable: &Path) -> Result<String> {
        // Windows filenames cannot contain quotes. Refuse any non-normalized caller data.
        for path in [
            executable.to_owned(),
            self.state.join("config.json"),
            self.state.join("state.json"),
        ] {
            inspect_directory(&path)?;
            if path.to_string_lossy().contains(['"', '\0']) {
                return Err(reject("invalid service path"));
            }
        }
        Ok(format!(
            "\"{}\" daemon --service --config \"{}\" --state \"{}\" --endpoint \"\\\\.\\pipe\\cage-service\" --allowed-sid {}",
            executable.display(),
            self.state.join("config.json").display(),
            self.state.join("state.json").display(),
            self.control_sid
        ))
    }
    fn check_owned_service(&self, service: &ServiceSnapshot) -> Result<()> {
        if service.account != "LocalSystem" {
            return Err(reject("unexpected service account"));
        }
        let executable = service
            .command
            .strip_prefix('"')
            .and_then(|s| s.split_once('"'))
            .map(|p| PathBuf::from(p.0))
            .ok_or_else(|| reject("unrecognized service command"))?;
        inspect_directory(&executable)?;
        if !executable.starts_with(self.root.join("versions"))
            || service.command != self.service_command(&executable)?
        {
            return Err(reject(
                "service configuration does not belong to this installation",
            ));
        }
        Ok(())
    }
    fn cli(&self, executable: &Path, args: &[&str]) -> Result<Value> {
        let output = self.state.join("maintenance/command-output.json");
        let diagnostics = self.state.join("maintenance/command-error.log");
        inspect_directory(&output)?;
        inspect_directory(&diagnostics)?;
        let mut child = Command::new(executable)
            .args(args)
            .creation_flags(0x08000000)
            .stdin(Stdio::null())
            .stdout(fs::File::create(&output)?)
            .stderr(fs::File::create(&diagnostics)?)
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let exit = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(reject("runtime verification timed out"));
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        if !exit.success() {
            return Err(reject(
                "runtime verification failed; see protected diagnostics",
            ));
        }
        if fs::metadata(&output)?.len() > 1024 * 1024 {
            return Err(reject("runtime response too large"));
        }
        let value = serde_json::from_slice(&fs::read(&output)?)?;
        fs::remove_file(output)?;
        Ok(value)
    }
    fn backup_files(&self, deployment: &Deployment) -> Result<()> {
        let backup = self.backup(deployment);
        secure_directory(&backup, false)?;
        for name in ["config.json", "state.json", "maintenance/ownership.json"] {
            let source = self.state.join(name);
            inspect_directory(&source)?;
            if source.exists() {
                let destination = backup.join(Path::new(name).file_name().unwrap());
                fs::copy(source, &destination)?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(destination)?
                    .sync_all()?;
            }
        }
        super::super::transaction::write_json(&backup.join("complete.json"), &true)
    }
    fn cleanup_kill_switch_rules(&self, deployment: &Deployment) {
        // Clear persistent CAGE_KILLSWITCH_PROVIDER WFP rules
        // on uninstall via the installed CLI when that subcommand is available.
        let candidates = [
            deployment.previous.as_ref().map(|p| p.join("cage.exe")),
            Some(deployment.next.join("cage.exe")),
        ];
        for candidate in candidates.into_iter().flatten() {
            if candidate.is_file() {
                let _ = Command::new(&candidate)
                    .args(["kill-switch", "disarm"])
                    .creation_flags(0x08000000)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                break;
            }
        }
    }
}

impl Backend for WindowsBackend {
    fn remove(&mut self, deployment: &Deployment, _: &Value) -> Result<()> {
        if let Some(service) = service_snapshot()? {
            self.check_owned_service(&service)?;
        }
        self.cleanup_kill_switch_rules(deployment);
        remove_service()?;
        // Keep a possibly shared kernel driver; do not guess exclusive ownership.
        super::shell::register_uninstaller(None, None)?;
        super::shell::set_uri_protocol(&self.root, false)?;
        Ok(())
    }
    fn prepare(&mut self, deployment: &Deployment) -> Result<()> {
        if self.has_bundled_driver() && !self.root.as_os_str().is_ascii() {
            return Err(reject(
                "NetFilter installation directory must use ASCII characters",
            ));
        }
        // Enforce persisted OS signing floor across outer setup.exe, desktop.exe, and cage.exe.
        let current_floor = self
            .owner()?
            .map_or(OsSigningFloor::None, |o| o.os_signing_floor);
        let publishers = crate::update::embedded_config()
            .map(|c| c.windows_publishers)
            .unwrap_or_default();
        let setup_exe = std::env::current_exe()?;
        let setup_floor = verify_signing_floor(
            &setup_exe,
            current_floor,
            crate::update::OsSigningLevel::None,
            &publishers,
        )?;
        let desktop_floor = verify_signing_floor(
            &deployment.next.join("desktop.exe"),
            current_floor,
            crate::update::OsSigningLevel::None,
            &publishers,
        )?;
        let runtime_floor = verify_signing_floor(
            &deployment.next.join("cage.exe"),
            current_floor,
            crate::update::OsSigningLevel::None,
            &publishers,
        )?;
        // Advance persisted floor one-way to Authenticode once all three binaries are trusted-signed.
        self.next_signing_floor = if setup_floor == OsSigningFloor::Authenticode
            && desktop_floor == OsSigningFloor::Authenticode
            && runtime_floor == OsSigningFloor::Authenticode
        {
            OsSigningFloor::Authenticode
        } else {
            current_floor
        };

        let runtime = deployment.next.join("cage.exe");
        let version = self.cli(&runtime, &["version", "--json"])?;
        if version["version"] != self.manifest.runtime_version || version["protocolVersion"] != 1 {
            return Err(reject("runtime package version/protocol mismatch"));
        }
        if self.has_bundled_driver() {
            verify_authenticode(&deployment.next.join("driver/cage_nf2.sys"))?;
        }
        if let Some(service) = service_snapshot()? {
            if self.owner()?.is_none() {
                return Err(reject(
                    "existing service requires an explicit legacy installation migration",
                ));
            }
            self.check_owned_service(&service)?;
        }
        // Run the verified candidate before Prepared permits desktop shutdown or SCM changes.
        if deployment.backend_changed && deployment.previous.is_some() {
            let config = self.state.join("config.json");
            let state = self.state.join("state.json");
            inspect_directory(&config)?;
            inspect_directory(&state)?;
            let result = self
                .cli(
                    &runtime,
                    &[
                        "daemon",
                        "--preflight",
                        "--config",
                        config
                            .to_str()
                            .ok_or_else(|| reject("invalid config path"))?,
                        "--state",
                        state.to_str().ok_or_else(|| reject("invalid state path"))?,
                    ],
                )
                .map_err(|error| reject(format!("configuration preflight failed: {error}")))?;
            if result["valid"] != true {
                return Err(reject("configuration preflight failed: invalid response"));
            }
        }
        if self.has_bundled_driver()
            && self.owner()?.is_some_and(|o| o.driver_managed)
            && let Some(path) = driver_path()?
            && path.starts_with(self.root.join("drivers"))
        {
            // Validate the rollback source before interrupting the application. The
            // actual replacement happens only after its driver client has exited.
            verify_authenticode(&path)?;
            hash(&path)?;
        }
        Ok(())
    }
    fn snapshot(&mut self, deployment: &Deployment) -> Result<Value> {
        ensure_desktop_exited(&self.root)?;
        let service = service_snapshot()?;
        if let Some(service) = &service {
            self.check_owned_service(service)?;
        }
        let backup = self.backup(deployment);
        secure_directory(&backup, false)?;
        Ok(
            json!({ "service": service, "driverExisted": driver_path()?.is_some(),
            "configExisted": self.state.join("config.json").exists(),
            "stateExisted": self.state.join("state.json").exists(), "ownership": self.owner()?,
            "registryLocation": super::shell::installation_location()?,
            "uriProtocolRegistered": super::shell::uri_protocol_registered(&self.root)?,
            "installedVersion": fs::read(self.root.join("installation.json")).ok().and_then(|bytes| serde_json::from_slice::<crate::Installation>(&bytes).ok()).map(|r| r.manifest.version) }),
        )
    }
    fn quiesce(&mut self, deployment: &Deployment, snapshot: &Value) -> Result<()> {
        ensure_desktop_exited(&self.root)?;
        super::super::transaction::write_json(
            &self.backup(deployment).join("service-mutation.json"),
            &true,
        )?;
        if !snapshot["service"].is_null() {
            let previous: ServiceSnapshot = serde_json::from_value(snapshot["service"].clone())?;
            // Prevent an old UI or recovery policy from restarting this service
            // while its version/configuration is being switched.
            configure_service(&previous.command, SERVICE_DISABLED)?;
            stop_service_for_maintenance()?;
        }
        // Freeze is the actual old process exit. Copy config/state after its final write.
        self.backup_files(deployment)?;
        if self.has_bundled_driver()
            && self.owner()?.is_some_and(|o| o.driver_managed)
            && let Some(path) = driver_path()?
            && path.starts_with(self.root.join("drivers"))
        {
            let next = deployment.next.join("driver/cage_nf2.sys");
            if hash(&path)? != hash(&next)? {
                let backup = self.backup(deployment).join("cage_nf2.sys");
                fs::copy(&path, &backup)?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(&backup)?
                    .sync_all()?;
                verify_authenticode(&backup)?;
                // Intent precedes the first driver mutation, including a stop.
                super::super::transaction::write_json(
                    &self.backup(deployment).join("driver-upgrade.json"),
                    &path,
                )?;
                replace_driver(&path, &next)?;
            }
        }
        Ok(())
    }
    fn apply(&mut self, deployment: &Deployment, snapshot: &Value) -> Result<()> {
        if deployment.backend_changed {
            if !self.backup(deployment).join("complete.json").exists() {
                return Err(reject("configuration snapshot incomplete"));
            }
            if !self.state.join("config.json").exists() {
                super::super::transaction::write_json(&self.state.join("config.json"), &json!({}))?;
            }
            if self.has_bundled_driver() && !snapshot["driverExisted"].as_bool().unwrap_or(true) {
                if driver_path()?.is_some() {
                    return Err(reject("another installer registered the kernel driver"));
                }
                let directory = self.root.join("drivers");
                secure_directory(&directory, true)?;
                let target = directory.join("cage_nf2.sys");
                inspect_directory(&target)?;
                fs::copy(deployment.next.join("driver/cage_nf2.sys"), &target)?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(&target)?
                    .sync_all()?;
                // Intent precedes the vendor call. Recovery only unregisters this exact path.
                super::super::transaction::write_json(
                    &self.backup(deployment).join("driver-intent.json"),
                    &true,
                )?;
                driver_api(&deployment.next.join("nfapi.dll"), &directory, false)?;
            }
            let previous: Option<ServiceSnapshot> =
                serde_json::from_value(snapshot["service"].clone())?;
            let start = previous.as_ref().map_or(SERVICE_AUTO_START, |s| s.start);
            configure_service(
                &self.service_command(&deployment.next.join("cage.exe"))?,
                start,
            )?;
            grant_service_control(&self.control_sid)?;
            let owner = Ownership {
                root: self.root.clone(),
                control_sid: self.control_sid.clone(),
                driver_managed: self.owner()?.is_some_and(|o| o.driver_managed)
                    || (self.has_bundled_driver()
                        && !snapshot["driverExisted"].as_bool().unwrap_or(true)),
                os_signing_floor: self.next_signing_floor,
            };
            super::super::transaction::write_json(
                &self.state.join("maintenance/ownership.json"),
                &owner,
            )?;
            if previous.as_ref().is_none_or(|s| s.running) {
                start_service()?;
            }
        } else if let Some(mut owner) = self.owner()?
            && owner.os_signing_floor != self.next_signing_floor
        {
            owner.os_signing_floor = self.next_signing_floor;
            super::super::transaction::write_json(
                &self.state.join("maintenance/ownership.json"),
                &owner,
            )?;
        }
        super::shell::set_installation_location(Some(&self.root))?;
        super::shell::register_uninstaller(Some(&self.root), Some(&self.manifest.version))?;
        super::shell::set_uri_protocol(&self.root, true)?;
        Ok(())
    }
    fn verify(&mut self, deployment: &Deployment, snapshot: &Value) -> Result<()> {
        let previous: Option<ServiceSnapshot> =
            serde_json::from_value(snapshot["service"].clone())?;
        let current = service_snapshot()?.ok_or_else(|| reject("installed service missing"))?;
        self.check_owned_service(&current)?;
        let should_run = previous.as_ref().is_none_or(|s| s.running);
        if current.running != should_run {
            return Err(reject("service running intent was not preserved"));
        }
        if should_run {
            let response = self.cli(
                &deployment.next.join("cage.exe"),
                &["ctl", "--endpoint", r"\\.\pipe\cage-service", "status"],
            )?;
            let status = &response["status"];
            if !response["error"].is_null() || status["protocolVersion"] != 1 {
                return Err(reject("runtime control interface is not ready"));
            }
            if status["backendVersion"] != self.manifest.runtime_version {
                return Err(reject("running runtime version mismatch"));
            }
            if status["enabled"] == true && status["phase"] != "connected" {
                return Err(reject("proxy capture has not recovered"));
            }
            let state = self.state.join("state.json");
            if state.exists() {
                let saved: Value = serde_json::from_slice(&fs::read(state)?)?;
                if status["enabled"] != saved["enabled"] || status["revision"] != saved["revision"]
                {
                    return Err(reject("proxy intent/revision mismatch"));
                }
            }
        }
        // Runtime startup may persist newly assigned proxy statistics identities.
        // Permit only that explicit migration; retain every existing setting and ID.
        let old_config = self.backup(deployment).join("config.json");
        if deployment.backend_changed
            && old_config.exists()
            && !configuration_preserved(
                &fs::read(&old_config)?,
                &fs::read(self.state.join("config.json"))?,
            )?
        {
            return Err(reject("saved configuration changed unexpectedly"));
        }
        Ok(())
    }
    fn restore(&mut self, deployment: &Deployment, snapshot: &Value) -> Result<()> {
        let location: Option<PathBuf> =
            serde_json::from_value(snapshot["registryLocation"].clone())?;
        super::shell::set_installation_location(location.as_deref())?;
        if let Some(registered) = snapshot["uriProtocolRegistered"].as_bool() {
            super::shell::set_uri_protocol(&self.root, registered)?;
        }
        if !deployment.backend_changed {
            return Ok(());
        }
        if !self
            .backup(deployment)
            .join("service-mutation.json")
            .exists()
        {
            return Ok(());
        }
        if let Some(service) = service_snapshot()? {
            self.check_owned_service(&service)?;
            stop_service_for_maintenance()?;
        }
        if !snapshot["service"].is_null() {
            let previous: ServiceSnapshot = serde_json::from_value(snapshot["service"].clone())?;
            super::processes::wait_previous_service(&previous)?;
        }
        let backup = self.backup(deployment);
        let upgrade = backup.join("driver-upgrade.json");
        if upgrade.exists() {
            let path: PathBuf = serde_json::from_slice(&fs::read(upgrade)?)?;
            if driver_path()?.as_ref() != Some(&path) {
                return Err(reject("kernel driver registration changed during recovery"));
            }
            replace_driver(&path, &backup.join("cage_nf2.sys"))?;
        }
        if backup.join("driver-intent.json").exists()
            && driver_path()?.is_some_and(|p| p == self.root.join("drivers/cage_nf2.sys"))
        {
            driver_api(
                &deployment.next.join("nfapi.dll"),
                &self.root.join("drivers"),
                true,
            )?;
        }
        if backup.join("complete.json").exists() {
            for (name, existed) in [
                (
                    "config.json",
                    snapshot["configExisted"].as_bool().unwrap_or(true),
                ),
                (
                    "state.json",
                    snapshot["stateExisted"].as_bool().unwrap_or(true),
                ),
                (
                    "maintenance/ownership.json",
                    !snapshot["ownership"].is_null(),
                ),
            ] {
                let target = self.state.join(name);
                let saved = backup.join(Path::new(name).file_name().unwrap());
                inspect_directory(&target)?;
                if existed {
                    fs::copy(saved, &target)?;
                    fs::OpenOptions::new()
                        .write(true)
                        .open(target)?
                        .sync_all()?;
                } else if target.exists() {
                    fs::remove_file(target)?;
                }
            }
        }
        let previous: Option<ServiceSnapshot> =
            serde_json::from_value(snapshot["service"].clone())?;
        if let Some(previous) = previous {
            super::shell::register_uninstaller(
                Some(&self.root),
                snapshot["installedVersion"].as_str(),
            )?;
            configure_service(&previous.command, previous.start)?;
            restore_service_security(&previous.security)?;
            if previous.running {
                start_service()?;
                let executable = previous
                    .command
                    .strip_prefix('"')
                    .unwrap()
                    .split_once('"')
                    .unwrap()
                    .0;
                let response = self.cli(
                    Path::new(executable),
                    &["ctl", "--endpoint", r"\\.\pipe\cage-service", "status"],
                )?;
                if !response["error"].is_null()
                    || (response["status"]["enabled"] == true
                        && response["status"]["phase"] != "connected")
                {
                    return Err(reject("previous proxy did not recover"));
                }
            }
        } else {
            remove_service()?;
            super::shell::register_uninstaller(None, None)?;
        }
        Ok(())
    }
}

fn configuration_preserved(before: &[u8], after: &[u8]) -> Result<bool> {
    if before == after {
        return Ok(true);
    }
    let before: Value = serde_json::from_slice(before)?;
    let mut after: Value = serde_json::from_slice(after)?;
    if let (Some(old), Some(new)) = (
        before.get("proxies").and_then(Value::as_array),
        after.get_mut("proxies").and_then(Value::as_array_mut),
    ) {
        if old.len() != new.len() {
            return Ok(false);
        }
        let mut ids = std::collections::HashSet::new();
        for (old, new) in old.iter().zip(new) {
            if let Some(id) = new.get("id").and_then(Value::as_str)
                && !ids.insert(id.to_owned())
            {
                return Ok(false);
            }
            if old.get("id").is_none_or(Value::is_null)
                && let Some(id) = new.get("id").filter(|id| !id.is_null())
            {
                if id
                    .as_str()
                    .and_then(|id| uuid::Uuid::parse_str(id).ok())
                    .is_none()
                {
                    return Ok(false);
                }
                let object = new.as_object_mut().unwrap();
                if old.get("id").is_some() {
                    object.insert("id".into(), Value::Null);
                } else {
                    object.remove("id");
                }
            }
        }
    }
    Ok(before == after)
}

#[cfg(test)]
mod configuration_tests {
    use super::*;

    #[test]
    fn startup_identity_migration_preserves_settings() {
        let before = json!({"proxies":[{"name":"a","server":"localhost"},{"name":"b","id":null}]});
        let mut after = before.clone();
        after["proxies"][0]["id"] = json!(uuid::Uuid::new_v4().to_string());
        after["proxies"][1]["id"] = json!(uuid::Uuid::new_v4().to_string());
        let check = |a: &Value, b: &Value| {
            configuration_preserved(
                &serde_json::to_vec(a).unwrap(),
                &serde_json::to_vec_pretty(b).unwrap(),
            )
            .unwrap()
        };
        assert!(check(&before, &after));
        assert!(check(&after, &after));
        let migrated = after.clone();
        after["proxies"][0]["server"] = json!("other");
        assert!(!check(&before, &after));
        after = migrated.clone();
        after["proxies"][0]["id"] = json!(uuid::Uuid::new_v4().to_string());
        assert!(!check(&migrated, &after));
        after["proxies"][0]["id"] = json!("invalid");
        assert!(!check(&before, &after));
        after = migrated.clone();
        after["proxies"][1]["id"] = after["proxies"][0]["id"].clone();
        assert!(!check(&before, &after));
        assert!(!check(&migrated, &before));
    }
}

// Replace only an unloaded driver. Keep its SCM configuration and shared name,
// and leave recovery to the transaction's signed, durable backup.
fn replace_driver(target: &Path, source: &Path) -> Result<()> {
    inspect_directory(target)?;
    verify_authenticode(source)?;
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let service = unsafe {
        OpenServiceW(
            manager.0,
            wide(crate::netfilter_scan::DRIVER_SERVICE_NAME).as_ptr(),
            SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS,
        )
    };
    if service.is_null() {
        return Err(last_error());
    }
    let service = ServiceHandle(service);
    if hash(target)? != hash(source)? {
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                // Other applications may still hold this shared driver open.
                // Never overwrite a loaded image or force those clients to exit.
                return Err(reject(format!(
                    "restart-required: cannot stop the shared kernel driver: {error}"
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
        fs::copy(source, target)?;
        fs::OpenOptions::new()
            .write(true)
            .open(target)?
            .sync_all()?;
        if hash(target)? != hash(source)? {
            return Err(reject("kernel driver replacement hash mismatch"));
        }
        verify_authenticode(target)?;
    }
    if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Err(error.into());
        }
    }
    wait(&service, SERVICE_RUNNING, Duration::from_secs(20))
}

fn hash(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hasher.update(&buffer[..size]);
    }
    Ok(hasher.finalize().to_vec())
}

fn driver_path() -> Result<Option<PathBuf>> {
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let handle = unsafe {
        OpenServiceW(
            manager.0,
            wide(crate::netfilter_scan::DRIVER_SERVICE_NAME).as_ptr(),
            SERVICE_QUERY_CONFIG,
        )
    };
    if handle.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(1060) {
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
        return Err(reject("invalid driver configuration"));
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    if unsafe { QueryServiceConfigW(handle.0, config, needed, &mut needed) } == 0 {
        return Err(last_error());
    }
    let path = unsafe { read_wide((*config).lpBinaryPathName) };
    Ok(Some(resolve_driver_path(&path, || {
        std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .ok_or_else(|| reject("SystemRoot unavailable"))
    })?))
}

pub(super) fn resolve_driver_path_checked(path: &str) -> Result<PathBuf> {
    resolve_driver_path(path, || {
        std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .ok_or_else(|| reject("SystemRoot unavailable"))
    })
}

fn resolve_driver_path(
    path: &str,
    system_root: impl FnOnce() -> Result<PathBuf>,
) -> Result<PathBuf> {
    let path = path.trim_matches('"').trim_start_matches(r"\??\");
    let lower = path.to_ascii_lowercase();
    let path = if lower.starts_with(r"\systemroot\") {
        system_root()?.join(&path[r"\SystemRoot\".len()..])
    } else if lower.starts_with(r"system32\") {
        // Driver service paths may be relative to the Windows directory, never
        // to the installer's working directory.
        system_root()?.join(path)
    } else {
        PathBuf::from(path)
    };
    inspect_directory(&path)?;
    Ok(path)
}

#[cfg(test)]
mod driver_path_tests {
    use super::*;

    #[test]
    fn resolves_windows_driver_service_paths() {
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let expected = system.join(r"System32\drivers\netfilter2.sys");
        for path in [
            r"system32\drivers\netfilter2.sys".to_owned(),
            r"\SystemRoot\System32\drivers\netfilter2.sys".to_owned(),
            r"\SYSTEMROOT\System32\drivers\netfilter2.sys".to_owned(),
            expected.display().to_string(),
            format!(r"\??\{}", expected.display()),
            format!("\"{}\"", expected.display()),
        ] {
            let resolved = resolve_driver_path(&path, || Ok(system.clone())).unwrap();
            assert_eq!(
                resolved.to_string_lossy().to_ascii_lowercase(),
                expected.to_string_lossy().to_ascii_lowercase(),
                "{path}"
            );
        }
    }

    #[test]
    fn rejects_ambiguous_and_non_normalized_driver_paths() {
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        for path in [
            r"drivers\netfilter2.sys",
            r"C:netfilter2.sys",
            r"\drivers\netfilter2.sys",
            r"system32\..\netfilter2.sys",
            r"\SystemRoot\..\netfilter2.sys",
        ] {
            assert!(
                resolve_driver_path(path, || Ok(system.clone())).is_err(),
                "{path}"
            );
        }
    }
}

fn driver_api(api: &Path, directory: &Path, remove: bool) -> Result<()> {
    use std::ffi::CString;
    let module =
        unsafe { LoadLibraryExW(super::security::path_wide(api).as_ptr(), null_mut(), 0x1100) };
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
        .ok_or_else(|| reject("NetFilter C API export missing"))?;
    // The vendor API takes ANSI paths. Refuse non-ASCII rather than corrupting a path.
    if !directory.as_os_str().is_ascii() {
        return Err(reject("NetFilter installation path must be ASCII"));
    }
    let directory = CString::new(directory.to_string_lossy().as_bytes())
        .map_err(|_| reject("invalid driver directory"))?;
    let driver_name = CString::new(crate::netfilter_scan::DRIVER_SERVICE_NAME).unwrap();
    let code = if remove {
        let function: unsafe extern "C" fn(*const i8) -> i32 =
            unsafe { std::mem::transmute(function) };
        unsafe { function(driver_name.as_ptr()) }
    } else {
        let function: unsafe extern "C" fn(*const i8, *const i8) -> i32 =
            unsafe { std::mem::transmute(function) };
        unsafe { function(driver_name.as_ptr(), directory.as_ptr()) }
    };
    if code != 0 {
        return Err(reject(format!("NetFilter registration failed: {code}")));
    }
    Ok(())
}
