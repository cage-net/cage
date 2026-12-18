//! Desktop control adapter for the deployed VPN package; login restore reuses the same control script.
use runtime::RuntimeStatus;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub struct Vpn {
    directory: PathBuf,
}
impl Vpn {
    pub fn history(&self, request: runtime::history::Request) -> Result<runtime::history::Page, String> {
        let value = serde_json::to_value(request).map_err(|e| e.to_string())?;
        let mut last = crate::l10n::text("windowsVpn.notRunning");
        for directory in management_directories() {
            match session::management::history_in(&directory,value.clone()) {
                Ok(page) => return serde_json::from_value(page).map_err(|e| e.to_string()),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
    pub fn new(directory: &Path) -> Result<Self, String> {
        let directory = directory.join("vpn");
        std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        // Store scripts in the user state directory so login restore does not depend on the running app or source tree.
        for (name, content) in [
            (
                "windows-vpn-desktop.ps1",
                include_str!("../../../windows/vpn-plugin/scripts/windows-vpn-desktop.ps1"),
            ),
            (
                "windows-vpn.ps1",
                include_str!("../../../windows/vpn-plugin/scripts/windows-vpn.ps1"),
            ),
        ] {
            std::fs::write(directory.join(name), content).map_err(|e| e.to_string())?;
        }
        Ok(Self { directory })
    }
    pub fn selected(&self) -> bool {
        self.directory.join("selected").is_file()
    }
    pub fn select(&self, enabled: bool) -> Result<(), String> {
        let path = self.directory.join("selected");
        if enabled {
            std::fs::write(path, b"vpn").map_err(|e| e.to_string())
        } else {
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        }
    }
    pub fn validate(config: &engine::ProxyConfig) -> Result<(), String> {
        engine::Engine::new_with_default_dns(config, engine::DefaultDns::Packet)?
            .validate_packet_rules()
    }
    pub fn request(
        &self,
        action: &str,
        config: Option<&engine::ProxyConfig>,
        revision: Option<u64>,
        instance: Option<String>,
    ) -> Result<serde_json::Value, String> {
        if let Some(config) = config {
            Self::validate(config)?;
        }
        let request = self
            .directory
            .join(format!("request-{}.json", session::instance_id()));
        let value = serde_json::json!({"action":action,"config":config,"expectedRevision":revision,"expectedInstance":instance});
        std::fs::write(&request, value.to_string()).map_err(|e| e.to_string())?;
        use std::os::windows::process::CommandExt;
        let result = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(self.directory.join("windows-vpn-desktop.ps1"))
            .arg("-Directory")
            .arg(&self.directory)
            .arg("-Request")
            .arg(&request)
            .creation_flags(0x08000000)
            .output();
        let _ = std::fs::remove_file(request);
        let output = result.map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(serde_json::from_slice::<serde_json::Value>(&output.stdout)
                .ok()
                .and_then(|value| value["error"].as_str().map(str::to_owned))
                .unwrap_or_else(|| crate::l10n::text("windowsVpn.controlFailed")));
        }
        serde_json::from_slice(&output.stdout).map_err(|e| {
            crate::l10n::format("windowsVpn.invalidResponse", &[("detail", &e.to_string())])
        })
    }
    pub fn status(&self) -> Result<RuntimeStatus, String> {
        self.change("Status", None, None, None)
    }
    pub fn config(&self) -> Result<Option<engine::ProxyConfig>, String> {
        serde_json::from_value(self.request("Config", None, None, None)?["config"].clone())
            .map_err(|e| e.to_string())
    }
    pub fn change(
        &self,
        action: &str,
        config: Option<&engine::ProxyConfig>,
        revision: Option<u64>,
        instance: Option<String>,
    ) -> Result<RuntimeStatus, String> {
        serde_json::from_value(self.request(action, config, revision, instance)?["status"].clone())
            .map_err(|e| e.to_string())
    }
}

/// Registration directories for deployed plugins; does not read or expose control tokens.
pub fn management_directories() -> Vec<PathBuf> {
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return vec![];
    };
    let Ok(entries) = std::fs::read_dir(PathBuf::from(local).join("Packages")) else {
        return vec![];
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("CageVpnDev_")
        })
        .map(|entry| entry.path().join("LocalState/cage-runtimes"))
        .filter(|path| path.is_dir())
        .collect()
}
