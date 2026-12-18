//! Verifies the real desktop Bridge in a Windows user session with the development VPN package deployed.
#![allow(dead_code)]
#[cfg(windows)]
#[path = "../src/backend.rs"]
mod backend;
#[cfg(windows)]
#[path = "../src/bridge.rs"]
mod bridge;
#[cfg(windows)]
#[path = "../src/windows_vpn.rs"]
mod windows_vpn;

#[cfg(windows)]
#[path = "../src/connections.rs"]
mod connections;

#[cfg(windows)]
fn main() -> Result<(), String> {
    use backend::Backend;
    use runtime::{Action, RuntimeClient};
    macro_rules! ensure {
        ($condition:expr) => {
            if !$condition {
                return Err(format!("check failed: {}", stringify!($condition)));
            }
        };
    }
    macro_rules! ensure_eq {
        ($a:expr, $b:expr) => {
            ensure!($a == $b);
        };
    }
    macro_rules! ensure_ne {
        ($a:expr, $b:expr) => {
            ensure!($a != $b);
        };
    }
    let directory = std::path::PathBuf::from(std::env::args().nth(1).ok_or("test state directory argument is required")?);
    if directory.exists() {
        return Err("test state directory already exists".into());
    }
    let service = RuntimeClient::discover()?;
    let original = service.call(Action::Config)?.config;
    let before = service.status()?;
    let saved_config = serde_json::to_value(&original).map_err(|e| e.to_string())?;
    let bridge = bridge::Bridge::with_paths(
        directory.clone(),
        std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_owned(),
    )?;
    if before.enabled {
        service.call(Action::Disable {
            expected_revision: before.revision,
        })?;
    }
    let result = (|| {
        let status = bridge.set_capture_mode("vpn")?;
        ensure_eq!(status.backend, "windows-vpn");
        ensure!(!status.enabled);
        let config: engine::ProxyConfig =
            serde_json::from_str(r#"{"rules":["MATCH,DIRECT"]}"#).unwrap();
        let status = bridge.set_enabled(
            true,
            Some(config.clone()),
            Some(status.revision),
            Some(status.instance_id),
        )?;
        ensure!(status.enabled);
        // Both capture modes are mutually exclusive; the existing Windows service stays running with proxy disabled.
        ensure!(!service.status()?.enabled);
        println!("DESKTOP_VPN_ENABLED");
        let mut checked_pipe = false;
        for directory in windows_vpn::management_directories() {
            for entry in std::fs::read_dir(directory)
                .map_err(|e| e.to_string())?
                .flatten()
            {
                let endpoint: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(entry.path()).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                ensure!(
                    endpoint["pipe"]
                        .as_str()
                        .is_some_and(|pipe| pipe.starts_with(r"\\.\pipe\"))
                );
                let pid = endpoint["pid"].as_u64().ok_or("missing plugin PID")?;
                let command = format!(
                    "if (Get-NetTCPConnection -State Listen -OwningProcess {pid} -ErrorAction SilentlyContinue) {{ exit 1 }}"
                );
                ensure!(
                    std::process::Command::new("powershell.exe")
                        .args(["-NoProfile", "-Command", &command])
                        .status()
                        .map_err(|e| e.to_string())?
                        .success()
                );
                checked_pipe = true;
            }
        }
        ensure!(checked_pipe);
        println!("VPN_MANAGEMENT_HAS_NO_NETWORK_LISTENER");

        let route = std::process::Command::new("powershell.exe").args(["-NoProfile", "-Command", "Find-NetRoute -RemoteIPAddress 1.1.1.1 | Select-Object InterfaceIndex,InterfaceAlias,DestinationPrefix | ConvertTo-Json -Compress"]).output().map_err(|e| e.to_string())?;
        println!(
            "BUSINESS_ROUTE {}",
            String::from_utf8_lossy(&route.stdout).trim()
        );

        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect_timeout(
            &"1.1.1.1:80".parse().unwrap(),
            std::time::Duration::from_secs(15),
        )
        .map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: one.one.one.one\r\n")
            .map_err(|e| e.to_string())?;
        let mut found = None;
        for _ in 0..10 {
            let snapshot = connections::sample().0;
            found = snapshot
                .active
                .iter()
                .find(|item| item.flow.backend == session::Backend::WindowsVpn)
                .map(|item| item.id.clone());
            if found.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        connections::close(&found.ok_or("desktop did not discover the VPN connection")?)?;
        let mut byte = [0];
        let closed = stream.read(&mut byte);
        ensure!(matches!(closed, Ok(0) | Err(_)));
        println!("DESKTOP_VPN_DISCOVERY_AND_CLOSE_PASSED");
        let http = std::process::Command::new("curl.exe")
            .args([
                "--noproxy",
                "*",
                "--max-time",
                "15",
                "-s",
                "-o",
                "NUL",
                "-w",
                "%{http_code}",
                "http://1.1.1.1/",
            ])
            .output()
            .map_err(|e| e.to_string())?;
        ensure!(http.status.success());
        ensure_eq!(String::from_utf8_lossy(&http.stdout), "301");

        let stale = bridge.apply(
            config.clone(),
            Some(status.revision - 1),
            Some(status.instance_id.clone()),
        );
        ensure!(stale.is_err());
        let metadata: engine::ProxyConfig =
            serde_json::from_str(r#"{"rules":["PROCESS-NAME,curl.exe,DIRECT","MATCH,DIRECT"]}"#)
                .unwrap();
        ensure!(
            bridge
                .apply(
                    metadata,
                    Some(status.revision),
                    Some(status.instance_id.clone())
                )
                .is_err()
        );
        ensure!(bridge.status()?.enabled);
        let status = bridge.apply(
            config.clone(),
            Some(status.revision),
            Some(status.instance_id),
        )?;
        ensure!(status.enabled);
        println!("DESKTOP_VPN_CONFIG_UPDATED");
        let bypass_all: engine::ProxyConfig =
            serde_json::from_str(r#"{"capture":{"bypass":{"cidrs":["0.0.0.0/0"]}},"rules":["MATCH,DIRECT"]}"#)
                .unwrap();
        ensure!(
            bridge
                .apply(
                    bypass_all,
                    Some(status.revision),
                    Some(status.instance_id.clone())
                )
                .is_err()
        );
        ensure!(bridge.status()?.enabled);
        ensure_eq!(bridge.status()?.revision, status.revision);
        println!("DESKTOP_VPN_FAILED_UPDATE_ROLLED_BACK");

        let mut command = std::process::Command::new("powershell.exe");
        let disconnected = command
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(directory.join("vpn/windows-vpn.ps1"))
            .arg("Disconnect")
            .output()
            .map_err(|e| e.to_string())?;
        ensure!(disconnected.status.success());
        ensure!(!bridge.status()?.enabled);
        let restored = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(directory.join("vpn/windows-vpn-desktop.ps1"))
            .arg("-Directory")
            .arg(directory.join("vpn"))
            .arg("-Restore")
            .output()
            .map_err(|e| e.to_string())?;
        if !restored.status.success() {
            return Err(String::from_utf8_lossy(&restored.stderr).to_string());
        }
        ensure!(bridge.status()?.enabled);
        println!("DESKTOP_VPN_LOGIN_RESTORE_PASSED");

        // A newly constructed Bridge still discovers the VPN mode and enabled state.
        drop(bridge);
        let bridge = bridge::Bridge::with_paths(
            directory.clone(),
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .to_owned(),
        )?;
        ensure!(bridge.status()?.enabled);
        let status = bridge.set_enabled(false, None, None, None)?;
        ensure!(!status.enabled);
        let status = bridge.apply(config, Some(status.revision), Some(status.instance_id))?;
        ensure!(!status.enabled);
        let status = bridge.set_capture_mode("transparent")?;
        ensure_ne!(status.backend, "windows-vpn");
        ensure!(!status.enabled);
        println!("DESKTOP_VPN_MODE_RESTORED");
        let direct: engine::ProxyConfig =
            serde_json::from_str(r#"{"rules":["MATCH,DIRECT"]}"#).unwrap();
        ensure!(bridge.set_enabled(true, Some(direct), None, None)?.enabled);
        let vpn = bridge.set_capture_mode("vpn")?;
        ensure!(vpn.enabled);
        ensure!(!service.status()?.enabled);
        let transparent = bridge.set_capture_mode("transparent")?;
        ensure!(transparent.enabled);
        ensure!(!windows_vpn::Vpn::new(&directory)?.status()?.enabled);
        bridge.set_enabled(false, None, None, None)?;
        println!("ENABLED_MODE_SWITCHES_PRESERVE_SWITCH_AND_EXCLUSION");

        Ok(())
    })();
    // Even on failure, disable the test VPN first, then restore service config and toggle state.
    let vpn = windows_vpn::Vpn::new(&directory)?;
    let cleanup = vpn.change("Disable", None, None, None).map(|_| ());
    let restore = (|| {
        let revision = service.status()?.revision;
        if let Some(config) = original {
            let action = if before.enabled {
                Action::Enable {
                    config: Some(config),
                    expected_revision: revision,
                }
            } else {
                Action::Apply {
                    config,
                    expected_revision: revision,
                }
            };
            service.call(action)?;
        }
        Ok::<_, String>(())
    })();
    result?;
    cleanup?;
    restore?;
    ensure_eq!(service.status()?.enabled, before.enabled);
    ensure_eq!(
        serde_json::to_value(service.call(Action::Config)?.config).map_err(|e| e.to_string())?,
        saved_config
    );
    println!("ORIGINAL_SERVICE_CONFIG_AND_SWITCH_RESTORED");
    println!("DESKTOP_BRIDGE_REGRESSION_PASSED");
    Ok(())
}
#[cfg(not(windows))]
fn main() {
    eprintln!("must be run on Windows");
}
