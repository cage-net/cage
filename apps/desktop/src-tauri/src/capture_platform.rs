//! System settings owned by desktop capture modes. Once started, the same worker thread is responsible for reverting them.
use std::path::Path;
use std::process::{Command, Output};

pub fn checked(command: &mut Command) -> Result<Output, String> {
    let output = command.output().map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(output)
    } else {
        let message = String::from_utf8_lossy(&output.stderr);
        Err(if message.trim().is_empty() {
            output.status.to_string()
        } else {
            message.trim().into()
        })
    }
}

pub struct Changes(Vec<Box<dyn Fn() -> Result<(), String> + Send>>);

impl Changes {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn push(&mut self, undo: impl Fn() -> Result<(), String> + Send + 'static) {
        self.0.push(Box::new(undo));
    }

    pub fn restore(&mut self) -> Result<(), String> {
        let errors: Vec<_> = self
            .0
            .drain(..)
            .rev()
            .filter_map(|undo| undo().err())
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

impl Drop for Changes {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            log::error!("failed to restore system capture settings: {error}");
        }
    }
}

pub fn default_exit() -> Result<outbound::interfaces::InterfaceBinding, String> {
    for (bind, target) in [
        ("0.0.0.0:0", "192.0.2.1:53"),
        ("[::]:0", "[2001:db8::1]:53"),
    ] {
        let interface = std::net::UdpSocket::bind(bind).ok().and_then(|socket| {
            socket.connect(target).ok()?;
            outbound::interfaces::interface_for_ip(socket.local_addr().ok()?.ip())
        });
        if let Some(interface) = interface {
            return Ok(interface);
        }
    }
    Err(crate::l10n::text("capture.egressUnknown"))
}

#[cfg(target_os = "windows")]
pub fn powershell(script: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new("powershell.exe");
    command
        .creation_flags(0x08000000)
        .args(["-NoProfile", "-NonInteractive", "-Command", script]);
    command
}

#[cfg(target_os = "macos")]
pub fn system_proxy(
    address: std::net::SocketAddr,
    exclude: &[String],
    path: &Path,
) -> Result<Changes, String> {
    use std::ffi::{CString, c_char, c_void};
    unsafe extern "C" {
        fn system_proxy_start(
            host: *const c_char,
            port: u16,
            exceptions: *const c_char,
            journal: *const c_char,
        ) -> *mut c_void;
        fn system_proxy_stop(handle: *mut c_void) -> bool;
    }

    let host = CString::new(address.ip().to_string()).unwrap();
    let exceptions = CString::new(serde_json::to_vec(exclude).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    // SAFETY: Both strings live through the synchronous bridge call.
    let journal = native_path(path)?;
    let handle = unsafe {
        system_proxy_start(
            host.as_ptr(),
            address.port(),
            exceptions.as_ptr(),
            journal.as_ptr(),
        )
    };
    if handle.is_null() {
        return Err(crate::l10n::text("capture.systemProxySetFailed"));
    }
    let handle = handle as usize;
    let mut changes = Changes::new();
    changes.push(move || {
        // SAFETY: The cleanup is called once and releases the retained handle.
        if unsafe { system_proxy_stop(handle as *mut c_void) } {
            Ok(())
        } else {
            Err(crate::l10n::text("capture.systemProxyRestoreFailed"))
        }
    });
    Ok(changes)
}

#[cfg(target_os = "macos")]
fn native_path(path: &Path) -> Result<std::ffi::CString, String> {
    let path = path
        .to_str()
        .ok_or_else(|| crate::l10n::text("capture.systemProxyJournalUnavailable"))?;
    std::ffi::CString::new(path).map_err(|error| error.to_string())
}

#[cfg(target_os = "macos")]
pub fn recover_system_proxy(path: &Path) -> Result<(), String> {
    if !path.try_exists().map_err(|error| error.to_string())? {
        return Ok(());
    }
    unsafe extern "C" {
        fn system_proxy_recover(journal: *const std::ffi::c_char) -> bool;
    }
    let journal = native_path(path)?;
    // SAFETY: The path lives through the synchronous recovery call.
    if unsafe { system_proxy_recover(journal.as_ptr()) } {
        Ok(())
    } else {
        Err(crate::l10n::text("capture.systemProxyPreviousRestoreFailed"))
    }
}

#[cfg(target_os = "linux")]
fn gsettings(action: &str, schema: &str, key: &str, value: Option<&str>) -> Result<String, String> {
    let mut command = Command::new("gsettings");
    command.args([action, schema, key]);
    command.args(value);
    Ok(String::from_utf8_lossy(&checked(&mut command)?.stdout)
        .trim()
        .into())
}

#[cfg(target_os = "linux")]
#[derive(serde::Serialize, serde::Deserialize)]
struct GSettingsChange {
    schema: String,
    key: String,
    previous: String,
    applied: String,
}

#[cfg(target_os = "linux")]
pub fn system_proxy(
    address: std::net::SocketAddr,
    exclude: &[String],
    path: &Path,
) -> Result<Changes, String> {
    let quote = |value: &str| format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"));
    let exclusions = exclude
        .iter()
        .map(|item| quote(item))
        .collect::<Vec<_>>()
        .join(", ");
    let updates = [
        (
            "org.gnome.system.proxy.http",
            "host",
            quote(&address.ip().to_string()),
        ),
        (
            "org.gnome.system.proxy.http",
            "port",
            address.port().to_string(),
        ),
        (
            "org.gnome.system.proxy.http",
            "use-authentication",
            "false".into(),
        ),
        (
            "org.gnome.system.proxy.https",
            "host",
            quote(&address.ip().to_string()),
        ),
        (
            "org.gnome.system.proxy.https",
            "port",
            address.port().to_string(),
        ),
        (
            "org.gnome.system.proxy",
            "ignore-hosts",
            if exclude.is_empty() {
                "@as []".into()
            } else {
                format!("[{exclusions}]")
            },
        ),
        ("org.gnome.system.proxy", "mode", "'manual'".into()),
    ];
    let record = updates
        .into_iter()
        .map(|(schema, key, applied)| {
            Ok(GSettingsChange {
                schema: schema.into(),
                key: key.into(),
                previous: gsettings("get", schema, key, None)?,
                applied,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let journal = tempfile::NamedTempFile::new_in(
        path.parent()
            .ok_or_else(|| crate::l10n::text("capture.settingsDirInaccessible"))?,
    )
        .map_err(|error| error.to_string())?;
    serde_json::to_writer(journal.as_file(), &record).map_err(|error| error.to_string())?;
    journal
        .as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    journal
        .persist_noclobber(path)
        .map_err(|error| error.to_string())?;
    let mut changes = Changes::new();
    let journal_path = path.to_owned();
    changes.push(move || recover_system_proxy(&journal_path));
    for setting in record {
        gsettings("set", &setting.schema, &setting.key, Some(&setting.applied))?;
    }
    Ok(changes)
}

#[cfg(target_os = "linux")]
pub fn recover_system_proxy(path: &Path) -> Result<(), String> {
    let input = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    let record: Vec<GSettingsChange> =
        serde_json::from_reader(input).map_err(|error| error.to_string())?;
    for setting in record.iter().rev() {
        if gsettings("get", &setting.schema, &setting.key, None)? == setting.applied {
            gsettings(
                "set",
                &setting.schema,
                &setting.key,
                Some(&setting.previous),
            )?;
        }
    }
    std::fs::remove_file(path).map_err(|error| error.to_string())
}

#[cfg(target_os = "windows")]
pub fn system_proxy(
    address: std::net::SocketAddr,
    exclude: &[String],
    path: &Path,
) -> Result<Changes, String> {
    checked(
        powershell(include_str!("capture_proxy.ps1"))
            .env("CAGE_PROXY_TARGET", address.to_string())
            .env("CAGE_PROXY_EXCLUDE", exclude.join(";"))
            .env("CAGE_PROXY_JOURNAL", path),
    )?;
    let mut changes = Changes::new();
    let path = path.to_owned();
    changes.push(move || recover_system_proxy(&path));
    Ok(changes)
}

#[cfg(target_os = "windows")]
pub fn recover_system_proxy(path: &Path) -> Result<(), String> {
    if !path.try_exists().map_err(|error| error.to_string())? {
        return Ok(());
    }
    checked(
        powershell(include_str!("capture_proxy.ps1"))
            .env("CAGE_PROXY_RESTORE", "1")
            .env("CAGE_PROXY_JOURNAL", path),
    )
    .map(drop)
}

use engine::IpNet;

pub fn tun_routes(
    interface: &str,
    settings: &crate::capture_settings::Tun,
    config: &engine::ProxyConfig,
) -> Result<Changes, String> {
    if !settings.configure_routes {
        return Ok(Changes::new());
    }
    let requested = if settings.routes.is_empty() {
        ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()].to_vec()
    } else {
        settings.routes.clone()
    };
    let excludes = IpNet::aggregate(
        &[
            settings.exclude.as_slice(),
            config.bypass_cidr.as_slice(),
            &[
                "127.0.0.0/8".parse().unwrap(),
                "::1/128".parse().unwrap(),
                "169.254.0.0/16".parse().unwrap(),
                "fe80::/10".parse().unwrap(),
                "224.0.0.0/4".parse().unwrap(),
                "ff00::/8".parse().unwrap(),
            ],
        ]
        .concat(),
    );
    let prefixes = route_prefixes(&requested, &excludes)?;
    install_routes(interface, &prefixes)
}

/// Subtracts excluded CIDRs and splits default routes into two prefixes that can coexist with the existing default route.
fn route_prefixes(requested: &[IpNet], excludes: &[IpNet]) -> Result<Vec<IpNet>, String> {
    let mut pending = IpNet::aggregate(&requested.to_vec());
    let mut routes = Vec::new();
    while let Some(net) = pending.pop() {
        if excludes.iter().any(|exclude| exclude.contains(&net)) {
            continue;
        }
        if net.prefix_len() == 0 || excludes.iter().any(|exclude| net.contains(exclude)) {
            let size = net.prefix_len() + 1;
            let right = match net.network() {
                std::net::IpAddr::V4(address) => {
                    std::net::Ipv4Addr::from(u32::from(address) | (1 << (32 - size))).into()
                }
                std::net::IpAddr::V6(address) => {
                    std::net::Ipv6Addr::from(u128::from(address) | (1 << (128 - size))).into()
                }
            };
            pending.extend([
                IpNet::new(right, size).unwrap(),
                IpNet::new(net.network(), size).unwrap(),
            ]);
        } else {
            routes.push(net);
        }
        if routes.len() > 512 {
            return Err(crate::l10n::text("capture.tooManyRoutes"));
        }
    }
    Ok(routes)
}

#[cfg(target_os = "linux")]
fn install_routes(interface: &str, routes: &[IpNet]) -> Result<Changes, String> {
    let mut changes = Changes::new();
    for family in ["-4", "-6"] {
        let ipv4 = family == "-4";
        let routes: Vec<_> = routes
            .iter()
            .filter(|net| net.addr().is_ipv4() == ipv4)
            .collect();
        if routes.is_empty() {
            continue;
        }
        let rules: Vec<serde_json::Value> = serde_json::from_slice(
            &checked(Command::new("ip").args([family, "-j", "rule", "show"]))?.stdout,
        )
        .map_err(|error| error.to_string())?;
        let (main_priority, priority, table) = (18000..18100).step_by(2)
            .find_map(|value| {
                let table_id = 39000 + value - 18000;
                let table = table_id.to_string();
                if rules.iter().any(|rule| {
                    matches!(rule["priority"].as_u64(), Some(priority) if priority == value || priority == value + 1)
                        || rule["table"].as_str() == Some(&table)
                        || rule["table"].as_u64() == Some(table_id)
                }) {
                    return None;
                }
                let output = Command::new("ip")
                    .args([family, "route", "show", "table", &table])
                    .output()
                    .ok()?;
                output.stdout.is_empty().then(|| (value.to_string(), (value + 1).to_string(), table))
            })
            .ok_or_else(|| crate::l10n::text("capture.routeTableUnavailable"))?;
        let source = if ipv4 {
            "198.19.255.1"
        } else {
            "fd00:6361:6765::1"
        };
        let address = format!("{source}/{}", if ipv4 { 32 } else { 128 });
        checked(Command::new("ip").args([family, "address", "add", &address, "dev", interface]))?;
        let device = interface.to_owned();
        changes.push(move || {
            checked(Command::new("ip").args([family, "address", "del", &address, "dev", &device]))
                .map(drop)
        });
        for route in routes {
            let route = route.to_string();
            checked(Command::new("ip").args([
                family, "route", "add", &route, "dev", interface, "src", source, "table", &table,
            ]))?;
            let device = interface.to_owned();
            let route_table = table.clone();
            changes.push(move || {
                checked(Command::new("ip").args([
                    family,
                    "route",
                    "del",
                    &route,
                    "dev",
                    &device,
                    "table",
                    &route_table,
                ]))
                .map(drop)
            });
        }
        // Let existing directly connected subnets and external routes for other TUN interfaces match first.
        checked(Command::new("ip").args([
            family,
            "rule",
            "add",
            "pref",
            &main_priority,
            "fwmark",
            "0",
            "lookup",
            "main",
            "suppress_prefixlength",
            "0",
        ]))?;
        changes.push(move || {
            checked(Command::new("ip").args([
                family,
                "rule",
                "del",
                "pref",
                &main_priority,
                "fwmark",
                "0",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]))
            .map(drop)
        });
        // Only capture unmarked traffic so existing TUN egress bypass marks remain intact.
        checked(Command::new("ip").args([
            family, "rule", "add", "pref", &priority, "fwmark", "0", "lookup", &table,
        ]))?;
        changes.push(move || {
            checked(Command::new("ip").args([
                family, "rule", "del", "pref", &priority, "fwmark", "0", "lookup", &table,
            ]))
            .map(drop)
        });
    }
    Ok(changes)
}

#[cfg(target_os = "macos")]
fn install_routes(interface: &str, routes: &[IpNet]) -> Result<Changes, String> {
    let mut changes = Changes::new();
    if routes.iter().any(|route| route.addr().is_ipv6()) {
        let source = "fd00:6361:6765::1";
        checked(Command::new("/sbin/ifconfig").args([
            interface,
            "inet6",
            source,
            "prefixlen",
            "128",
            "alias",
        ]))?;
        let device = interface.to_owned();
        changes.push(move || {
            checked(Command::new("/sbin/ifconfig").args([&device, "inet6", source, "-alias"]))
                .map(drop)
        });
    }
    for route in routes {
        let family = if route.addr().is_ipv4() {
            "-inet"
        } else {
            "-inet6"
        };
        let route = route.to_string();
        checked(Command::new("/sbin/route").args([
            "-n",
            "add",
            family,
            "-net",
            &route,
            "-interface",
            interface,
        ]))?;
        let device = interface.to_owned();
        changes.push(move || {
            checked(Command::new("/sbin/route").args([
                "-n",
                "delete",
                family,
                "-net",
                &route,
                "-interface",
                &device,
            ]))
            .map(drop)
        });
    }
    Ok(changes)
}

#[cfg(target_os = "windows")]
fn install_routes(interface: &str, routes: &[IpNet]) -> Result<Changes, String> {
    const SCRIPT: &str = include_str!("capture_routes.ps1");
    let index = outbound::interface_index(interface)
        .ok_or_else(|| crate::l10n::text("capture.tunNotReady"))?
        .to_string();
    let prefixes = routes
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    checked(
        powershell(SCRIPT)
            .env("CAGE_TUN_INDEX", &index)
            .env("CAGE_TUN_ROUTES", &prefixes),
    )?;
    let mut changes = Changes::new();
    changes.push(move || {
        checked(
            powershell(SCRIPT)
                .env("CAGE_TUN_INDEX", &index)
                .env("CAGE_TUN_ROUTES", &prefixes)
                .env("CAGE_TUN_REMOVE", "1"),
        )
        .map(drop)
    });
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_prefixes_preserve_exclusions_and_leave_room_for_the_system_default() {
        let routes = route_prefixes(
            &["0.0.0.0/0".parse().unwrap()],
            &["10.0.0.0/8".parse().unwrap()],
        )
        .unwrap();
        assert!(routes.iter().all(|route| route.prefix_len() > 0));
        assert!(
            !routes
                .iter()
                .any(|route| route.contains(&"10.0.5.3".parse::<std::net::IpAddr>().unwrap()))
        );
        assert!(
            routes
                .iter()
                .any(|route| route.contains(&"203.0.113.9".parse::<std::net::IpAddr>().unwrap()))
        );
    }

    #[test]
    fn routes_disabled_does_not_access_the_system_interface() {
        let settings = crate::capture_settings::Tun {
            configure_routes: false,
            ..Default::default()
        };
        let config = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(tun_routes("nonexistent-interface", &settings, &config).is_ok());
    }
}
