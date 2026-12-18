use super::*;
use ::windows::{
    Win32::{System::Com::*, UI::Shell::*},
    core::{Interface, PCWSTR},
};
use std::path::{Path, PathBuf};
use windows_sys::Win32::System::Registry::*;

pub fn installation_location() -> Result<Option<PathBuf>> {
    read_string(HKEY_LOCAL_MACHINE, r"Software\Cage", "InstallLocation")
        .map(|value| value.map(PathBuf::from))
}

pub(super) fn set_installation_location(root: Option<&Path>) -> Result<()> {
    write_string(
        HKEY_LOCAL_MACHINE,
        r"Software\Cage",
        "InstallLocation",
        root.map(|p| p.to_string_lossy().into_owned()).as_deref(),
    )
}

pub(super) fn register_uninstaller(root: Option<&Path>, version: Option<&str>) -> Result<()> {
    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Cage";
    if let Some(root) = root {
        if let Some(existing) = read_string(HKEY_LOCAL_MACHINE, KEY, "InstallLocation")?
            && Path::new(&existing) != root
        {
            return Err(reject("uninstall entry belongs to another installation"));
        }
        for (name, value) in [
            ("DisplayName", "Cage".into()),
            (
                "DisplayVersion",
                version.unwrap_or(env!("CARGO_PKG_VERSION")).into(),
            ),
            ("InstallLocation", root.to_string_lossy().into_owned()),
            (
                "DisplayIcon",
                root.join("Cage.exe").to_string_lossy().into_owned(),
            ),
            (
                "UninstallString",
                format!("\"{}\" --uninstall", root.join("Cage.exe").display()),
            ),
        ] {
            write_string(HKEY_LOCAL_MACHINE, KEY, name, Some(&value))?;
        }
    } else {
        let code = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(KEY).as_ptr()) };
        if code != 0 && code != 2 {
            return Err(win32(code));
        }
    }
    Ok(())
}

const URI_KEY: &str = r"Software\Classes\cage";
const URI_COMMAND_KEY: &str = r"Software\Classes\cage\shell\open\command";

fn uri_command(root: &Path) -> String {
    format!("\"{}\" --open-uri \"%1\"", root.join("Cage.exe").display())
}

pub(super) fn uri_protocol_registered(root: &Path) -> Result<bool> {
    let command = uri_command(root);
    Ok(read_string(HKEY_LOCAL_MACHINE, URI_COMMAND_KEY, "")?.as_deref() == Some(command.as_str()))
}

pub(super) fn set_uri_protocol(root: &Path, registered: bool) -> Result<()> {
    let command = uri_command(root);
    let existing = read_string(HKEY_LOCAL_MACHINE, URI_COMMAND_KEY, "")?;
    let owned = existing.as_deref() == Some(command.as_str());
    if registered && (existing.is_none() || owned) {
        write_string(HKEY_LOCAL_MACHINE, URI_COMMAND_KEY, "", Some(&command))?;
        write_string(HKEY_LOCAL_MACHINE, URI_KEY, "", Some("URL:Cage"))?;
        write_string(HKEY_LOCAL_MACHINE, URI_KEY, "URL Protocol", Some(""))?;
    } else if !registered && owned {
        let code = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(URI_KEY).as_ptr()) };
        if code != 0 && code != 2 {
            return Err(win32(code));
        }
    }
    Ok(())
}

pub fn login_start_enabled(root: &Path) -> Result<bool> {
    Ok(read_string(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "Cage",
    )?
    .is_some_and(|value| value == format!("\"{}\"", root.join("Cage.exe").display())))
}

fn read_string(hive: HKEY, path: &str, name: &str) -> Result<Option<String>> {
    let mut key = null_mut();
    let code = unsafe {
        RegOpenKeyExW(
            hive,
            wide(path).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if code == 2 {
        return Ok(None);
    }
    if code != 0 {
        return Err(win32(code));
    }
    let key = RegistryKey(key);
    let (mut size, mut kind) = (0, 0);
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            wide(name).as_ptr(),
            null(),
            &mut kind,
            null_mut(),
            &mut size,
        )
    };
    if code == 2 {
        return Ok(None);
    }
    if code != 0 || kind != REG_SZ || size > 65536 {
        return Err(reject("invalid installation registry value"));
    }
    let mut bytes = vec![0u16; (size as usize).div_ceil(2) + 1];
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            wide(name).as_ptr(),
            null(),
            &mut kind,
            bytes.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    Ok(Some(unsafe { read_wide(bytes.as_ptr()) }))
}

struct RegistryKey(HKEY);
impl Drop for RegistryKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn write_string(hive: HKEY, path: &str, name: &str, value: Option<&str>) -> Result<()> {
    let mut key = null_mut();
    let code = unsafe {
        RegCreateKeyExW(
            hive,
            wide(path).as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            null(),
            &mut key,
            null_mut(),
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    let key = RegistryKey(key);
    let code = if let Some(value) = value {
        let data = wide(value);
        unsafe {
            RegSetValueExW(
                key.0,
                wide(name).as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        }
    } else {
        unsafe { RegDeleteValueW(key.0, wide(name).as_ptr()) }
    };
    if code != 0 && code != 2 {
        return Err(win32(code));
    }
    Ok(())
}

fn shell_error(error: ::windows::core::Error) -> crate::Error {
    reject(error.to_string())
}

fn known_folder(id: &::windows::core::GUID) -> Result<PathBuf> {
    let pointer =
        unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.map_err(shell_error)?;
    let text = unsafe { pointer.to_string() };
    unsafe {
        CoTaskMemFree(Some(pointer.0.cast()));
    }
    Ok(PathBuf::from(text.map_err(|e| reject(e.to_string()))?))
}

fn shortcut(target: &Path, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let link: IShellLinkW =
        unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }.map_err(shell_error)?;
    let target = super::security::path_wide(target);
    let path = super::security::path_wide(path);
    unsafe {
        link.SetPath(PCWSTR(target.as_ptr())).map_err(shell_error)?;
        link.SetDescription(::windows::core::w!("Cage"))
            .map_err(shell_error)?;
        let persist: IPersistFile = link.cast().map_err(shell_error)?;
        persist
            .Save(PCWSTR(path.as_ptr()), true)
            .map_err(shell_error)?;
    }
    Ok(())
}

fn validate_shell_user(original_sid: &str) -> Result<()> {
    if !valid_control_sid(original_sid) || current_user_sid()? != original_sid {
        return Err(reject(
            "user shell integration requires the original installation user",
        ));
    }
    Ok(())
}

/// Must run in the original UI process. Links and login preferences
/// belong to that user even when UAC uses another administrator's credentials.
/// The original user can already have a full administrator token (e.g. Sandbox).
pub fn configure_user_shell(
    root: &Path,
    original_sid: &str,
    desktop_shortcut: bool,
    login_start: bool,
) -> Result<()> {
    validate_shell_user(original_sid)?;
    let initialized = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    initialized.ok().map_err(shell_error)?;
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe {
                CoUninitialize();
            }
        }
    }
    let _com = Com;
    let launcher = root.join("Cage.exe");
    shortcut(
        &launcher,
        &known_folder(&FOLDERID_Programs)?.join("Cage.lnk"),
    )?;
    if desktop_shortcut {
        shortcut(
            &launcher,
            &known_folder(&FOLDERID_Desktop)?.join("Cage.lnk"),
        )?;
    }
    let mut key = null_mut();
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide(r"Software\Microsoft\Windows\CurrentVersion\Run").as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut key,
            null_mut(),
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
    let key = Key(key);
    let name = wide("Cage");
    let code = if login_start {
        let value = wide(&format!("\"{}\"", launcher.display()));
        unsafe {
            RegSetValueExW(
                key.0,
                name.as_ptr(),
                0,
                REG_SZ,
                value.as_ptr().cast(),
                (value.len() * 2) as u32,
            )
        }
    } else {
        unsafe { RegDeleteValueW(key.0, name.as_ptr()) }
    };
    if code != 0 && code != 2 {
        return Err(win32(code));
    }
    Ok(())
}

pub fn remove_user_shell(root: &Path, original_sid: &str) -> Result<()> {
    validate_shell_user(original_sid)?;
    let initialized = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    initialized.ok().map_err(shell_error)?;
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe {
                CoUninitialize();
            }
        }
    }
    let _com = Com;
    for folder in [&FOLDERID_Programs, &FOLDERID_Desktop] {
        let path = known_folder(folder)?.join("Cage.lnk");
        if path.exists() {
            std::fs::remove_file(path)?;
        }
    }
    if login_start_enabled(root)? {
        write_string(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Cage",
            None,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_integration_is_bound_to_original_user_instead_of_elevation() {
        validate_shell_user(&current_user_sid().unwrap()).unwrap();
        assert!(validate_shell_user("S-1-5-21-0-0-0-1234").is_err());
        assert!(validate_shell_user("S-1-5-18").is_err());
    }

    #[test]
    fn shortcut_roundtrips_target_and_can_be_repaired() {
        // Real Windows .lnk files under a temporary directory only. No changes
        // to the user's desktop, Start menu, startup registry, or live service.
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
            .ok()
            .unwrap();
        struct Com;
        impl Drop for Com {
            fn drop(&mut self) {
                unsafe { CoUninitialize() };
            }
        }
        let _com = Com;
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("App Café Dir/Cage.exe");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"launcher fixture").unwrap();
        let desktop = directory.path().join("Desktop/Cage.lnk");
        let programs = directory.path().join("Start Menu/Programs/Cage.lnk");
        for path in [&desktop, &programs] {
            shortcut(&target, path).unwrap();
            shortcut(&target, path).unwrap();
            let link: IShellLinkW =
                unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }.unwrap();
            let persist: IPersistFile = link.cast().unwrap();
            let path_wide = super::super::security::path_wide(path);
            unsafe { persist.Load(PCWSTR(path_wide.as_ptr()), STGM_READ) }.unwrap();
            let mut buffer = vec![0u16; 32768];
            unsafe { link.GetPath(&mut buffer, null_mut(), SLGP_RAWPATH.0 as u32) }.unwrap();
            let size = buffer.iter().position(|c| *c == 0).unwrap();
            assert_eq!(
                PathBuf::from(String::from_utf16(&buffer[..size]).unwrap()),
                target
            );
        }
    }
}
