use super::*;
use std::{fs, path::Path};
use windows_sys::Win32::{
    Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
    System::Registry::*,
};

pub fn removal_requires_restart(root: &Path) -> Result<bool> {
    let mut key = null_mut();
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(r"SYSTEM\CurrentControlSet\Control\Session Manager").as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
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
    let name = wide("PendingFileRenameOperations");
    let (mut size, mut kind) = (0, 0);
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            null(),
            &mut kind,
            null_mut(),
            &mut size,
        )
    };
    if code == 2 {
        return Ok(false);
    }
    if code != 0 || kind != REG_MULTI_SZ || size > 1024 * 1024 {
        return Err(reject("cannot verify pending uninstall cleanup"));
    }
    let mut value = vec![0u16; (size as usize).div_ceil(2)];
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            null(),
            &mut kind,
            value.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    let value = String::from_utf16_lossy(&value);
    let parts: Vec<_> = value.split('\0').collect();
    let prefix = format!("{}\\", root.to_string_lossy().to_ascii_lowercase());
    Ok(parts.as_chunks::<2>().0.iter().any(|pair| {
        pair[1].is_empty()
            && pair[0]
                .trim_start_matches(r"\??\")
                .to_ascii_lowercase()
                .starts_with(&prefix)
    }))
}

fn remove_file(path: &Path) -> Result<bool> {
    crate::inspect_directory(path)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) if matches!(error.raw_os_error(), Some(5 | 32)) => {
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
        Err(error) => Err(error.into()),
    }
}

/// Only delete names recorded in the private release marker. Unknown files,
/// configuration, transaction diagnostics and the shared driver are retained.
pub fn cleanup_uninstalled(root: &Path) -> Result<bool> {
    if root.join("installation.json").exists() {
        return Err(reject("cannot clean a live installation"));
    }
    crate::inspect_directory(root)?;
    let mut restart = false;
    for entry in fs::read_dir(root.join("versions"))? {
        let path = entry?.path();
        if uuid::Uuid::parse_str(&path.file_name().unwrap().to_string_lossy()).is_err() {
            continue;
        }
        crate::inspect_directory(&path)?;
        let marker = path.join(".maintenance-release.json");
        if !marker.is_file() {
            continue;
        }
        let manifest: crate::Manifest = serde_json::from_slice(&fs::read(&marker)?)?;
        manifest.validate()?;
        let mut directories = std::collections::BTreeSet::new();
        for file in &manifest.files {
            let file = path.join(&file.path);
            restart |= remove_file(&file)?;
            let mut parent = file.parent();
            while let Some(directory) = parent.filter(|p| *p != path) {
                directories.insert(directory.to_owned());
                parent = directory.parent();
            }
        }
        restart |= remove_file(&marker)?;
        for directory in directories.into_iter().rev() {
            let _ = fs::remove_dir(directory);
        }
        let _ = fs::remove_dir(path);
    }
    restart |= remove_file(&root.join("Cage.exe"))?;
    Ok(restart)
}
