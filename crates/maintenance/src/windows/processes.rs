use super::*;
use std::{
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    System::{
        Diagnostics::ToolHelp::*,
        Threading::{PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    },
};

fn desktop_processes(root: &Path) -> Result<Vec<ProcessHandle>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    let snapshot = ProcessHandle(snapshot);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut success = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    let mut processes = Vec::new();
    while success != 0 {
        let file = unsafe { read_wide(entry.szExeFile.as_ptr()) };
        if file.eq_ignore_ascii_case("desktop.exe") {
            let process = unsafe {
                OpenProcess(
                    SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    entry.th32ProcessID,
                )
            };
            if !process.is_null() {
                let process = ProcessHandle(process);
                if process_image(&process)?
                    .is_some_and(|image| image.starts_with(root.join("versions")))
                {
                    processes.push(process);
                }
            }
        }
        success = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    Ok(processes)
}

fn process_image(process: &ProcessHandle) -> Result<Option<PathBuf>> {
    if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
        return Ok(None);
    }
    let mut image = vec![0; 32768];
    let mut size = image.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.0, 0, image.as_mut_ptr(), &mut size) } == 0 {
        let error = last_error();
        // The desktop can exit between enumeration and the image query. Windows
        // may return ERROR_GEN_FAILURE while another process retains its handle.
        if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
            return Ok(None);
        }
        return Err(error);
    }
    Ok(Some(PathBuf::from(String::from_utf16_lossy(
        &image[..size as usize],
    ))))
}

pub fn ensure_desktop_exited(root: &Path) -> Result<()> {
    for process in desktop_processes(root)? {
        if unsafe { WaitForSingleObject(process.0, 15_000) } != WAIT_OBJECT_0 {
            return Err(reject(
                "please exit the running Cage desktop before continuing",
            ));
        }
    }
    Ok(())
}

pub(super) fn wait_previous_service(service: &ServiceSnapshot) -> Result<()> {
    if service.process_id == 0 {
        return Ok(());
    }
    let process = unsafe {
        OpenProcess(
            SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            service.process_id,
        )
    };
    if process.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(87) {
            return Ok(());
        }
        return Err(error.into());
    }
    let process = ProcessHandle(process);
    // A terminated process can remain addressable while another handle is open.
    // Its image query can fail with ERROR_GEN_FAILURE even though exit is complete.
    if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
        return Ok(());
    }
    let mut path = vec![0; 32768];
    let mut size = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.0, 0, path.as_mut_ptr(), &mut size) } == 0 {
        let error = last_error();
        if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
            return Ok(());
        }
        return Err(error);
    }
    let actual = PathBuf::from(String::from_utf16_lossy(&path[..size as usize]));
    let expected = service
        .command
        .strip_prefix('"')
        .and_then(|s| s.split_once('"'))
        .map(|s| PathBuf::from(s.0))
        .ok_or_else(|| reject("invalid previous service executable"))?;
    if actual == expected && unsafe { WaitForSingleObject(process.0, 40_000) } != WAIT_OBJECT_0 {
        return Err(reject(
            "previous service PID still exists; recovery cannot start another backend",
        ));
    }
    Ok(())
}

/// Original-user handoff through the existing Tauri single-instance mechanism.
/// Closing the desktop keeps the independent system service running.
pub fn shutdown_desktop(root: &Path) -> Result<bool> {
    if desktop_processes(root)?.is_empty() {
        return Ok(false);
    }
    let record: crate::Installation =
        serde_json::from_slice(&std::fs::read(root.join("installation.json"))?)?;
    uuid::Uuid::parse_str(&record.release).map_err(|_| reject("invalid installed release"))?;
    record.manifest.validate()?;
    let executable = root
        .join("versions")
        .join(record.release)
        .join("desktop.exe");
    crate::inspect_directory(&executable)?;
    let mut request = Command::new(executable)
        .arg("--maintenance-exit")
        .creation_flags(0x08000000)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if request.try_wait()?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = request.kill();
            let _ = request.wait();
            return Err(reject("desktop handoff timed out"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    ensure_desktop_exited(root)?;
    Ok(true)
}

pub fn notify_update_cancelled(root: &Path) -> Result<()> {
    if desktop_processes(root)?.is_empty() {
        return Ok(());
    }
    let record: crate::Installation =
        serde_json::from_slice(&std::fs::read(root.join("installation.json"))?)?;
    uuid::Uuid::parse_str(&record.release).map_err(|_| reject("invalid installed release"))?;
    let path = root
        .join("versions")
        .join(record.release)
        .join("desktop.exe");
    crate::inspect_directory(&path)?;
    Command::new(path)
        .arg("--maintenance-cancelled")
        .creation_flags(0x08000000)
        .spawn()?;
    Ok(())
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn exited_desktop_with_retained_process_handle_has_no_image() {
        let mut child = Command::new("cmd.exe")
            .args(["/c", "exit", "0"])
            .creation_flags(0x08000000)
            .spawn()
            .unwrap();
        let handle = unsafe {
            OpenProcess(
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                child.id(),
            )
        };
        assert!(!handle.is_null());
        let process = ProcessHandle(handle);
        child.wait().unwrap();
        assert!(process_image(&process).unwrap().is_none());
    }

    #[test]
    fn running_process_image_is_still_checked() {
        let handle = unsafe {
            OpenProcess(
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                std::process::id(),
            )
        };
        assert!(!handle.is_null());
        let process = ProcessHandle(handle);
        assert_eq!(
            process_image(&process).unwrap(),
            Some(std::env::current_exe().unwrap())
        );
    }

    #[test]
    fn exited_service_with_retained_process_handle_does_not_block_recovery() {
        let mut child = Command::new("cmd.exe")
            .args(["/c", "exit", "0"])
            .creation_flags(0x08000000)
            .spawn()
            .unwrap();
        child.wait().unwrap();
        let snapshot = ServiceSnapshot {
            command: "\"C:\\previous\\cage.exe\" daemon".into(),
            process_id: child.id(),
            start: SERVICE_AUTO_START,
            account: "LocalSystem".into(),
            running: true,
            security: String::new(),
        };
        wait_previous_service(&snapshot).unwrap();
        // Retain the original handle throughout the recovery check.
        drop(child);
    }
}
