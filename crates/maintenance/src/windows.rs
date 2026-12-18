//! Direct Win32 service/ACL operations. No shell, console process or script host.
//! All entry points address only the fixed product service, never a caller's name.
use crate::{Result, reject};
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NOT_ACTIVE, HANDLE, LocalFree,
        WAIT_OBJECT_0,
    },
    Security::{
        ACL,
        Authorization::{
            ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_SERVICE,
            SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
        },
        DACL_SECURITY_INFORMATION,
    },
    System::{
        Services::*,
        Threading::{OpenProcess, WaitForSingleObject},
    },
};

mod cleanup;
mod deployment;
mod download;
mod processes;
pub use cleanup::{cleanup_uninstalled, removal_requires_restart};
pub use download::{
    cleanup_update_cache, download_release, fetch_update_metadata, verify_download,
};
mod security;
mod shell;
pub use processes::{ensure_desktop_exited, notify_update_cancelled, shutdown_desktop};
pub use shell::{
    configure_user_shell, installation_location, login_start_enabled, remove_user_shell,
};
pub mod channel;
pub mod netfilter;
pub use deployment::{WindowsBackend, read_persisted_signing_floor};
pub use security::{
    AuthenticodeState, OsSigningFloor, SignerInfo, current_user_sid, ensure_disk_space,
    evaluate_signing_floor, inspect_authenticode, is_elevated, native_x64, publish_launcher,
    secure_directory, validate_install_root, verify_authenticode, verify_signing_floor,
};

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const CONTROL_RIGHTS: u32 = SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP;

struct ServiceHandle(SC_HANDLE);
impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct ProcessHandle(HANDLE);
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn win32(code: u32) -> crate::Error {
    std::io::Error::from_raw_os_error(code as i32).into()
}
fn last_error() -> crate::Error {
    std::io::Error::last_os_error().into()
}
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn open_service(access: u32) -> Result<ServiceHandle> {
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let service = unsafe { OpenServiceW(manager.0, wide("Cage").as_ptr(), access) };
    if service.is_null() {
        return Err(last_error());
    }
    Ok(ServiceHandle(service))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceSnapshot {
    pub command: String,
    pub start: u32,
    pub account: String,
    pub running: bool,
    #[serde(default)]
    pub process_id: u32,
    pub security: String,
}

unsafe fn read_wide(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut size = 0;
    unsafe {
        while *pointer.add(size) != 0 {
            size += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(pointer, size))
    }
}

pub fn service_snapshot() -> Result<Option<ServiceSnapshot>> {
    use windows_sys::Win32::{
        Foundation::ERROR_SERVICE_DOES_NOT_EXIST,
        Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW,
    };
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let service = unsafe {
        OpenServiceW(
            manager.0,
            wide("Cage").as_ptr(),
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL,
        )
    };
    if service.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(None);
        }
        return Err(error.into());
    }
    let service = ServiceHandle(service);
    let mut needed = 0;
    unsafe {
        QueryServiceConfigW(service.0, null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 1024 * 1024 {
        return Err(reject("invalid service configuration size"));
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    if unsafe { QueryServiceConfigW(service.0, config, needed, &mut needed) } == 0 {
        return Err(last_error());
    }
    let mut descriptor = null_mut();
    let code = unsafe {
        GetSecurityInfo(
            service.0,
            SE_SERVICE,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    let descriptor = LocalAllocation(descriptor);
    let mut sddl = null_mut();
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            1,
            DACL_SECURITY_INFORMATION,
            &mut sddl,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let sddl = LocalAllocation(sddl.cast());
    let status = query(&service)?;
    Ok(Some(ServiceSnapshot {
        command: unsafe { read_wide((*config).lpBinaryPathName) },
        start: unsafe { (*config).dwStartType },
        account: unsafe { read_wide((*config).lpServiceStartName) },
        running: status.dwCurrentState != SERVICE_STOPPED,
        process_id: status.dwProcessId,
        security: unsafe { read_wide(sddl.0.cast()) },
    }))
}

pub(super) fn configure_service(command: &str, start: u32) -> Result<()> {
    if command.contains('\0')
        || !matches!(
            start,
            SERVICE_AUTO_START | SERVICE_DEMAND_START | SERVICE_DISABLED
        )
    {
        return Err(reject("invalid service configuration"));
    }
    if service_snapshot()?.is_some() {
        let service = open_service(SERVICE_CHANGE_CONFIG)?;
        if unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_NO_CHANGE,
                start,
                SERVICE_NO_CHANGE,
                wide(command).as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                null(),
            )
        } == 0
        {
            return Err(last_error());
        }
    } else {
        let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CREATE_SERVICE) };
        if manager.is_null() {
            return Err(last_error());
        }
        let manager = ServiceHandle(manager);
        let service = unsafe {
            CreateServiceW(
                manager.0,
                wide("Cage").as_ptr(),
                wide("Cage").as_ptr(),
                SERVICE_QUERY_STATUS,
                SERVICE_WIN32_OWN_PROCESS,
                start,
                SERVICE_ERROR_NORMAL,
                wide(command).as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            )
        };
        if service.is_null() {
            return Err(last_error());
        }
        let _service = ServiceHandle(service);
    }
    Ok(())
}

pub(super) fn restore_service_security(sddl: &str) -> Result<()> {
    use windows_sys::Win32::Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityDescriptorDacl,
    };
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let descriptor = LocalAllocation(descriptor);
    let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
    if unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted) }
        == 0
        || present == 0
        || acl.is_null()
    {
        return Err(reject("invalid previous service DACL"));
    }
    let service = open_service(WRITE_DAC)?;
    let code = unsafe {
        SetSecurityInfo(
            service.0,
            SE_SERVICE,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    Ok(())
}

pub(super) fn remove_service() -> Result<()> {
    if service_snapshot()?.is_none() {
        return Ok(());
    }
    stop_service_for_maintenance()?;
    let service = open_service(0x0001_0000)?; // DELETE on this one service.
    if unsafe { DeleteService(service.0) } == 0 {
        return Err(last_error());
    }
    drop(service);
    let deadline = Instant::now() + Duration::from_secs(15);
    while service_snapshot()?.is_some() {
        if Instant::now() >= deadline {
            return Err(reject("service deletion is pending"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn account_sid(text: &str) -> Result<LocalAllocation> {
    if !valid_control_sid(text) {
        return Err(reject("a specific control user SID is required"));
    }
    let mut sid = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) } == 0 {
        return Err(last_error());
    }
    Ok(LocalAllocation(sid))
}

// `old` and `sid` remain valid while SetEntriesInAcl reads them. Its result
// owns a separate LocalAlloc block, independent of the original descriptor.
fn merge_control_acl(old: *const ACL, sid: &LocalAllocation) -> Result<LocalAllocation> {
    if old.is_null() {
        return Err(reject("refusing a service with a null DACL"));
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: CONTROL_RIGHTS,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: 0,
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: sid.0.cast(),
            ..Default::default()
        },
    };
    let mut updated = null_mut();
    let code = unsafe { SetEntriesInAclW(1, &entry, old, &mut updated) };
    if code != 0 {
        return Err(win32(code));
    }
    Ok(LocalAllocation(updated.cast()))
}

/// Called by an elevated installer. Grants query/start/stop on Cage only;
/// preserves existing denies, other trustees, owner, group and audit settings.
pub fn grant_service_control(control_sid: &str) -> Result<()> {
    let sid = account_sid(control_sid)?;
    let service = open_service(READ_CONTROL | WRITE_DAC)?;
    let mut old_acl = null_mut();
    let mut descriptor = null_mut();
    let code = unsafe {
        GetSecurityInfo(
            service.0,
            SE_SERVICE,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    let _descriptor = LocalAllocation(descriptor);
    let acl = merge_control_acl(old_acl, &sid)?;
    let code = unsafe {
        SetSecurityInfo(
            service.0,
            SE_SERVICE,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl.0.cast(),
            null(),
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    Ok(())
}

fn query(service: &ServiceHandle) -> Result<SERVICE_STATUS_PROCESS> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(last_error());
    }
    Ok(status)
}

fn wait(service: &ServiceHandle, expected: u32, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = query(service)?;
        if status.dwCurrentState == expected {
            return Ok(());
        }
        if status.dwCurrentState == SERVICE_STOPPED && expected == SERVICE_RUNNING {
            return Err(reject(format!(
                "service stopped before readiness: {}",
                status.dwWin32ExitCode
            )));
        }
        if Instant::now() >= deadline {
            return Err(reject("service transition timed out"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Uses only delegated QUERY_STATUS and START rights. Running means SCM readiness
/// only: the deployment adapter must additionally verify the runtime IPC.
pub fn start_service() -> Result<()> {
    let service = open_service(SERVICE_QUERY_STATUS | SERVICE_START)?;
    let state = query(&service)?.dwCurrentState;
    if state == SERVICE_RUNNING {
        return Ok(());
    }
    if state != SERVICE_START_PENDING && unsafe { StartServiceW(service.0, 0, null()) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Err(error.into());
        }
    }
    wait(&service, SERVICE_RUNNING, Duration::from_secs(40))
}

/// Daily stop needs only SCM QUERY_STATUS/STOP. It does not require access to
/// a LocalSystem process handle. Privileged maintenance uses the stricter variant.
pub fn stop_service() -> Result<()> {
    stop(false)
}

pub(super) fn stop_service_for_maintenance() -> Result<()> {
    stop(true)
}

fn stop(wait_for_process: bool) -> Result<()> {
    let service = open_service(SERVICE_QUERY_STATUS | SERVICE_STOP)?;
    let status = query(&service)?;
    if status.dwCurrentState == SERVICE_STOPPED {
        return Ok(());
    }
    let process = if wait_for_process && status.dwProcessId != 0 {
        let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, status.dwProcessId) };
        if handle.is_null() {
            let error = last_error();
            if query(&service)?.dwCurrentState == SERVICE_STOPPED {
                return Ok(());
            }
            return Err(error);
        }
        Some(ProcessHandle(handle))
    } else {
        None
    };
    if status.dwCurrentState != SERVICE_STOP_PENDING {
        let mut ignored = SERVICE_STATUS::default();
        if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut ignored) } == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                return Err(error.into());
            }
        }
    }
    wait(&service, SERVICE_STOPPED, Duration::from_secs(40))?;
    if let Some(process) = process
        && unsafe { WaitForSingleObject(process.0, 10_000) } != WAIT_OBJECT_0
    {
        return Err(reject(
            "old service process has not exited; version switch aborted",
        ));
    }
    Ok(())
}

pub fn valid_control_sid(sid: &str) -> bool {
    let parts: Vec<_> = sid.split('-').collect();
    ((parts.len() == 8 && parts[..4] == ["S", "1", "5", "21"])
        || (parts.len() == 8 && parts[..4] == ["S", "1", "12", "1"]))
        && parts[4..]
            .iter()
            .all(|p| !p.is_empty() && p.parse::<u32>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        EqualSid, GetAce, GetSecurityDescriptorDacl,
    };

    #[test]
    fn control_sid_is_a_specific_account() {
        assert!(valid_control_sid("S-1-5-21-1-2-3-1001"));
        assert!(valid_control_sid("S-1-12-1-1-2-3-4"));
        for sid in [
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-1-0",
            "S-1-5-21-1-2-3-1001;whoami",
            "S-1-5-21-1-2-3-4294967296",
        ] {
            assert!(!valid_control_sid(sid));
        }
    }

    #[test]
    fn native_acl_merge_preserves_permissions_and_is_idempotent() {
        // In-memory security descriptor only: no service handles or live mutations.
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide("O:SYG:SYD:(D;;DC;;;BU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLOCRRC;;;AU)")
                        .as_ptr(),
                    1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let descriptor = LocalAllocation(descriptor);
        let (mut present, mut defaulted, mut original) = (0, 0, null_mut());
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut original, &mut defaulted)
            },
            0
        );
        let sid = account_sid("S-1-5-21-1-2-3-1001").unwrap();
        let updated = merge_control_acl(original, &sid).unwrap();
        let repeated = merge_control_acl(updated.0.cast(), &sid).unwrap();
        for acl in [updated.0.cast::<ACL>(), repeated.0.cast::<ACL>()] {
            assert_eq!(unsafe { (*acl).AceCount }, unsafe {
                (*original).AceCount + 1
            });
            let mut grants = 0;
            for index in 0..unsafe { (*acl).AceCount as u32 } {
                let mut ace = null_mut();
                assert_ne!(unsafe { GetAce(acl, index, &mut ace) }, 0);
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                let ace_sid = unsafe { std::ptr::addr_of_mut!((*ace).SidStart).cast() };
                if unsafe { EqualSid(ace_sid, sid.0) } != 0 {
                    assert_eq!(unsafe { (*ace).Mask }, CONTROL_RIGHTS);
                    grants += 1;
                }
            }
            assert_eq!(grants, 1);
            // Compare every old ACE byte for byte (deny + other allowed trustees).
            for index in 0..unsafe { (*original).AceCount as u32 } {
                let mut old_ace = null_mut();
                assert_ne!(unsafe { GetAce(original, index, &mut old_ace) }, 0);
                let size =
                    unsafe { (*old_ace.cast::<ACCESS_ALLOWED_ACE>()).Header.AceSize as usize };
                let expected = unsafe { std::slice::from_raw_parts(old_ace.cast::<u8>(), size) };
                let found = (0..unsafe { (*acl).AceCount as u32 }).any(|index| {
                    let mut ace = null_mut();
                    assert_ne!(unsafe { GetAce(acl, index, &mut ace) }, 0);
                    let actual_size =
                        unsafe { (*ace.cast::<ACCESS_ALLOWED_ACE>()).Header.AceSize as usize };
                    actual_size == size
                        && unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), size) } == expected
                });
                assert!(found, "existing ACE was modified");
            }
        }
    }
}
