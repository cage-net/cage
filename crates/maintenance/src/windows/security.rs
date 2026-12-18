use super::*;
use crate::{
    inspect_directory,
    update::{OsSigningLevel, WindowsPublisherPolicy},
};
use sha2::{Digest, Sha256};
use std::{os::windows::ffi::OsStrExt, path::Path};
use windows_sys::Win32::{
    Foundation::{HANDLE, TRUST_E_NOSIGNATURE},
    Security::{Authorization::*, Cryptography::*, WinTrust::*, *},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn IsWow64Process2(
        hprocess: HANDLE,
        pprocessmachine: *mut u16,
        pnativemachine: *mut u16,
    ) -> i32;
}

pub fn native_x64() -> Result<bool> {
    let (mut process, mut machine) = (0u16, 0u16);
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut machine) } == 0 {
        return Err(last_error());
    }
    Ok(machine == 0x8664)
}

pub fn ensure_disk_space(root: &Path, state: &Path, files: u64, launcher: u64) -> Result<()> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let required = files
        .checked_mul(2)
        .and_then(|v| v.checked_add(launcher))
        .and_then(|v| v.checked_add(64 * 1024 * 1024))
        .ok_or_else(|| reject("installation size overflow"))?;
    for path in [root, state] {
        let mut available = 0;
        if unsafe {
            GetDiskFreeSpaceExW(
                path_wide(path).as_ptr(),
                &mut available,
                null_mut(),
                null_mut(),
            )
        } == 0
        {
            return Err(last_error());
        }
        if available < required {
            return Err(reject("insufficient installation disk space"));
        }
    }
    Ok(())
}

pub(super) fn path_wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn token() -> Result<ProcessHandle> {
    let mut handle = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(last_error());
    }
    Ok(ProcessHandle(handle))
}

pub fn validate_install_root(root: &Path, state: &Path) -> Result<()> {
    inspect_directory(root)?;
    if super::removal_requires_restart(root)? {
        return Err(reject("restart-required"));
    }
    let lowered = |p: &Path| {
        p.to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let candidate = lowered(root);
    let system = std::env::var_os("SystemRoot").ok_or_else(|| reject("SystemRoot unavailable"))?;
    let system = lowered(Path::new(&system));
    let program =
        std::env::var_os("ProgramFiles").ok_or_else(|| reject("ProgramFiles unavailable"))?;
    if root.components().count() < 3
        || candidate.starts_with(r"\\")
        || candidate == lowered(Path::new(&program))
        || candidate == system
        || candidate.starts_with(&(system + "\\"))
        || lowered(state).starts_with(&(candidate.clone() + "\\"))
        || candidate.starts_with(&(lowered(state) + "\\"))
        || candidate == lowered(state)
    {
        return Err(reject("unsafe system installation directory"));
    }
    protected_ancestor(root)?;
    protected_ancestor(state)?;
    // Never alter ACLs or adopt a non-empty directory based on a caller's path.
    if root.is_dir() && std::fs::read_dir(root)?.next().is_some() {
        let binding = state.join("maintenance/instance.json");
        inspect_directory(&binding)?;
        let bound: std::path::PathBuf = serde_json::from_slice(
            &std::fs::read(binding)
                .map_err(|_| reject("selected directory belongs to another application"))?,
        )?;
        if bound != root {
            return Err(reject("installation directory ownership mismatch"));
        }
    }
    Ok(())
}

pub fn publish_launcher(source: &Path, destination: &Path) -> Result<()> {
    inspect_directory(source)?;
    inspect_directory(destination)?;
    if std::fs::canonicalize(source)? == std::fs::canonicalize(destination).unwrap_or_default() {
        return Ok(());
    }
    let temporary = destination.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    std::fs::copy(source, &temporary)?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&temporary)?
        .sync_all()?;
    let result = crate::transaction::replace(&temporary, destination);
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

pub fn current_user_sid() -> Result<String> {
    let token = token()?;
    let mut size = 0;
    unsafe {
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut size);
    }
    let mut buffer = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(last_error());
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid) } == 0 {
        return Err(last_error());
    }
    let sid = LocalAllocation(sid.cast());
    Ok(unsafe { read_wide(sid.0.cast()) })
}

pub fn is_elevated() -> Result<bool> {
    let token = token()?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut size = 0;
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
    } == 0
    {
        return Err(last_error());
    }
    Ok(elevation.TokenIsElevated != 0)
}

/// Validate an existing ancestor before creating privileged files beneath it.
/// Reject writable/user-owned ancestors rather than attempting to repair them.
pub(super) fn protected_ancestor(path: &Path) -> Result<()> {
    inspect_directory(path)?;
    let Some(ancestor) = path.ancestors().find(|p| p.is_dir()) else {
        return Err(reject("no installation ancestor"));
    };
    let (mut owner, mut acl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    let code = unsafe {
        GetNamedSecurityInfoW(
            path_wide(ancestor).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(win32(code));
    }
    let _descriptor = LocalAllocation(descriptor);
    validate_ancestor_descriptor(ancestor, owner, acl)?;
    // Ancestors can rename a protected child through DELETE_CHILD.
    if let Some(parent) = ancestor.parent().filter(|p| *p != ancestor) {
        protected_ancestor(parent)?;
    }
    Ok(())
}

fn validate_ancestor_descriptor(ancestor: &Path, owner: PSID, acl: *mut ACL) -> Result<()> {
    let system = sid_unrestricted("S-1-5-18")?;
    let admins = sid_unrestricted("S-1-5-32-544")?;
    let installer =
        sid_unrestricted("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")?;
    let privileged = |sid| unsafe {
        EqualSid(sid, system.0) != 0
            || EqualSid(sid, admins.0) != 0
            || EqualSid(sid, installer.0) != 0
    };
    if owner.is_null() || acl.is_null() || !privileged(owner) {
        return Err(reject(format!(
            "installation ancestor is not administrator-owned: {}",
            ancestor.display()
        )));
    }
    for index in 0..unsafe { (*acl).AceCount as u32 } {
        let mut ace = null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 {
            return Err(last_error());
        }
        let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        if ace.Header.AceType == 0 && ace.Header.AceFlags as u32 & 8 == 0 {
            let sid = std::ptr::addr_of!(ace.SidStart).cast_mut().cast();
            if !privileged(sid) && permits_replacement(ace.Mask, ancestor.parent().is_none()) {
                let mut text = null_mut();
                let trustee = if unsafe { ConvertSidToStringSidW(sid, &mut text) } != 0 {
                    let text = LocalAllocation(text.cast());
                    unsafe { read_wide(text.0.cast()) }
                } else {
                    "unknown".into()
                };
                return Err(reject(format!(
                    "installation ancestor permits unprivileged replacement: path={}, sid={trustee}, mask={:#010x}, flags={:#04x}",
                    ancestor.display(),
                    ace.Mask,
                    ace.Header.AceFlags
                )));
            }
        }
    }
    Ok(())
}

fn permits_replacement(mut mask: u32, volume_root: bool) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, WRITE_DAC, WRITE_OWNER,
    };
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    unsafe { MapGenericMask(&mut mask, &mapping) };
    // A volume root cannot itself be deleted or renamed. Sandbox grants AU
    // Modify on C:\, which includes DELETE but not FILE_DELETE_CHILD. Still
    // reject rights that can replace its protected children or change its ACL.
    let replacement =
        FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | if volume_root { 0 } else { DELETE };
    mask & replacement != 0
}

fn sid_unrestricted(text: &str) -> Result<LocalAllocation> {
    let mut sid = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) } == 0 {
        return Err(last_error());
    }
    Ok(LocalAllocation(sid))
}

pub fn secure_directory(path: &Path, readable: bool) -> Result<()> {
    protected_ancestor(path)?;
    std::fs::create_dir_all(path)?;
    let sddl = if readable {
        "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"
    } else {
        "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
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
    if unsafe {
        SetFileSecurityW(
            path_wide(path).as_ptr(),
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor.0,
        )
    } == 0
    {
        return Err(last_error());
    }
    Ok(())
}

/// Persisted Windows OS signing floor stored in protected `%ProgramData%\Cage\maintenance\ownership.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OsSigningFloor {
    #[default]
    None,
    Authenticode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerInfo {
    pub spki_sha256: String,
    pub subject_cn: Option<String>,
}

/// Three-state Authenticode inspection result:
/// - `ConfirmedUnsigned` strictly when `WinVerifyTrust` returns `TRUST_E_NOSIGNATURE`.
/// - `TrustedPublisher` strictly when `WinVerifyTrust` returns `0` AND the leaf signer cert
///   extracted from the same open `hWVTStateData` (excluding timestamp countersigners) matches
///   `publishers` (when non-empty).
/// - `Failed` for all other errors (including offline revocation failures), never downgraded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticodeState {
    ConfirmedUnsigned,
    TrustedPublisher(SignerInfo),
    Failed(String),
}

unsafe fn extract_leaf_signer(state_data: HANDLE) -> std::result::Result<SignerInfo, String> {
    if state_data.is_null() {
        return Err("WinVerifyTrust state data handle missing".into());
    }
    let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
    if prov_data.is_null() {
        return Err("WTHelperProvDataFromStateData returned null".into());
    }
    // fCounterSigner = 0 explicitly selects the primary code signer and excludes timestamp countersigners.
    let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
    if signer.is_null() {
        return Err("Authenticode signer chain is empty".into());
    }
    let leaf = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if leaf.is_null() {
        return Err("Authenticode leaf certificate is missing".into());
    }
    let cert_ctx = unsafe { (*leaf).pCert };
    if cert_ctx.is_null() {
        return Err("Authenticode leaf CERT_CONTEXT is null".into());
    }
    let cert_info = unsafe { (*cert_ctx).pCertInfo };
    if cert_info.is_null() {
        return Err("Authenticode leaf CERT_INFO is null".into());
    }

    // DER-encode SubjectPublicKeyInfo directly from the verified leaf certificate and hash with SHA-256.
    let spki_ptr = unsafe { std::ptr::addr_of!((*cert_info).SubjectPublicKeyInfo) };
    let mut encoded_len = 0u32;
    let ok = unsafe {
        CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            X509_PUBLIC_KEY_INFO,
            spki_ptr.cast(),
            0,
            null(),
            null_mut(),
            &mut encoded_len,
        )
    };
    if ok == 0 || encoded_len == 0 || encoded_len > 64 * 1024 {
        return Err("failed to measure leaf SubjectPublicKeyInfo DER".into());
    }
    let mut encoded = vec![0u8; encoded_len as usize];
    let ok = unsafe {
        CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            X509_PUBLIC_KEY_INFO,
            spki_ptr.cast(),
            0,
            null(),
            encoded.as_mut_ptr().cast(),
            &mut encoded_len,
        )
    };
    if ok == 0 {
        return Err("failed to encode leaf SubjectPublicKeyInfo DER".into());
    }
    encoded.truncate(encoded_len as usize);
    let spki_sha256 = format!("{:x}", Sha256::digest(&encoded));

    let name_len = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null(),
            null_mut(),
            0,
        )
    };
    let subject_cn = if name_len > 1 && name_len <= 1024 {
        let mut buf = vec![0u16; name_len as usize];
        let written = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                buf.as_mut_ptr(),
                name_len,
            )
        };
        if written > 1 {
            Some(String::from_utf16_lossy(&buf[..(written as usize - 1)]))
        } else {
            None
        }
    } else {
        None
    };

    Ok(SignerInfo {
        spki_sha256,
        subject_cn,
    })
}

pub fn inspect_authenticode(
    path: &Path,
    publishers: &[WindowsPublisherPolicy],
) -> AuthenticodeState {
    if let Err(err) = inspect_directory(path) {
        return AuthenticodeState::Failed(err.to_string());
    }
    let name = path_wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        ..Default::default()
    };
    let mut trust = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            (&mut trust as *mut WINTRUST_DATA).cast(),
        )
    };
    let outcome = if result == 0 {
        match unsafe { extract_leaf_signer(trust.hWVTStateData) } {
            Ok(signer) => {
                if publishers.is_empty()
                    || publishers.iter().any(|policy| {
                        policy.spki_sha256.eq_ignore_ascii_case(&signer.spki_sha256)
                            && policy
                                .subject_cn
                                .as_deref()
                                .is_none_or(|cn| signer.subject_cn.as_deref() == Some(cn))
                    })
                {
                    AuthenticodeState::TrustedPublisher(signer)
                } else {
                    AuthenticodeState::Failed(format!(
                        "Authenticode signer SPKI {} is not in trusted windowsPublishers policy",
                        signer.spki_sha256
                    ))
                }
            }
            Err(reason) => AuthenticodeState::Failed(reason),
        }
    } else if result == TRUST_E_NOSIGNATURE {
        AuthenticodeState::ConfirmedUnsigned
    } else {
        AuthenticodeState::Failed(format!("Authenticode validation failed: {result:#x}"))
    };

    // Always close the WinVerifyTrust state handle after extracting signer info.
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            (&mut trust as *mut WINTRUST_DATA).cast(),
        );
    }
    outcome
}

/// Evaluate Windows Authenticode trust ratchet for a single executable.
/// Returns the resulting floor (`None` or `Authenticode`) or fails closed on downgrade/tampering.
pub fn evaluate_signing_floor(
    state: AuthenticodeState,
    floor: OsSigningFloor,
    expected: OsSigningLevel,
) -> Result<OsSigningFloor> {
    let require_signed =
        floor == OsSigningFloor::Authenticode || expected == OsSigningLevel::Authenticode;
    match state {
        AuthenticodeState::TrustedPublisher(_) => Ok(OsSigningFloor::Authenticode),
        AuthenticodeState::ConfirmedUnsigned => {
            if require_signed {
                Err(reject(
                    "Authenticode signature is required by installed signing floor or release manifest",
                ))
            } else {
                Ok(OsSigningFloor::None)
            }
        }
        AuthenticodeState::Failed(reason) => Err(reject(reason)),
    }
}

pub fn verify_signing_floor(
    path: &Path,
    floor: OsSigningFloor,
    expected: OsSigningLevel,
    publishers: &[WindowsPublisherPolicy],
) -> Result<OsSigningFloor> {
    evaluate_signing_floor(inspect_authenticode(path, publishers), floor, expected)
}

/// Verify OS Authenticode chain (used for third-party kernel drivers like `netfilter2.sys`).
pub fn verify_authenticode(path: &Path) -> Result<()> {
    match inspect_authenticode(path, &[]) {
        AuthenticodeState::TrustedPublisher(_) => Ok(()),
        AuthenticodeState::ConfirmedUnsigned => Err(reject("Authenticode signature missing")),
        AuthenticodeState::Failed(reason) => Err(reject(reason)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_generic_write_matches_its_specific_rights() {
        use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
        assert!(!permits_replacement(FILE_GENERIC_WRITE, false));
        assert!(!permits_replacement(0x4000_0000, false));
    }

    #[test]
    fn directory_replacement_permissions_are_still_rejected() {
        for mask in [0x1000_0000, 0x0001_0000, 0x0004_0000, 0x0008_0000, 0x40] {
            assert!(permits_replacement(mask, false), "mask {mask:#x}");
        }
    }

    fn descriptor_result(path: &str, entries: &str) -> Result<()> {
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide(&format!("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA){entries}")).as_ptr(),
                    1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let descriptor = LocalAllocation(descriptor);
        let (mut owner, mut defaulted, mut present, mut acl) = (null_mut(), 0, 0, null_mut());
        assert_ne!(
            unsafe { GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) },
            0
        );
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted)
            },
            0
        );
        validate_ancestor_descriptor(Path::new(path), owner, acl)
    }

    #[test]
    fn sandbox_volume_root_modify_does_not_allow_replacing_protected_children() {
        // Exact AU rights from the user's fresh Sandbox root (Modify = 0x1301bf).
        let entries = "(A;;0x1301bf;;;AU)(A;OICIIO;0x1301bf;;;AU)(A;;FRFX;;;BU)";
        descriptor_result(r"C:\", entries).unwrap();
        assert!(descriptor_result(r"C:\unprotected", entries).is_err());
        for right in ["FA", "GA", "WD", "WO", "0x40"] {
            let error = descriptor_result(r"C:\", &format!("(A;;{right};;;AU)")).unwrap_err();
            assert!(
                error.0.contains("path=C:\\, sid=S-1-5-11, mask="),
                "{error}"
            );
        }
        descriptor_result(r"C:\ProgramData", "(A;;GW;;;BU)(A;OICIIO;FA;;;CO)").unwrap();
    }

    #[test]
    fn fresh_default_install_paths_pass_preflight() {
        let name = format!("Cage-preflight-{}", uuid::Uuid::new_v4());
        let root = std::path::PathBuf::from(std::env::var_os("ProgramFiles").unwrap()).join(&name);
        let state = std::path::PathBuf::from(std::env::var_os("ProgramData").unwrap()).join(&name);
        // Read-only preflight; never create product directories or touch services.
        validate_install_root(&root, &state).unwrap();
    }

    #[test]
    fn launcher_copy_is_flushed_and_can_replace_previous_launcher() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("setup.exe");
        let target = directory.path().join("Cage.exe");
        std::fs::write(&source, b"first launcher").unwrap();
        publish_launcher(&source, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"first launcher");
        std::fs::write(&source, b"new launcher").unwrap();
        publish_launcher(&source, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new launcher");
    }

    #[test]
    fn signing_floor_ratchet_is_one_way_and_fail_closed() {
        let trusted = AuthenticodeState::TrustedPublisher(SignerInfo {
            spki_sha256: "a".repeat(64),
            subject_cn: Some("Cage".into()),
        });
        assert_eq!(
            evaluate_signing_floor(
                AuthenticodeState::ConfirmedUnsigned,
                OsSigningFloor::None,
                OsSigningLevel::None
            )
            .unwrap(),
            OsSigningFloor::None
        );
        assert_eq!(
            evaluate_signing_floor(trusted.clone(), OsSigningFloor::None, OsSigningLevel::None)
                .unwrap(),
            OsSigningFloor::Authenticode
        );
        assert!(
            evaluate_signing_floor(
                AuthenticodeState::ConfirmedUnsigned,
                OsSigningFloor::Authenticode,
                OsSigningLevel::None
            )
            .is_err()
        );
        assert!(
            evaluate_signing_floor(
                AuthenticodeState::ConfirmedUnsigned,
                OsSigningFloor::None,
                OsSigningLevel::Authenticode
            )
            .is_err()
        );
        assert!(
            evaluate_signing_floor(
                AuthenticodeState::Failed("revocation check offline".into()),
                OsSigningFloor::None,
                OsSigningLevel::None
            )
            .is_err()
        );
    }
}
