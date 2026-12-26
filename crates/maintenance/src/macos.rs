//! macOS application maintenance: authenticated download with per-hop redirect validation,
//! `0700` TOCTOU-safe staging, Security.framework identity inspection & one-way signing ratchet,
//! and atomic `renamex_np(RENAME_SWAP)` replacement of the complete `Cage.app`.
//!
//! The bundle is always replaced as a whole and never edited in place. The
//! network extension is activated by the new host through the system; this
//! module only reports whether the embedded extension changed.
use crate::{
    Result, reject,
    update::{
        HopKind, MACOS_ARM64, MACOS_ARM64_NO_EXTENSION, MAX_ENVELOPE_BYTES, MAX_REDIRECTS,
        OsSigningLevel, Platform, Release, RequestPolicy, UpdateError,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, c_char, c_int, c_void},
    fs,
    io::Read,
    net::{IpAddr, ToSocketAddrs},
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::null,
    time::{Duration, Instant},
};

pub const BUNDLE_ID: &str = "rs.cage.desktop";
pub const INSTALLER_BUNDLE_ID: &str = "rs.cage.installer";
/// Maintenance application nested in every complete application bundle; it has
/// its own bundle so the Dock and authorization prompts show its icon and name.
pub const MAINTENANCE_APP: &str = "Contents/Library/Helpers/Cage Updater.app";
const MAINTENANCE_EXECUTABLE: &str = "Contents/MacOS/installer";

/// Executable of the maintenance application within `app`.
pub fn maintenance_program(app: &Path) -> PathBuf {
    app.join(MAINTENANCE_APP).join(MAINTENANCE_EXECUTABLE)
}

const HOST_PROGRAM: &str = "Contents/MacOS/desktop";
const EXTENSION_PLIST: &str = "Contents/Library/SystemExtensions/rs.cage.desktop.network-extension.systemextension/Contents/Info.plist";
const MAX_BUNDLE_ENTRIES: usize = 20_000;
const MAX_BUNDLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Fixed hidden names used only when the application folder needs authorization.
const PRIVILEGED_INCOMING: &str = ".Cage-incoming.app";
const PRIVILEGED_PREVIOUS: &str = ".Cage-previous.app";

unsafe extern "C" {
    fn renamex_np(from: *const c_char, to: *const c_char, flags: u32) -> c_int;
    fn proc_listallpids(buffer: *mut c_void, size: c_int) -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, size: u32) -> c_int;
    fn access(path: *const c_char, mode: c_int) -> c_int;
    fn kill(pid: c_int, signal: c_int) -> c_int;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
    fn CFURLCreateFromFileSystemRepresentation(
        allocator: *const c_void,
        buffer: *const u8,
        buf_len: isize,
        is_directory: u8,
    ) -> *const c_void;
    fn CFStringCreateWithCString(
        alloc: *const c_void,
        c_str: *const c_char,
        encoding: u32,
    ) -> *const c_void;
    fn CFStringGetCString(
        the_string: *const c_void,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFDictionaryGetValue(the_dict: *const c_void, key: *const c_void) -> *const c_void;
    fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
    fn CFDataGetLength(the_data: *const c_void) -> isize;
    fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
    fn CFGetTypeID(cf: *const c_void) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFDataGetTypeID() -> usize;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecStaticCodeCreateWithPath(
        path: *const c_void,
        flags: u32,
        static_code: *mut *const c_void,
    ) -> i32;
    fn SecStaticCodeCheckValidity(
        static_code: *const c_void,
        flags: u32,
        requirement: *const c_void,
    ) -> i32;
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        information: *mut *const c_void,
    ) -> i32;
    fn SecRequirementCreateWithString(
        text: *const c_void,
        flags: u32,
        requirement: *mut *const c_void,
    ) -> i32;
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;
const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
const K_SEC_CS_CHECK_NESTED_CODE: u32 = 1 << 3;
const K_SEC_CS_STRICT_VALIDATE: u32 = 1 << 16;
const K_SEC_CODE_SIGNATURE_ADHOC: u32 = 0x0002;

struct CfOwned(*const c_void);
impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CFRelease(self.0);
            }
        }
    }
}

fn cf_string(text: &str) -> Result<CfOwned> {
    let cstr = CString::new(text).map_err(|_| reject("invalid CFString input"))?;
    let ptr =
        unsafe { CFStringCreateWithCString(null(), cstr.as_ptr(), K_CF_STRING_ENCODING_UTF8) };
    if ptr.is_null() {
        return Err(reject("CFStringCreateWithCString failed"));
    }
    Ok(CfOwned(ptr))
}

unsafe fn dict_get_string(dict: *const c_void, key: &str) -> Result<Option<String>> {
    let key_cf = cf_string(key)?;
    let val = unsafe { CFDictionaryGetValue(dict, key_cf.0) };
    if val.is_null() {
        return Ok(None);
    }
    if unsafe { CFGetTypeID(val) != CFStringGetTypeID() } {
        return Err(reject(format!(
            "signing info key '{key}' is not a CFString"
        )));
    }
    let mut buf = vec![0u8; 1024];
    let ok = unsafe {
        CFStringGetCString(
            val,
            buf.as_mut_ptr().cast(),
            buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        )
    };
    if ok == 0 {
        return Err(reject(format!("failed to decode CFString for '{key}'")));
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8(buf[..len].to_vec())
        .map(Some)
        .map_err(|_| reject(format!("non-UTF8 signing info '{key}'")))
}

unsafe fn dict_get_u32(dict: *const c_void, key: &str) -> Result<Option<u32>> {
    let key_cf = cf_string(key)?;
    let val = unsafe { CFDictionaryGetValue(dict, key_cf.0) };
    if val.is_null() {
        return Ok(None);
    }
    if unsafe { CFGetTypeID(val) != CFNumberGetTypeID() } {
        return Err(reject(format!(
            "signing info key '{key}' is not a CFNumber"
        )));
    }
    let mut num: i64 = 0;
    let ok =
        unsafe { CFNumberGetValue(val, K_CF_NUMBER_SINT64_TYPE, (&mut num as *mut i64).cast()) };
    if ok == 0 {
        return Err(reject(format!("failed to read CFNumber for '{key}'")));
    }
    Ok(Some(num as u32))
}

unsafe fn dict_get_data(dict: *const c_void, key: &str) -> Result<Option<Vec<u8>>> {
    let key_cf = cf_string(key)?;
    let val = unsafe { CFDictionaryGetValue(dict, key_cf.0) };
    if val.is_null() {
        return Ok(None);
    }
    if unsafe { CFGetTypeID(val) != CFDataGetTypeID() } {
        return Err(reject(format!("signing info key '{key}' is not CFData")));
    }
    let len = unsafe { CFDataGetLength(val) };
    if len <= 0 || len > 4096 {
        return Err(reject(format!("invalid CFData length for '{key}'")));
    }
    let ptr = unsafe { CFDataGetBytePtr(val) };
    if ptr.is_null() {
        return Err(reject(format!("null CFData bytes for '{key}'")));
    }
    Ok(Some(
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }.to_vec(),
    ))
}

fn c_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| reject("invalid path"))
}

fn check_host_ip_policy(
    url: &url::Url,
    policy: &RequestPolicy,
) -> std::result::Result<(), UpdateError> {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => policy.validate_resolved_ip(IpAddr::V4(v4))?,
        Some(url::Host::Ipv6(v6)) => policy.validate_resolved_ip(IpAddr::V6(v6))?,
        Some(url::Host::Domain(domain)) => {
            if policy.is_public_source() {
                let port = url.port_or_known_default().unwrap_or(443);
                if let Ok(addrs) = (domain, port).to_socket_addrs() {
                    for addr in addrs {
                        policy.validate_resolved_ip(addr.ip())?;
                    }
                }
            }
        }
        None => {
            return Err(UpdateError::InvalidPolicy("URL host is missing".into()));
        }
    }
    Ok(())
}

/// Resolve redirect hops manually using `/usr/bin/curl` with `--max-redirs 0` so every
/// redirect hop is validated against `RequestPolicy` before issuing the next request.
fn resolve_validated_hop(
    initial_url: &str,
    policy: &RequestPolicy,
    kind: HopKind,
) -> std::result::Result<url::Url, UpdateError> {
    let mut current = policy.validate_initial_url(initial_url, kind)?;
    for hop in 0..=MAX_REDIRECTS {
        check_host_ip_policy(&current, policy)?;
        let output = Command::new("/usr/bin/curl")
            .args([
                "-q",
                "--silent",
                "--show-error",
                "--head",
                "--max-redirs",
                "0",
                "--proto",
                "=https",
                "--connect-timeout",
                "15",
                "--max-time",
                "30",
                "--user-agent",
                "Cage Update/1",
                "--write-out",
                "%{http_code}\n%{redirect_url}",
                "--output",
                "/dev/null",
            ])
            .arg(current.as_str())
            .stdin(Stdio::null())
            .output()
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        if !output.status.success() {
            return Err(UpdateError::Network("update probe request failed".into()));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut lines = text.lines();
        let code: u16 = lines
            .next()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| UpdateError::Network("invalid HTTP status response".into()))?;
        let location = lines.next().unwrap_or("").trim();
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            if location.is_empty() {
                return Err(UpdateError::Network(
                    "redirect response missing Location header".into(),
                ));
            }
            current = policy.validate_redirect_hop(&current, location, kind, hop)?;
            continue;
        }
        if code == 200 {
            return Ok(current);
        }
        return Err(UpdateError::Network(format!(
            "update server returned HTTP {code}"
        )));
    }
    Err(UpdateError::Network("too many redirects".into()))
}

fn curl_no_redirect(limit: u64) -> Command {
    let mut command = Command::new("/usr/bin/curl");
    command
        .args([
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--max-redirs",
            "0",
            "--proto",
            "=https",
            "--connect-timeout",
            "15",
            "--speed-limit",
            "1",
            "--speed-time",
            "30",
            "--user-agent",
            "Cage Update/1",
            "--max-filesize",
        ])
        .arg(limit.to_string())
        .stdin(Stdio::null());
    command
}

pub fn fetch_update_metadata(
    url: &str,
    policy: &RequestPolicy,
) -> std::result::Result<Vec<u8>, UpdateError> {
    let resolved = resolve_validated_hop(url, policy, HopKind::Feed)?;
    check_host_ip_policy(&resolved, policy)?;
    let mut child = curl_no_redirect(MAX_ENVELOPE_BYTES as u64)
        .arg(resolved.as_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    let mut bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take((MAX_ENVELOPE_BYTES as u64) + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| UpdateError::Network(e.to_string()))?;
    }
    let status = child
        .wait()
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    if !status.success() {
        return Err(UpdateError::Network(
            "update metadata download failed".into(),
        ));
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(UpdateError::VerificationFailed(
            "update metadata exceeded signed size limit".into(),
        ));
    }
    Ok(bytes)
}

fn sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn validate(release: &Release) -> std::result::Result<(), UpdateError> {
    release.validate()?;
    if release.target != MACOS_ARM64.target {
        return Err(UpdateError::VerificationFailed(
            "update target does not match this installation".into(),
        ));
    }
    Ok(())
}

pub fn verify_download(release: &Release, path: &Path) -> std::result::Result<(), UpdateError> {
    validate(release)?;
    crate::inspect_directory(path).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    let metadata =
        fs::symlink_metadata(path).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    if !metadata.is_file() || metadata.len() != release.size {
        return Err(UpdateError::VerificationFailed(
            "download size mismatch".into(),
        ));
    }
    if sha256(path).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?
        != release.sha256.to_ascii_lowercase()
    {
        return Err(UpdateError::VerificationFailed(
            "download SHA-256 hash mismatch".into(),
        ));
    }
    Ok(())
}

pub fn download_release(
    release: &Release,
    source_url: &str,
    policy: &RequestPolicy,
    cache: &Path,
    mut progress: impl FnMut(u8),
) -> std::result::Result<PathBuf, UpdateError> {
    validate(release)?;
    crate::inspect_directory(cache).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    fs::create_dir_all(cache).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    let target = cache.join(format!("{}-{}", release.version, release.file));
    if target.exists() && verify_download(release, &target).is_ok() {
        progress(100);
        return Ok(target);
    }
    let resolved = resolve_validated_hop(source_url, policy, HopKind::Asset)?;
    check_host_ip_policy(&resolved, policy)?;

    let temporary = cache.join(format!("download-{}.partial", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut child = curl_no_redirect(release.size)
            .arg("--output")
            .arg(&temporary)
            .arg(resolved.as_str())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        let mut previous = 0;
        let status = loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| UpdateError::Network(e.to_string()))?
            {
                break status;
            }
            let size = fs::metadata(&temporary).map_or(0, |m| m.len());
            if size > release.size {
                let _ = child.kill();
                let _ = child.wait();
                return Err(UpdateError::VerificationFailed(
                    "download exceeded signed size limit".into(),
                ));
            }
            let percent = ((size * 99) / release.size) as u8;
            if percent != previous {
                previous = percent;
                progress(percent);
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        if !status.success() {
            return Err(UpdateError::Network("update download failed".into()));
        }
        verify_download(release, &temporary)?;
        fs::rename(&temporary, &target)
            .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
        progress(100);
        Ok(target.clone())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn plist_value(plist: &Path, key: &str) -> Result<String> {
    let output = Command::new("/usr/bin/plutil")
        .args(["-extract", key, "raw", "-o", "-"])
        .arg(plist)
        .stderr(Stdio::null())
        .output()?;
    let value = String::from_utf8(output.stdout).map_err(|_| reject("invalid bundle property"))?;
    if !output.status.success() || value.trim().is_empty() {
        return Err(reject(format!("missing bundle property {key}")));
    }
    Ok(value.trim().to_owned())
}

/// Release version of an application bundle, read without verifying its signature.
pub fn bundle_version(app: &Path) -> Result<String> {
    if plist_value(&app.join("Contents/Info.plist"), "CFBundleIdentifier")? != BUNDLE_ID {
        return Err(reject("unexpected application identifier"));
    }
    let version = plist_value(
        &app.join("Contents/Info.plist"),
        "CFBundleShortVersionString",
    )?;
    semver::Version::parse(&version).map_err(|_| reject("invalid application version"))?;
    Ok(version)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningIdentity {
    AdHoc,
    DeveloperId { team_id: String, notarized: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub version: String,
    pub extension_version: Option<u64>,
    pub signing: SigningIdentity,
    pub cdhash: Vec<u8>,
}

impl Bundle {
    pub fn cdhash_hex(&self) -> String {
        let mut out = String::with_capacity(self.cdhash.len() * 2);
        for b in &self.cdhash {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }
}

/// Inspect a macOS bundle's code signing identity via Security.framework without relying on
/// `codesign --display` stderr parsing. Only an explicit `kSecCodeSignatureAdhoc` flag
/// classifies as `AdHoc`; any invalid or unrecognized signature returns an error.
pub fn inspect_bundle_signing(
    bundle_path: &Path,
    expected_identifier: &str,
) -> Result<(SigningIdentity, Vec<u8>)> {
    crate::inspect_directory(bundle_path)?;
    let path_bytes = bundle_path.as_os_str().as_bytes();
    let cf_url = unsafe {
        CFURLCreateFromFileSystemRepresentation(
            null(),
            path_bytes.as_ptr(),
            path_bytes.len() as isize,
            1,
        )
    };
    if cf_url.is_null() {
        return Err(reject("failed to create CFURL for bundle"));
    }
    let cf_url = CfOwned(cf_url);

    let mut static_code_ptr = null();
    let status = unsafe { SecStaticCodeCreateWithPath(cf_url.0, 0, &mut static_code_ptr) };
    if status != 0 || static_code_ptr.is_null() {
        return Err(reject(format!(
            "SecStaticCodeCreateWithPath failed: {status}"
        )));
    }
    let static_code = CfOwned(static_code_ptr);

    let valid = unsafe {
        SecStaticCodeCheckValidity(
            static_code.0,
            K_SEC_CS_CHECK_NESTED_CODE | K_SEC_CS_STRICT_VALIDATE,
            null(),
        )
    };
    if valid != 0 {
        return Err(reject(format!(
            "application code signature validation failed: {valid}"
        )));
    }

    let mut info_ptr = null();
    let status = unsafe {
        SecCodeCopySigningInformation(static_code.0, K_SEC_CS_SIGNING_INFORMATION, &mut info_ptr)
    };
    if status != 0 || info_ptr.is_null() {
        return Err(reject(format!(
            "SecCodeCopySigningInformation failed: {status}"
        )));
    }
    let info = CfOwned(info_ptr);

    let identifier = unsafe { dict_get_string(info.0, "identifier")? };
    if identifier.as_deref() != Some(expected_identifier) {
        return Err(reject(format!(
            "unexpected signing identifier: expected {expected_identifier}, got {identifier:?}"
        )));
    }
    let cdhash = unsafe { dict_get_data(info.0, "unique")? }
        .ok_or_else(|| reject("code signature CDHash ('unique') missing"))?;
    let flags = unsafe { dict_get_u32(info.0, "flags")? }
        .ok_or_else(|| reject("code signature flags missing"))?;

    if (flags & K_SEC_CODE_SIGNATURE_ADHOC) != 0 {
        return Ok((SigningIdentity::AdHoc, cdhash));
    }

    // Non-ad-hoc bundles MUST satisfy Apple Developer ID Application anchor + leaf certificate
    // requirement and carry a valid 10-character Apple Team ID.
    let req_str = cf_string(
        "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
    )?;
    let mut req_ptr = null();
    let req_status = unsafe { SecRequirementCreateWithString(req_str.0, 0, &mut req_ptr) };
    if req_status != 0 || req_ptr.is_null() {
        return Err(reject("failed to construct Apple Developer ID requirement"));
    }
    let req = CfOwned(req_ptr);
    let dev_id_ok = unsafe { SecStaticCodeCheckValidity(static_code.0, 0, req.0) };
    if dev_id_ok != 0 {
        return Err(reject(format!(
            "non-ad-hoc signature does not satisfy Apple Developer ID anchor: {dev_id_ok}"
        )));
    }
    let team_id = unsafe { dict_get_string(info.0, "teamid")? }
        .ok_or_else(|| reject("Developer ID signature missing team identifier"))?;
    if team_id.len() != 10
        || !team_id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(reject(format!("invalid Apple Team ID: {team_id}")));
    }

    let notarized = Command::new("/usr/bin/xcrun")
        .args(["stapler", "validate"])
        .arg(bundle_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    Ok((SigningIdentity::DeveloperId { team_id, notarized }, cdhash))
}

/// Only the extension-free package omits the entire SystemExtensions directory.
/// Reject damaged bundles instead of silently selecting another update channel.
pub fn update_platform(app: &Path) -> Result<Platform> {
    match fs::symlink_metadata(app.join("Contents/Library/SystemExtensions")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(MACOS_ARM64_NO_EXTENSION),
        Err(e) => Err(e.into()),
        Ok(dir) if dir.is_dir() && app.join(EXTENSION_PLIST).is_file() => Ok(MACOS_ARM64),
        Ok(_) => Err(reject("incomplete network extension bundle")),
    }
}

/// Verify the complete, nested code signature and read the structured identity used for updates.
pub fn inspect_application(app: &Path) -> Result<Bundle> {
    crate::inspect_directory(app)?;
    let version = bundle_version(app)?;
    let extension_version = if update_platform(app)? == MACOS_ARM64 {
        Some(
            plist_value(&app.join(EXTENSION_PLIST), "CFBundleVersion")?
                .parse()
                .map_err(|_| reject("invalid network extension version"))?,
        )
    } else {
        None
    };
    let (signing, cdhash) = inspect_bundle_signing(app, BUNDLE_ID)?;
    Ok(Bundle {
        version,
        extension_version,
        signing,
        cdhash,
    })
}

/// Result of comparing a verified candidate with the installed application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub previous: Bundle,
    pub next: Bundle,
}

impl Change {
    /// A new extension is activated only when its bundle version increases.
    pub fn extension(&self) -> bool {
        self.next.extension_version > self.previous.extension_version
    }
}

pub fn compare(previous: Bundle, next: Bundle, release: &Release) -> Result<Change> {
    if next.version != release.version {
        return Err(reject("application version does not match the release"));
    }
    // Enforce signed manifest osSigning commitment.
    match release.os_signing {
        OsSigningLevel::DeveloperId
            if !matches!(next.signing, SigningIdentity::DeveloperId { .. }) =>
        {
            return Err(reject(
                "release requires Developer ID signing, but candidate is ad-hoc",
            ));
        }
        OsSigningLevel::DeveloperIdNotarized
            if !matches!(
                next.signing,
                SigningIdentity::DeveloperId {
                    notarized: true,
                    ..
                }
            ) =>
        {
            return Err(reject("release requires notarized Developer ID signing"));
        }
        _ => {}
    }
    // Enforce one-way runtime OS signing ratchet (never downgrade Developer ID -> ad-hoc or switch team).
    match (&previous.signing, &next.signing) {
        (SigningIdentity::AdHoc, _) => {}
        (
            SigningIdentity::DeveloperId {
                team_id: prev_team,
                notarized: prev_notarized,
            },
            SigningIdentity::DeveloperId {
                team_id: next_team,
                notarized: next_notarized,
            },
        ) => {
            if prev_team != next_team {
                return Err(reject("application publisher Team ID changed"));
            }
            if *prev_notarized && !*next_notarized {
                return Err(reject("application notarization cannot be downgraded"));
            }
        }
        (SigningIdentity::DeveloperId { .. }, SigningIdentity::AdHoc) => {
            return Err(reject(
                "cannot downgrade Developer ID signed application to ad-hoc",
            ));
        }
    }
    let platform = if previous.extension_version.is_some() {
        MACOS_ARM64
    } else {
        MACOS_ARM64_NO_EXTENSION
    };
    if release.file != platform.file
        || previous.extension_version.is_some() != next.extension_version.is_some()
    {
        return Err(reject(
            "application update cannot change the network extension variant",
        ));
    }
    if next.extension_version < previous.extension_version {
        return Err(reject("network extension cannot be downgraded"));
    }
    Ok(Change { previous, next })
}

/// Copy the authenticated archive into a private `0700` staging directory, re-verify its
/// SHA-256 to eliminate cache TOCTOU, extract, and enforce entry/byte/no-link limits.
pub fn stage(release: &Release, archive: &Path, staging: &Path) -> Result<PathBuf> {
    verify_download(release, archive)?;
    crate::inspect_directory(staging)?;
    fs::DirBuilder::new().mode(0o700).create(staging)?;

    let owned_archive = staging.join(".archive.tar.gz");
    fs::copy(archive, &owned_archive)?;
    verify_download(release, &owned_archive)?;

    let status = Command::new("/usr/bin/tar")
        .args(["-x", "-z", "--no-same-owner", "-f"])
        .arg(&owned_archive)
        .arg("-C")
        .arg(staging)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    let _ = fs::remove_file(&owned_archive);
    if !status.success() {
        return Err(reject("application archive cannot be extracted"));
    }
    let entries = fs::read_dir(staging)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    if entries != ["Cage.app"] {
        return Err(reject("archive must contain exactly Cage.app"));
    }
    let app = staging.join("Cage.app");
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    reject_links_bounded(&app, &mut entry_count, &mut total_bytes)?;
    if !maintenance_program(&app).is_file() || !app.join(HOST_PROGRAM).is_file() {
        return Err(reject("application bundle is incomplete"));
    }
    Ok(app)
}

/// Bundles are delivered without links and within strict entry/size bounds.
fn reject_links_bounded(path: &Path, count: &mut usize, total_bytes: &mut u64) -> Result<()> {
    *count = count
        .checked_add(1)
        .ok_or_else(|| reject("archive entry count overflow"))?;
    if *count > MAX_BUNDLE_ENTRIES {
        return Err(reject("archive exceeds maximum permitted file entries"));
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            reject_links_bounded(&entry?.path(), count, total_bytes)?;
        }
        Ok(())
    } else if metadata.is_file() {
        *total_bytes = total_bytes
            .checked_add(metadata.len())
            .ok_or_else(|| reject("archive total size overflow"))?;
        if *total_bytes > MAX_BUNDLE_BYTES {
            return Err(reject("archive exceeds maximum uncompressed size limit"));
        }
        Ok(())
    } else {
        Err(reject("archive contains links or special files"))
    }
}

/// Atomically exchange two paths on the same volume; neither path is ever missing.
pub fn exchange(first: &Path, second: &Path) -> Result<()> {
    const RENAME_SWAP: u32 = 0x2;
    let (first, second) = (c_path(first)?, c_path(second)?);
    if unsafe { renamex_np(first.as_ptr(), second.as_ptr(), RENAME_SWAP) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub fn writable(directory: &Path) -> bool {
    const W_OK: c_int = 2;
    c_path(directory).is_ok_and(|path| unsafe { access(path.as_ptr(), W_OK) } == 0)
}

/// Run a fixed privileged helper command via AppleScript; paths are passed strictly via `argv`
/// and quoted by AppleScript, never interpolated into the script text.
fn authorized(command_parts: &[&str], args: &[&str]) -> Result<()> {
    let mut script = String::from("on run argv\ndo shell script ");
    script.push_str(&command_parts.join(" & \" \" & "));
    script.push_str(" with administrator privileges\nend run");
    let output = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(script)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    if String::from_utf8_lossy(&output.stderr).contains("-128") {
        return Err(reject("authorization-cancelled"));
    }
    Err(reject("authorized application replacement failed"))
}

/// Executed under administrator privileges by `Cage Updater.app --privileged-swap`.
/// Copies `candidate` onto the same volume as `installed`, re-verifies signature & CDHash,
/// and atomically swaps via `renamex_np(RENAME_SWAP)` so `/Applications/Cage.app` is never missing.
pub fn privileged_swap(
    candidate: &Path,
    installed: &Path,
    expected_cdhash_hex: &str,
) -> Result<()> {
    if installed.parent() != Some(Path::new("/Applications"))
        || installed.extension().is_none_or(|e| e != "app")
    {
        return Err(reject("invalid privileged target application path"));
    }
    crate::inspect_directory(candidate)?;
    crate::inspect_directory(installed)?;

    let parent = installed.parent().unwrap();
    let incoming = parent.join(PRIVILEGED_INCOMING);
    let previous = parent.join(PRIVILEGED_PREVIOUS);
    if incoming.exists() {
        fs::remove_dir_all(&incoming)?;
    }
    if previous.exists() {
        fs::remove_dir_all(&previous)?;
    }

    let copied = Command::new("/usr/bin/ditto")
        .arg(candidate)
        .arg(&incoming)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !copied.success() {
        let _ = fs::remove_dir_all(&incoming);
        return Err(reject("privileged copy of candidate bundle failed"));
    }

    let mut count = 0usize;
    let mut bytes = 0u64;
    if let Err(err) = reject_links_bounded(&incoming, &mut count, &mut bytes) {
        let _ = fs::remove_dir_all(&incoming);
        return Err(err);
    }
    let inspected = match inspect_application(&incoming) {
        Ok(b) => b,
        Err(err) => {
            let _ = fs::remove_dir_all(&incoming);
            return Err(err);
        }
    };
    if !inspected
        .cdhash_hex()
        .eq_ignore_ascii_case(expected_cdhash_hex)
    {
        let _ = fs::remove_dir_all(&incoming);
        return Err(reject(
            "privileged candidate CDHash changed before atomic swap",
        ));
    }

    // Atomic same-volume exchange: `installed` becomes new, `incoming` becomes old.
    exchange(&incoming, installed)?;
    // Park the previous bundle at `.Cage-previous.app` for rollback/recovery.
    fs::rename(&incoming, &previous)?;
    Ok(())
}

/// Executed under administrator privileges by `Cage Updater.app --privileged-restore`.
/// Atomically swaps `previous` back into `installed` using `renamex_np(RENAME_SWAP)`.
pub fn privileged_restore(installed: &Path, previous: &Path) -> Result<()> {
    if installed.parent() != Some(Path::new("/Applications"))
        || previous.parent() != Some(Path::new("/Applications"))
    {
        return Err(reject("invalid privileged restore paths"));
    }
    crate::inspect_directory(installed)?;
    crate::inspect_directory(previous)?;
    exchange(previous, installed)?;
    let incoming = installed.parent().unwrap().join(PRIVILEGED_INCOMING);
    if incoming.exists() {
        let _ = fs::remove_dir_all(&incoming);
    }
    let _ = fs::rename(previous, &incoming);
    Ok(())
}

/// Replace the application through authorization using our verified maintenance helper's
/// atomic `renamex_np(RENAME_SWAP)` path. Returns the location of the previous application.
pub fn authorized_replace(
    candidate: &Path,
    installed: &Path,
    helper_executable: &Path,
    expected_cdhash_hex: &str,
) -> Result<PathBuf> {
    let parent = installed
        .parent()
        .ok_or_else(|| reject("invalid application path"))?;
    let previous = parent.join(PRIVILEGED_PREVIOUS);
    let helper_str = helper_executable
        .to_str()
        .ok_or_else(|| reject("non-UTF8 helper path"))?;
    let cand_str = candidate
        .to_str()
        .ok_or_else(|| reject("non-UTF8 candidate path"))?;
    let inst_str = installed
        .to_str()
        .ok_or_else(|| reject("non-UTF8 installed path"))?;
    authorized(
        &[
            "quoted form of item 1 of argv",
            "\"--privileged-swap\"",
            "quoted form of item 2 of argv",
            "quoted form of item 3 of argv",
            "quoted form of item 4 of argv",
        ],
        &[helper_str, cand_str, inst_str, expected_cdhash_hex],
    )?;
    Ok(previous)
}

/// Undo `authorized_replace` atomically via `renamex_np(RENAME_SWAP)`.
pub fn authorized_restore(
    installed: &Path,
    previous: &Path,
    helper_executable: &Path,
) -> Result<()> {
    let helper_str = helper_executable
        .to_str()
        .ok_or_else(|| reject("non-UTF8 helper path"))?;
    let inst_str = installed
        .to_str()
        .ok_or_else(|| reject("non-UTF8 installed path"))?;
    let prev_str = previous
        .to_str()
        .ok_or_else(|| reject("non-UTF8 previous path"))?;
    authorized(
        &[
            "quoted form of item 1 of argv",
            "\"--privileged-restore\"",
            "quoted form of item 2 of argv",
            "quoted form of item 3 of argv",
        ],
        &[helper_str, inst_str, prev_str],
    )
}

/// Keep one previous application outside the application folder for manual recovery.
pub fn retain_previous(previous: &Path, version: &str) -> Result<()> {
    let directory = support_directory()?.join("previous");
    fs::create_dir_all(&directory)?;
    for entry in fs::read_dir(&directory)? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "app") {
            fs::remove_dir_all(path)?;
        }
    }
    let target = directory.join(format!("Cage-{version}.app"));
    if fs::rename(previous, &target).is_err() {
        fs::remove_dir_all(previous)?;
    }
    Ok(())
}

fn executable_running(executable: &Path) -> Result<bool> {
    let mut pids = vec![0 as c_int; 16384];
    let count = unsafe {
        proc_listallpids(
            pids.as_mut_ptr().cast(),
            (pids.len() * size_of::<c_int>()) as c_int,
        )
    };
    if count < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let expected = executable.as_os_str().as_bytes();
    let mut buffer = [0u8; 4096];
    Ok(pids[..(count as usize).min(pids.len())].iter().any(|pid| {
        let length = unsafe { proc_pidpath(*pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
        length > 0 && &buffer[..length as usize] == expected
    }))
}

/// Ask the running host to exit through its single-instance channel and wait for
/// every process of the installed host executable to end.
pub fn request_exit(app: &Path, timeout: Duration) -> Result<()> {
    let executable = app.join(HOST_PROGRAM);
    if executable_running(&executable)? {
        notify(app, "--maintenance-exit")?;
    }
    let deadline = Instant::now() + timeout;
    while executable_running(&executable)? {
        if Instant::now() >= deadline {
            return Err(reject("application did not exit"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Deliver a maintenance signal to the running host; exits at once if none runs.
pub fn notify(app: &Path, signal: &str) -> Result<()> {
    Command::new(app.join(HOST_PROGRAM))
        .arg(signal)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(())
}

/// Invoke `desktop ctl` of the given application and parse its JSON output.
pub fn control(app: &Path, arguments: &[&str]) -> Result<serde_json::Value> {
    let output = Command::new(app.join(HOST_PROGRAM))
        .arg("ctl")
        .args(arguments)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(reject(format!(
            "ctl {}: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub fn launch(app: &Path) -> Result<()> {
    let status = Command::new("/usr/bin/open")
        .arg(app)
        .stdin(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(reject("application launch failed"));
    }
    Ok(())
}

fn support_directory() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| reject("HOME unavailable"))?;
    Ok(PathBuf::from(home)
        .join("Library/Application Support")
        .join(BUNDLE_ID))
}

/// Canonical temporary directory; `/var` itself is a link on macOS.
pub fn temporary_directory() -> Result<PathBuf> {
    Ok(fs::canonicalize(std::env::temp_dir())?)
}

/// Copy the maintenance application out of the bundle it is about to replace, verify its
/// bundle identifier (`rs.cage.installer`) and matching signing identity against the host,
/// and return its executable path.
pub fn prepare_maintenance_program(app: &Path) -> Result<PathBuf> {
    let (host_signing, _) = inspect_bundle_signing(app, BUNDLE_ID)?;
    let source = app.join(MAINTENANCE_APP);
    let directory =
        temporary_directory()?.join(format!("Cage-maintenance-{}", uuid::Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&directory)?;
    let target = directory.join(source.file_name().unwrap());
    let result = (|| {
        let copied = Command::new("/usr/bin/ditto")
            .arg(&source)
            .arg(&target)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !copied.success() {
            return Err(reject("failed to copy maintenance program"));
        }
        if plist_value(&target.join("Contents/Info.plist"), "CFBundleIdentifier")?
            != INSTALLER_BUNDLE_ID
        {
            return Err(reject("maintenance program bundle identifier mismatch"));
        }
        let (helper_signing, _) = inspect_bundle_signing(&target, INSTALLER_BUNDLE_ID)?;
        // Helper must share the exact signing identity (Team ID / AdHoc) as the installed host.
        match (&host_signing, &helper_signing) {
            (SigningIdentity::AdHoc, SigningIdentity::AdHoc) => {}
            (
                SigningIdentity::DeveloperId { team_id: a, .. },
                SigningIdentity::DeveloperId { team_id: b, .. },
            ) if a == b => {}
            _ => {
                return Err(reject(
                    "maintenance program signing identity does not match host application",
                ));
            }
        }
        Ok(target.join(MAINTENANCE_EXECUTABLE))
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&directory);
    }
    result
}

/// Interrupted-update record; the new host reads it to resume a paused backend or inspect state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Journal {
    pub owner: u32,
    pub application: PathBuf,
    pub backend_stopped: bool,
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub previous: Option<PathBuf>,
}

impl Journal {
    fn path() -> Result<PathBuf> {
        Ok(support_directory()?.join("maintenance/update.json"))
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path()?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path.parent().unwrap())?;
        crate::transaction::write_json(&path, self)
    }

    pub fn clear() -> Result<()> {
        match fs::remove_file(Self::path()?) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// A record whose maintenance process no longer runs.
    pub fn interrupted() -> Result<Option<Self>> {
        const ESRCH: i32 = 3;
        let path = Self::path()?;
        let bytes = match crate::update::read_bounded_file(&path, 64 * 1024) {
            Ok(bytes) => bytes,
            Err(_) if !path.exists() => return Ok(None),
            Err(error) => return Err(error),
        };
        let journal: Self = serde_json::from_slice(&bytes)?;
        let alive = unsafe { kill(journal.owner as c_int, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() != Some(ESRCH);
        Ok((!alive).then_some(journal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(version: &str, extension_version: u64, signing: SigningIdentity) -> Bundle {
        Bundle {
            version: version.into(),
            extension_version: Some(extension_version),
            signing,
            cdhash: vec![0xaa; 20],
        }
    }

    fn release(os_signing: OsSigningLevel) -> Release {
        Release {
            channel: "stable".into(),
            release_seq: 10,
            version: "1.2.0".into(),
            published_at: "2026-12-08T12:00:00Z".into(),
            expires_at: "2027-06-08T12:00:00Z".into(),
            minimum_version: "1.0.0".into(),
            notes: String::new(),
            release_url: "https://github.com/a/b/releases/tag/v1.2.0".into(),
            target: MACOS_ARM64.target.into(),
            format: MACOS_ARM64.format.into(),
            runtime_protocol: 1,
            file: MACOS_ARM64.file.into(),
            url: "https://github.com/a/b/releases/download/v1.2.0/cage-macos-aarch64-app.tar.gz"
                .into(),
            mirrors: Vec::new(),
            size: 1,
            sha256: "a".repeat(64),
            os_signing,
        }
    }

    #[test]
    fn select_only_the_installed_variant_and_reject_incomplete_extensions() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path();
        fs::create_dir_all(app.join("Contents/Library")).unwrap();
        assert_eq!(update_platform(app).unwrap(), MACOS_ARM64_NO_EXTENSION);
        let plist = app.join(EXTENSION_PLIST);
        fs::create_dir_all(plist.parent().unwrap()).unwrap();
        assert!(update_platform(app).is_err());
        fs::write(plist, b"fixture").unwrap();
        assert_eq!(update_platform(app).unwrap(), MACOS_ARM64);
    }

    #[test]
    fn extension_free_update_requires_matching_archive_and_bundles() {
        let full = release(OsSigningLevel::AdHoc);
        let mut plain = full.clone();
        plain.file = MACOS_ARM64_NO_EXTENSION.file.into();
        plain.url = full.url.replace(&full.file, &plain.file);
        plain.validate().unwrap();
        let prev = bundle("1.1.0", 1, SigningIdentity::AdHoc);
        let next = bundle("1.2.0", 2, SigningIdentity::AdHoc);
        let prev_plain = Bundle {
            extension_version: None,
            ..prev.clone()
        };
        let next_plain = Bundle {
            extension_version: None,
            ..next.clone()
        };
        let change = compare(prev_plain.clone(), next_plain.clone(), &plain).unwrap();
        assert!(!change.extension());
        assert!(compare(prev_plain.clone(), next_plain.clone(), &full).is_err());
        assert!(compare(prev.clone(), next.clone(), &plain).is_err());
        assert!(compare(prev, next_plain, &full).is_err());
        assert!(compare(prev_plain, next, &plain).is_err());
    }

    #[test]
    fn extension_is_replaced_only_when_its_version_increases() {
        let rel = release(OsSigningLevel::AdHoc);
        let same = compare(
            bundle("1.0.0", 5, SigningIdentity::AdHoc),
            bundle("1.2.0", 5, SigningIdentity::AdHoc),
            &rel,
        )
        .unwrap();
        assert!(!same.extension());
        let newer = compare(
            bundle("1.0.0", 5, SigningIdentity::AdHoc),
            bundle("1.2.0", 6, SigningIdentity::AdHoc),
            &rel,
        )
        .unwrap();
        assert!(newer.extension());
        assert!(
            compare(
                bundle("1.0.0", 5, SigningIdentity::AdHoc),
                bundle("1.2.0", 4, SigningIdentity::AdHoc),
                &rel
            )
            .is_err()
        );
    }

    #[test]
    fn signing_ratchet_permits_one_way_upgrade_and_blocks_downgrade() {
        let dev_a = SigningIdentity::DeveloperId {
            team_id: "TEAMAAAAAA".into(),
            notarized: false,
        };
        let dev_a_notarized = SigningIdentity::DeveloperId {
            team_id: "TEAMAAAAAA".into(),
            notarized: true,
        };
        let dev_b = SigningIdentity::DeveloperId {
            team_id: "TEAMBBBBBB".into(),
            notarized: true,
        };

        // AdHoc -> DeveloperId allowed.
        assert!(
            compare(
                bundle("1.0.0", 5, SigningIdentity::AdHoc),
                bundle("1.2.0", 5, dev_a.clone()),
                &release(OsSigningLevel::DeveloperId),
            )
            .is_ok()
        );
        // DeveloperId -> AdHoc rejected.
        assert!(
            compare(
                bundle("1.0.0", 5, dev_a.clone()),
                bundle("1.2.0", 5, SigningIdentity::AdHoc),
                &release(OsSigningLevel::AdHoc),
            )
            .is_err()
        );
        // DeveloperId(A) -> DeveloperId(B) rejected.
        assert!(
            compare(
                bundle("1.0.0", 5, dev_a.clone()),
                bundle("1.2.0", 5, dev_b),
                &release(OsSigningLevel::DeveloperIdNotarized),
            )
            .is_err()
        );
        // Notarized -> non-notarized rejected.
        assert!(
            compare(
                bundle("1.0.0", 5, dev_a_notarized.clone()),
                bundle("1.2.0", 5, dev_a),
                &release(OsSigningLevel::DeveloperId),
            )
            .is_err()
        );
        // Manifest demanding DeveloperId rejects AdHoc even from AdHoc host.
        assert!(
            compare(
                bundle("1.0.0", 5, SigningIdentity::AdHoc),
                bundle("1.2.0", 5, SigningIdentity::AdHoc),
                &release(OsSigningLevel::DeveloperId),
            )
            .is_err()
        );
        // Same team notarized -> notarized succeeds.
        assert!(
            compare(
                bundle("1.0.0", 5, dev_a_notarized.clone()),
                bundle("1.2.0", 5, dev_a_notarized),
                &release(OsSigningLevel::DeveloperIdNotarized),
            )
            .is_ok()
        );
    }

    #[test]
    fn exchange_swaps_complete_directories() {
        let root = fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        let (installed, incoming) = (root.join("Cage.app"), root.join("incoming/Cage.app"));
        fs::create_dir_all(&installed).unwrap();
        fs::create_dir_all(&incoming).unwrap();
        fs::write(installed.join("version"), "old").unwrap();
        fs::write(incoming.join("version"), "new").unwrap();
        exchange(&incoming, &installed).unwrap();
        assert_eq!(
            fs::read_to_string(installed.join("version")).unwrap(),
            "new"
        );
        assert_eq!(fs::read_to_string(incoming.join("version")).unwrap(), "old");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn staged_archive_must_be_one_application_without_links() {
        let root = fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        let source = root.join("source");
        fs::create_dir_all(source.join("Cage.app/Contents/MacOS")).unwrap();
        let app = source.join("Cage.app");
        for program in [maintenance_program(&app), app.join(HOST_PROGRAM)] {
            fs::create_dir_all(program.parent().unwrap()).unwrap();
            fs::write(program, "binary").unwrap();
        }
        let archive = |name: &str| {
            let path = root.join(name);
            assert!(
                Command::new("/usr/bin/tar")
                    .arg("-czf")
                    .arg(&path)
                    .arg("-C")
                    .arg(&source)
                    .arg(".")
                    .status()
                    .unwrap()
                    .success()
            );
            let mut rel = release(OsSigningLevel::AdHoc);
            rel.size = fs::metadata(&path).unwrap().len();
            rel.sha256 = sha256(&path).unwrap();
            (path, rel)
        };
        let (path, signed) = archive("valid.tar.gz");
        let app = stage(&signed, &path, &root.join("staged-valid")).unwrap();
        assert!(app.join(HOST_PROGRAM).is_file());
        let mut tampered = signed.clone();
        tampered.sha256 = "b".repeat(64);
        assert!(stage(&tampered, &path, &root.join("staged-tampered")).is_err());
        std::os::unix::fs::symlink("/etc", source.join("Cage.app/Contents/link")).unwrap();
        let (path, signed) = archive("link.tar.gz");
        assert!(stage(&signed, &path, &root.join("staged-link")).is_err());
        fs::remove_file(source.join("Cage.app/Contents/link")).unwrap();
        fs::write(source.join("extra"), "").unwrap();
        let (path, signed) = archive("extra.tar.gz");
        assert!(stage(&signed, &path, &root.join("staged-extra")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
