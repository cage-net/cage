use super::*;
use crate::update::{
    HopKind, MAX_ENVELOPE_BYTES, MAX_REDIRECTS, Release, RequestPolicy, UpdateError,
    WindowsPublisherPolicy,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use windows_sys::Win32::{
    Networking::WinHttp::*,
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW,
        INVALID_FILE_ATTRIBUTES,
    },
};

const PARTIAL_TTL: Duration = Duration::from_secs(24 * 60 * 60);

struct Internet(*mut c_void);
impl Drop for Internet {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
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

fn query_location_header(request: *mut c_void) -> std::result::Result<String, UpdateError> {
    let mut byte_len = 0u32;
    unsafe {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_LOCATION,
            null(),
            null_mut(),
            &mut byte_len,
            null_mut(),
        );
    }
    if byte_len == 0 || byte_len > 8192 {
        return Err(UpdateError::Network(
            "redirect response missing valid Location header".into(),
        ));
    }
    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    if unsafe {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_LOCATION,
            null(),
            buf.as_mut_ptr().cast(),
            &mut byte_len,
            null_mut(),
        )
    } == 0
    {
        return Err(UpdateError::Network(format!(
            "failed to read redirect Location header: {}",
            last_error()
        )));
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

fn fetch(
    initial_url: &str,
    policy: &RequestPolicy,
    kind: HopKind,
    limit: u64,
    mut consume: impl FnMut(&[u8]) -> std::result::Result<(), UpdateError>,
) -> std::result::Result<(), UpdateError> {
    let mut current_url = policy.validate_initial_url(initial_url, kind)?;

    let session = unsafe {
        WinHttpOpen(
            wide("Cage Update/1").as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        )
    };
    if session.is_null() {
        return Err(UpdateError::Network(last_error().to_string()));
    }
    let session = Internet(session);
    if unsafe { WinHttpSetTimeouts(session.0, 10_000, 10_000, 30_000, 30_000) } == 0 {
        return Err(UpdateError::Network(last_error().to_string()));
    }

    let mut hop = 0usize;
    loop {
        check_host_ip_policy(&current_url, policy)?;
        let host = current_url
            .host_str()
            .ok_or_else(|| UpdateError::InvalidPolicy("URL host is missing".into()))?;
        let port = current_url.port_or_known_default().unwrap_or(443);

        let connection = unsafe { WinHttpConnect(session.0, wide(host).as_ptr(), port, 0) };
        if connection.is_null() {
            return Err(UpdateError::Network(last_error().to_string()));
        }
        let connection = Internet(connection);

        let path = match current_url.query() {
            Some(query) => format!("{}?{query}", current_url.path()),
            None => current_url.path().into(),
        };
        let request = unsafe {
            WinHttpOpenRequest(
                connection.0,
                wide("GET").as_ptr(),
                wide(&path).as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if request.is_null() {
            return Err(UpdateError::Network(last_error().to_string()));
        }
        let request = Internet(request);

        // Disable automatic redirects so every hop is validated by RequestPolicy.
        let redirect_never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if unsafe {
            WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_REDIRECT_POLICY,
                (&redirect_never as *const u32).cast(),
                size_of::<u32>() as u32,
            )
        } == 0
        {
            return Err(UpdateError::Network(last_error().to_string()));
        }

        // Disable cookies and automatic NTLM/Negotiate credential forwarding.
        let disable_cookies = WINHTTP_DISABLE_COOKIES;
        if unsafe {
            WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&disable_cookies as *const u32).cast(),
                size_of::<u32>() as u32,
            )
        } == 0
        {
            return Err(UpdateError::Network(last_error().to_string()));
        }
        let auth = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
        if unsafe {
            WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_AUTOLOGON_POLICY,
                (&auth as *const u32).cast(),
                size_of::<u32>() as u32,
            )
        } == 0
        {
            return Err(UpdateError::Network(last_error().to_string()));
        }

        if unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) } == 0
            || unsafe { WinHttpReceiveResponse(request.0, null_mut()) } == 0
        {
            return Err(UpdateError::Network(last_error().to_string()));
        }

        let (mut code, mut size) = (0u32, size_of::<u32>() as u32);
        if unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut code as *mut u32).cast(),
                &mut size,
                null_mut(),
            )
        } == 0
        {
            return Err(UpdateError::Network(last_error().to_string()));
        }

        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            let location = query_location_header(request.0)?;
            current_url = policy.validate_redirect_hop(&current_url, &location, kind, hop)?;
            hop += 1;
            if hop > MAX_REDIRECTS {
                return Err(UpdateError::Network("too many redirects".into()));
            }
            continue;
        }

        if code != 200 {
            return Err(UpdateError::Network(format!(
                "update server returned HTTP {code}"
            )));
        }

        let mut total = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            let mut count = 0;
            if unsafe {
                WinHttpReadData(
                    request.0,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                    &mut count,
                )
            } == 0
            {
                return Err(UpdateError::Network(last_error().to_string()));
            }
            if count == 0 {
                break;
            }
            total = total
                .checked_add(count as u64)
                .ok_or_else(|| UpdateError::VerificationFailed("download size overflow".into()))?;
            if total > limit {
                return Err(UpdateError::VerificationFailed(
                    "download exceeded signed size limit".into(),
                ));
            }
            consume(&buffer[..count as usize])?;
        }
        return Ok(());
    }
}

pub fn fetch_update_metadata(
    url: &str,
    policy: &RequestPolicy,
) -> std::result::Result<Vec<u8>, UpdateError> {
    let mut bytes = Vec::new();
    fetch(
        url,
        policy,
        HopKind::Feed,
        MAX_ENVELOPE_BYTES as u64,
        |part| {
            bytes.extend_from_slice(part);
            Ok(())
        },
    )?;
    Ok(bytes)
}

pub fn verify_download(
    release: &Release,
    path: &Path,
    floor: OsSigningFloor,
    publishers: &[WindowsPublisherPolicy],
) -> std::result::Result<OsSigningFloor, UpdateError> {
    release.validate()?;
    crate::inspect_directory(path).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    let mut file =
        fs::File::open(path).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    let len = file
        .metadata()
        .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?
        .len();
    if len != release.size {
        return Err(UpdateError::VerificationFailed(
            "download size mismatch".into(),
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    if format!("{:x}", hasher.finalize()) != release.sha256.to_ascii_lowercase() {
        return Err(UpdateError::VerificationFailed(
            "download SHA-256 hash mismatch".into(),
        ));
    }
    verify_signing_floor(path, floor, release.os_signing, publishers)
        .map_err(|e| UpdateError::VerificationFailed(e.to_string()))
}

pub fn download_release(
    release: &Release,
    source_url: &str,
    policy: &RequestPolicy,
    cache: &Path,
    floor: OsSigningFloor,
    publishers: &[WindowsPublisherPolicy],
    mut progress: impl FnMut(u8),
) -> std::result::Result<PathBuf, UpdateError> {
    release.validate()?;
    crate::inspect_directory(cache).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    fs::create_dir_all(cache).map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    let target = cache.join(format!("CageSetup-{}-windows-x64.exe", release.version));
    crate::inspect_directory(&target)
        .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
    if target.exists() && verify_download(release, &target, floor, publishers).is_ok() {
        progress(100);
        return Ok(target);
    }
    let temporary = cache.join(format!("download-{}.partial", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
        let mut total = 0u64;
        let mut previous = 0;
        fetch(source_url, policy, HopKind::Asset, release.size, |bytes| {
            file.write_all(bytes)
                .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
            total += bytes.len() as u64;
            let percent = ((total * 99) / release.size) as u8;
            if percent != previous {
                previous = percent;
                progress(percent);
            }
            Ok(())
        })?;
        file.sync_all()
            .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
        drop(file);
        verify_download(release, &temporary, floor, publishers)?;
        crate::transaction::replace(&temporary, &target)
            .map_err(|e| UpdateError::VerificationFailed(e.to_string()))?;
        progress(100);
        Ok(target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Safe, single-level, ordinary-user cleanup of `%LocalAppData%\Cage\updates`.
///
/// - Rejects reparse points on the cache directory and skips any reparse point or subdirectory.
/// - Removes `CageSetup-<semver>-windows-x64.exe` when `semver <= current_version` and not `active_file`.
/// - Removes `download-<uuid>.partial` only when older than 24 hours and not `active_file`.
/// - Silently skips locked files so concurrent update instances are never disrupted.
pub fn cleanup_update_cache(
    cache: &Path,
    current_version: &str,
    active_file: Option<&Path>,
) -> Result<()> {
    let current =
        semver::Version::parse(current_version).map_err(|_| reject("invalid current version"))?;
    let dir_attrs = unsafe { GetFileAttributesW(super::security::path_wide(cache).as_ptr()) };
    if dir_attrs == INVALID_FILE_ATTRIBUTES {
        return Ok(());
    }
    if dir_attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(reject("update cache directory must not be a reparse point"));
    }
    if dir_attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(reject("update cache path is not a directory"));
    }

    let now = SystemTime::now();
    for entry in fs::read_dir(cache)? {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if active_file.is_some_and(|active| active == path) {
            continue;
        }
        let attrs = unsafe { GetFileAttributesW(super::security::path_wide(&path).as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES
            || attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || attrs & FILE_ATTRIBUTE_DIRECTORY != 0
        {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(version_str) = name
            .strip_prefix("CageSetup-")
            .and_then(|s| s.strip_suffix("-windows-x64.exe"))
        {
            if let Ok(ver) = semver::Version::parse(version_str)
                && ver <= current
            {
                let _ = fs::remove_file(&path);
            }
        } else if let Some(uuid_str) = name
            .strip_prefix("download-")
            .and_then(|s| s.strip_suffix(".partial"))
            && uuid::Uuid::parse_str(uuid_str).is_ok()
            && let Ok(meta) = fs::symlink_metadata(&path)
            && let Ok(modified) = meta.modified()
            && now
                .duration_since(modified)
                .is_ok_and(|age| age >= PARTIAL_TTL)
        {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_removes_only_obsolete_installers_and_preserves_newer_active_and_unrelated() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("CageSetup-0.2.0-windows-x64.exe");
        let same = dir.path().join("CageSetup-0.3.0-windows-x64.exe");
        let newer = dir.path().join("CageSetup-0.4.0-windows-x64.exe");
        let active = dir.path().join("CageSetup-0.1.0-windows-x64.exe");
        let recent_partial = dir
            .path()
            .join(format!("download-{}.partial", uuid::Uuid::new_v4()));
        let unrelated = dir.path().join("keep-me.txt");
        let subdir = dir.path().join("nested");
        fs::create_dir(&subdir).unwrap();
        for f in [&old, &same, &newer, &active, &recent_partial, &unrelated] {
            fs::write(f, b"stub").unwrap();
        }
        fs::write(subdir.join("CageSetup-0.1.0-windows-x64.exe"), b"nested").unwrap();

        cleanup_update_cache(dir.path(), "0.3.0", Some(&active)).unwrap();

        assert!(!old.exists());
        assert!(!same.exists());
        assert!(newer.exists());
        assert!(active.exists());
        assert!(recent_partial.exists());
        assert!(unrelated.exists());
        assert!(subdir.join("CageSetup-0.1.0-windows-x64.exe").exists());
    }
}
