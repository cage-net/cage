//! Protected persistent storage for account keys and managed certificates; directories 0700, files 0600, atomic replace writes.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::RwLock,
};
use time::OffsetDateTime;

#[cfg(windows)]
mod windows;

static DATA_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Sets the root data directory for persistent storage, called by the host at startup; ACME files are stored under its `acme` subdirectory.
pub fn set_data_dir(directory: Option<PathBuf>) {
    *DATA_DIR.write().unwrap() = directory;
}

/// Resolves the ACME persistence directory for this run; explicit configuration takes precedence, then host data directory, then platform state directory.
pub fn resolve_storage_dir(configured: Option<&str>) -> PathBuf {
    if let Some(dir) = configured.map(str::trim).filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(dir) = DATA_DIR.read().unwrap().as_ref() {
        return dir.join("acme");
    }
    default_storage_dir()
}

pub fn default_storage_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("ProgramData"))
        {
            return PathBuf::from(dir).join("Cage").join("acme");
        }
        return PathBuf::from(r"C:\ProgramData\Cage\acme");
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("cage")
                .join("acme");
        }
        return PathBuf::from("/var/lib/cage/acme");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("cage").join("acme");
        }
        // When running as a system service or root, write directly to the standard state directory; regular users prefer their user state directory.
        if unsafe { libc::geteuid() } == 0 {
            return PathBuf::from("/var/lib/cage/acme");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("cage")
                .join("acme");
        }
        PathBuf::from("/var/lib/cage/acme")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredAccount {
    pub directory: String,
    pub account_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Base64URL (unpadded) or standard Base64 of PKCS#8 DER.
    pub key_pkcs8_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCertificateMeta {
    pub directory: String,
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
    pub issued_at: i64,
}

pub struct LoadedCertificate {
    pub certificate_pem: Vec<u8>,
    pub private_key_pem: Vec<u8>,
    pub meta: Option<StoredCertificateMeta>,
}

pub fn account_key(directory: &str, email: Option<&str>, eab_kid: Option<&str>, account_ref: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(directory.as_bytes());
    hasher.update(b"\0");
    if let Some(email) = email {
        hasher.update(email.trim().to_ascii_lowercase().as_bytes());
    }
    hasher.update(b"\0");
    if let Some(kid) = eab_kid {
        hasher.update(kid.as_bytes());
    }
    if let Some(name) = account_ref {
        hasher.update(b"\0account\0");
        hasher.update(name.as_bytes());
    }
    hex_prefix(&hasher.finalize(), 16)
}

pub fn certificate_dir_name(id: &str) -> String {
    let digest = Sha256::digest(id.as_bytes());
    hex_prefix(&digest, 16)
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    bytes
        .iter()
        .take(count)
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn lock_account(root: &Path, key: &str) -> Result<fs::File, String> {
    let dir = root.join("accounts");
    private_directory(root).map_err(|e| e.to_string())?;
    private_directory(&dir).map_err(|e| e.to_string())?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(format!("{key}.lock")))
        .map_err(|e| format!("failed to open ACME account lock: {e}"))?;
    lock.try_lock().map_err(|e| format!("failed to lock ACME account: {e}"))?;
    Ok(lock)
}

pub fn load_account(root: &Path, key: &str) -> Result<Option<StoredAccount>, String> {
    let path = root.join("accounts").join(format!("{key}.json"));
    let Some(bytes) = read_private(&path)? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| format!("failed to read ACME account file: {error}"))
}

pub fn save_account(root: &Path, key: &str, account: &StoredAccount) -> Result<(), String> {
    let dir = root.join("accounts");
    private_directory(root).map_err(|e| e.to_string())?;
    private_directory(&dir).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec_pretty(account).map_err(|e| e.to_string())?;
    write_private(&dir.join(format!("{key}.json")), &bytes)
        .map_err(|error| format!("failed to save ACME account: {error}"))
}

pub fn load_certificate(root: &Path, cert_id: &str) -> Result<Option<LoadedCertificate>, String> {
    let dir = root.join("certs").join(certificate_dir_name(cert_id));
    let Some(certificate_pem) = read_private(&dir.join("fullchain.pem"))? else {
        return Ok(None);
    };
    let Some(private_key_pem) = read_private(&dir.join("key.pem"))? else {
        return Ok(None);
    };
    let meta = match read_private(&dir.join("meta.json"))? {
        Some(bytes) => serde_json::from_slice(&bytes).ok(),
        None => None,
    };
    Ok(Some(LoadedCertificate {
        certificate_pem,
        private_key_pem,
        meta,
    }))
}

pub fn save_certificate(
    root: &Path,
    cert_id: &str,
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    meta: &StoredCertificateMeta,
) -> Result<(), String> {
    private_directory(root).map_err(|e| e.to_string())?;
    let certs = root.join("certs");
    private_directory(&certs).map_err(|e| e.to_string())?;
    let dir = certs.join(certificate_dir_name(cert_id));
    private_directory(&dir).map_err(|e| e.to_string())?;

    // Persist the private key before the certificate and metadata to avoid pairing a new certificate with an old key.
    write_private(&dir.join("key.pem"), private_key_pem)
        .map_err(|error| format!("failed to save certificate private key: {error}"))?;
    write_private(&dir.join("fullchain.pem"), certificate_pem)
        .map_err(|error| format!("failed to save certificate chain: {error}"))?;
    let meta_bytes = serde_json::to_vec_pretty(meta).map_err(|e| e.to_string())?;
    write_private(&dir.join("meta.json"), &meta_bytes)
        .map_err(|error| format!("failed to save certificate metadata: {error}"))
}

pub fn private_directory(path: &Path) -> io::Result<()> {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_dir())
    {
        return Err(io::Error::other("ACME storage path must not be a symlink or non-directory"));
    }
    fs::create_dir_all(path)?;
    #[cfg(windows)]
    windows::protect_directory(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn read_private(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!("certificate or key file '{}' must not be a symlink", path.display()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(format!("file '{}' has overly permissive mode; must be owner-accessible only", path.display()));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    }
    fs::read(path).map(Some).map_err(|e| e.to_string())
}

pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension(format!(
        "{}-{}.tmp",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
