use crate::backend::Backend;
use serde_json::{Value, json};
use std::{io::Write, process::Command};

fn check_current(status: &Value, version: u64, fingerprint: &str) -> Result<(), String> {
    if status["version"].as_u64() != Some(version)
        || fingerprint.is_empty()
        || status["certificate"]["fingerprint"].as_str() != Some(fingerprint)
    {
        return Err(crate::l10n::text("certificateTrust.configChanged"));
    }
    Ok(())
}

pub fn install(backend: &dyn Backend, version: u64, fingerprint: &str) -> Result<(), String> {
    let current = || -> Result<Value, String> {
        runtime::measurement::decode(backend.tls_capture(json!({ "operation": "status" }))?)
    };
    check_current(&current()?, version, fingerprint)?;
    let exported: Value = runtime::measurement::decode(backend.tls_capture(json!({
        "operation": "exportCertificate", "der": false
    }))?)?;
    let pem = exported["content"]
        .as_str()
        .filter(|pem| exported["base64"] == false && pem.starts_with("-----BEGIN CERTIFICATE-----"))
        .ok_or_else(|| crate::l10n::text("certificateTrust.readFailed"))?;
    // Status check and certificate export are separate backend calls; re-verify before installing to avoid trusting a rotated certificate.
    check_current(&current()?, version, fingerprint)?;
    let mut file = tempfile::NamedTempFile::new().map_err(|e| {
        crate::l10n::format("certificateTrust.prepareFailed", &[("detail", &e.to_string())])
    })?;
    file.write_all(pem.as_bytes()).map_err(|e| {
        crate::l10n::format("certificateTrust.writeFailed", &[("detail", &e.to_string())])
    })?;
    file.flush().map_err(|e| {
        crate::l10n::format("certificateTrust.writeFailed", &[("detail", &e.to_string())])
    })?;
    let home = std::env::var_os("HOME")
        .ok_or_else(|| crate::l10n::text("certificateTrust.keychainUnavailable"))?;
    let keychain = std::path::PathBuf::from(home).join("Library/Keychains/login.keychain-db");
    // Invoked directly without a shell; adds only the public certificate with current-user SSL trust, delegating authorization to macOS.
    let output = Command::new("/usr/bin/security")
        .args(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k"])
        .arg(keychain)
        .arg(file.path())
        .output()
        .map_err(|e| {
            crate::l10n::format(
                "certificateTrust.installInvokeFailed",
                &[("detail", &e.to_string())],
            )
        })?;
    if !output.status.success() {
        log::warn!(
            "failed to install root certificate: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Err(crate::l10n::text("certificateTrust.installIncomplete"));
    }
    let verified = Command::new("/usr/bin/security")
        .args(["verify-cert", "-p", "ssl", "-l", "-L", "-q", "-c"])
        .arg(file.path())
        .output()
        .map_err(|e| {
            crate::l10n::format(
                "certificateTrust.verifyInvokeFailed",
                &[("detail", &e.to_string())],
            )
        })?;
    if !verified.status.success() {
        log::warn!(
            "failed to verify root certificate trust: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
        return Err(crate::l10n::text("certificateTrust.verifyUnconfirmed"));
    }
    if check_current(&current()?, version, fingerprint).is_err() {
        return Err(crate::l10n::text("certificateTrust.installedConfigChanged"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_stale_or_missing_certificate() {
        let status = json!({"version": 4, "certificate": {"fingerprint": "current"}});
        assert!(check_current(&status, 4, "current").is_ok());
        assert!(check_current(&status, 3, "current").is_err());
        assert!(check_current(&status, 4, "old").is_err());
        assert!(check_current(&status, 4, "").is_err());
        assert!(check_current(&json!({"version": 4, "certificate": null}), 4, "current").is_err());
    }
}
