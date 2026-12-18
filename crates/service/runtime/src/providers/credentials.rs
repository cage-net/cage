use engine::providers::{FetchError, Provider};
use runtime_api::providers::DeviceCredential;
use serde::Deserialize;
use std::{path::Path, time::Duration};

static CREDENTIAL_UPDATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn entry(id: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new("rs.cage.provider-oauth", id)
        .map_err(|_| "Failed to access system credential store".into())
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Invalid provider authorization reference".into());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn credential_path(
    directory: Option<&Path>,
    id: &str,
    create: bool,
) -> std::io::Result<std::path::PathBuf> {
    use std::{
        fs::{self, DirBuilder},
        io::{Error, ErrorKind},
        os::unix::fs::{DirBuilderExt, MetadataExt},
    };

    let directory = directory
        .ok_or(ErrorKind::NotFound)?
        .join("provider-credentials");
    if create {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
    }
    let metadata = fs::symlink_metadata(&directory)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(Error::from(ErrorKind::PermissionDenied));
    }
    Ok(directory.join(format!("{id}.json")))
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn store_file(
    directory: Option<&Path>,
    id: &str,
    credential: &DeviceCredential,
) -> Result<(), String> {
    let path = credential_path(directory, id, true)
        .map_err(|_| "Failed to access provider credential storage")?;
    let bytes = serde_json::to_vec(credential).map_err(|_| "Invalid provider authorization data")?;
    crate::storage::write_atomic(&path, &bytes)
        .map_err(|_| "Failed to save provider credentials".into())
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn load_file(directory: Option<&Path>, id: &str) -> Result<DeviceCredential, FetchError> {
    let read_error = |error: std::io::Error| match error.kind() {
        std::io::ErrorKind::NotFound => authorization_required(),
        _ => FetchError::from("Failed to read provider credentials"),
    };
    let path = credential_path(directory, id, false).map_err(read_error)?;
    let value = std::fs::read(path).map_err(read_error)?;
    serde_json::from_slice(&value).map_err(|_| authorization_required())
}

pub(super) fn store(
    _directory: Option<&Path>,
    id: &str,
    credential: &DeviceCredential,
) -> Result<(), String> {
    validate_id(id)?;
    if !subscription::discovery::is_safe_endpoint_url(&credential.resource)
        || !subscription::discovery::is_safe_endpoint_url(&credential.token_endpoint)
        || credential.access_token.is_empty()
        || credential.refresh_token.is_empty()
        || credential.client_id.is_empty()
    {
        return Err("Invalid provider authorization data".into());
    }
    #[cfg(target_os = "linux")]
    return store_file(_directory, id, credential);

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    return entry(id)?
        .set_password(
            &serde_json::to_string(credential).map_err(|_| "Invalid provider authorization data")?,
        )
        .map_err(|_| "Failed to save provider credentials".into());

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Err("Provider authorization is not supported on this platform".into())
    }
}

fn load(_directory: Option<&Path>, id: &str) -> Result<DeviceCredential, FetchError> {
    validate_id(id)?;
    #[cfg(target_os = "linux")]
    return load_file(_directory, id);
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let value = entry(id)?.get_password().map_err(|error| match error {
            keyring::Error::NoEntry => authorization_required(),
            _ => FetchError::from("Failed to read system credential store"),
        })?;
        serde_json::from_str(&value).map_err(|_| authorization_required())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Err(authorization_required())
    }
}

fn authorization_required() -> FetchError {
    FetchError {
        message: "Subscription requires sign-in".into(),
        status: Some(401),
        body: Some(
            r#"{"code":"authorization_required","message":"Subscription requires sign-in"}"#
                .as_bytes()
                .to_vec(),
        ),
        headers: Vec::new(),
        network: false,
    }
}

#[derive(Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_type: String,
    pub expires_in: Option<u64>,
}

impl TokenResponse {
    pub fn update(self, credential: &mut DeviceCredential) -> Result<(), String> {
        if !self.token_type.eq_ignore_ascii_case("bearer") || self.access_token.is_empty() {
            return Err("Provider returned an invalid token".into());
        }
        credential.access_token = self.access_token;
        credential.expires_at = self
            .expires_in
            .map_or(0, |seconds| super::now().saturating_add(seconds));
        if let Some(refresh_token) = self.refresh_token.filter(|token| !token.is_empty()) {
            credential.refresh_token = refresh_token;
        }
        Ok(())
    }
}

pub fn http_client() -> Result<reqwest::Client, String> {
    tls::install_default_crypto_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| "Failed to create authorization HTTP client".into())
}

async fn refresh(
    directory: Option<&Path>,
    id: &str,
    credential: &mut DeviceCredential,
) -> Result<(), FetchError> {
    let response = http_client()?
        .post(&credential.token_endpoint)
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", credential.client_id.as_str()),
            ("refresh_token", credential.refresh_token.as_str()),
        ])
        .send()
        .await
        .map_err(|_| FetchError::from("Failed to connect to provider to refresh token"))?;
    if !response.status().is_success() {
        let body = response.json::<serde_json::Value>().await.ok();
        if body
            .as_ref()
            .and_then(|value| value.get("error"))
            .and_then(|error| error.as_str())
            == Some("invalid_grant")
        {
            return Err(authorization_required());
        }
        return Err("Provider could not refresh token right now".into());
    }
    response
        .json::<TokenResponse>()
        .await
        .map_err(|_| "Provider returned an invalid token")?
        .update(credential)?;
    store(directory, id, credential)?;
    Ok(())
}

pub(super) async fn fetch<T>(
    directory: Option<&Path>,
    provider: &Provider,
    download: impl AsyncFn(&Provider) -> Result<T, FetchError>,
) -> Result<T, FetchError> {
    let Some(id) = provider.oauth_credential_id.as_deref() else {
        return download(provider).await;
    };
    let _lock = CREDENTIAL_UPDATE.lock().await;
    let mut credential = load(directory, id)?;
    if credential.resource != provider.url {
        return Err(authorization_required());
    }
    let mut refreshed = false;
    if credential.expires_at != 0 && credential.expires_at <= super::now() {
        refresh(directory, id, &mut credential).await?;
        refreshed = true;
    }
    let mut source = provider.clone();
    source.oauth_credential_id = None;
    source.authorization = Some(format!("Bearer {}", credential.access_token));
    let result = download(&source).await;
    if !refreshed
        && result.as_ref().is_err_and(|error| {
            error.status == Some(401)
                && subscription::parse_provider_error(
                    401,
                    error.body.as_deref().unwrap_or_default(),
                    &subscription::Headers::default(),
                )
                .code
                .as_deref()
                    == Some("token_expired")
        })
    {
        refresh(directory, id, &mut credential).await?;
        source.authorization = Some(format!("Bearer {}", credential.access_token));
        return download(&source).await;
    }
    result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn service_credentials_are_private_and_support_token_rotation() {
        let directory =
            std::env::temp_dir().join(format!("cage-credential-test-{}", session::instance_id()));
        let id = "0123456789abcdef0123456789abcdef";
        let mut credential = DeviceCredential {
            client_id: "client".into(),
            token_endpoint: "https://provider.example/token".into(),
            resource: "https://provider.example/nodes".into(),
            access_token: "first".into(),
            refresh_token: "refresh-1".into(),
            expires_at: 0,
        };
        assert_eq!(
            load_file(Some(&directory), id).err().unwrap().status,
            Some(401)
        );
        store_file(Some(&directory), id, &credential).unwrap();
        let path = credential_path(Some(&directory), id, false).unwrap();
        assert_eq!(
            path.parent()
                .unwrap()
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            load_file(Some(&directory), id).unwrap().access_token,
            "first"
        );
        credential.refresh_token = "refresh-2".into();
        store_file(Some(&directory), id, &credential).unwrap();
        assert_eq!(
            load_file(Some(&directory), id).unwrap().refresh_token,
            "refresh-2"
        );
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
