use reqwest::{Client, Method, StatusCode, Url, header, redirect};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{ErrorKind, Write},
    net::Ipv4Addr,
    path::PathBuf,
    sync::LazyLock,
    time::Duration,
};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder, async_runtime};

const KEYRING_SERVICE: &str = "rs.cage.desktop.remote-management";
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

fn http_client() -> reqwest::ClientBuilder {
    tls::install_default_crypto_provider();
    Client::builder()
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
}

static HTTPS_CLIENT: LazyLock<Result<Client, reqwest::Error>> =
    LazyLock::new(|| http_client().https_only(true).build());
static LAN_CLIENT: LazyLock<Result<Client, reqwest::Error>> =
    LazyLock::new(|| http_client().no_proxy().build());

#[derive(Default)]
pub struct CredentialWrites(async_runtime::Mutex<()>);

#[derive(Serialize)]
pub struct Reply {
    status: u16,
    body: Option<Value>,
}

#[derive(Deserialize)]
struct DeviceGrant {
    token: String,
}

fn profiles_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app
        .path()
        .app_config_dir()
        .map_err(|_| crate::l10n::text("remote.listAccessFailed"))?
        .join("remote-backends.json"))
}

fn read_profiles(app: &AppHandle) -> Result<Vec<String>, String> {
    match fs::read(profiles_path(app)?) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|_| crate::l10n::text("remote.listReadFailed"))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(crate::l10n::text("remote.listReadFailed")),
    }
}

fn write_profiles(app: &AppHandle, profiles: &[String]) -> Result<(), String> {
    let path = profiles_path(app)?;
    let directory = path
        .parent()
        .ok_or_else(|| crate::l10n::text("remote.listAccessFailed"))?;
    let save_error = |_| crate::l10n::text("remote.listSaveFailed");
    fs::create_dir_all(directory).map_err(save_error)?;
    let mut staged = tempfile::NamedTempFile::new_in(directory).map_err(save_error)?;
    serde_json::to_writer(&mut staged, profiles)
        .map_err(|_| crate::l10n::text("remote.listSaveFailed"))?;
    staged.flush().map_err(save_error)?;
    staged.as_file().sync_all().map_err(save_error)?;
    staged
        .persist(path)
        .map_err(|_| crate::l10n::text("remote.listSaveFailed"))?;
    Ok(())
}

#[tauri::command]
pub fn remote_list(app: AppHandle) -> Result<Vec<String>, String> {
    read_profiles(&app)
}

fn management_origin(input: &str) -> Result<Url, String> {
    let invalid = || crate::l10n::text("remote.invalidAddress");
    let url = Url::parse(input.trim()).map_err(|_| invalid())?;
    let lan_http = url.scheme() == "http"
        && url
            .host_str()
            .and_then(|host| host.parse::<Ipv4Addr>().ok())
            .is_some_and(|ip| ip.is_private());
    if !(url.scheme() == "https" || lan_http)
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(url)
}

fn api_url(origin: &Url, path: &str) -> Result<Url, String> {
    if path.len() > 256
        || !path.split('/').all(|segment| {
            !segment.is_empty()
                && !matches!(segment, "." | "..")
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        })
    {
        return Err(crate::l10n::text("remote.invalidRequestUrl"));
    }
    let mut url = origin.clone();
    url.set_path(&format!("/api/v1/{path}"));
    Ok(url)
}

fn credential(address: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, address)
        .map_err(|_| crate::l10n::text("common.keychainUnavailable"))
}

async fn read_token(address: String) -> Result<Option<String>, String> {
    async_runtime::spawn_blocking(move || match credential(&address)?.get_password() {
        Ok(token) => Ok(Some(token)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(crate::l10n::text("remote.authReadKeychainFailed")),
    })
    .await
    .map_err(|_| crate::l10n::text("remote.authReadFailed"))?
}

async fn save_token(address: String, token: String) -> Result<(), String> {
    async_runtime::spawn_blocking(move || {
        credential(&address)?
            .set_password(&token)
            .map_err(|_| crate::l10n::text("remote.authSaveKeychainFailed"))
    })
    .await
    .map_err(|_| crate::l10n::text("remote.authSaveFailed"))?
}

async fn delete_token(address: String) -> Result<(), String> {
    async_runtime::spawn_blocking(move || match credential(&address)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => Err(crate::l10n::text("remote.authRemoveKeychainFailed")),
    })
    .await
    .map_err(|_| crate::l10n::text("remote.authRemoveFailed"))?
}

fn network_error(error: reqwest::Error) -> String {
    if error.is_timeout() {
        crate::l10n::text("remote.timeout")
    } else {
        crate::l10n::text("remote.connectFailed")
    }
}

async fn send(
    origin: &Url,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
    revision: Option<u64>,
) -> Result<Reply, String> {
    let client = if origin.scheme() == "http" {
        &LAN_CLIENT
    } else {
        &HTTPS_CLIENT
    };
    let client = client
        .as_ref()
        .map_err(|_| crate::l10n::text("remote.clientInitFailed"))?;
    let mut request = client.request(method.clone(), api_url(origin, path)?);
    if method == Method::DELETE && path == "auth/device" {
        request = request.timeout(Duration::from_secs(3));
    }
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    if let Some(revision) = revision {
        request = request.header(header::IF_MATCH, format!("\"{revision}\""));
    }
    let mut response = request.send().await.map_err(network_error)?;
    let status = response.status();
    if status.is_redirection() {
        return Err(crate::l10n::text("remote.redirectNotAllowed"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(crate::l10n::text("remote.responseTooLarge"));
        }
        bytes.extend_from_slice(&chunk);
    }
    let body = serde_json::from_slice(&bytes).ok();
    if status.is_success() && status != StatusCode::NO_CONTENT && body.is_none() {
        return Err(crate::l10n::text("remote.invalidResponse"));
    }
    Ok(Reply {
        status: status.as_u16(),
        body,
    })
}

async fn revoke(origin: &Url, token: &str) {
    let _ = send(
        origin,
        Method::DELETE,
        "auth/device",
        Some(token),
        None,
        None,
    )
    .await;
}

#[tauri::command]
pub async fn remote_connect(
    app: AppHandle,
    writes: tauri::State<'_, CredentialWrites>,
    address: String,
    password: String,
) -> Result<String, String> {
    let origin = management_origin(&address)?;
    let address = origin.origin().ascii_serialization();
    let _guard = writes.0.lock().await;
    let mut profiles = read_profiles(&app)?;
    let previous = read_token(address.clone()).await?;
    if origin.scheme() == "http" {
        let reply = send(&origin, Method::GET, "auth/session", None, None, None).await?;
        if reply.status != 200 || !reply.body.is_some_and(|body| body["lanHttp"] == true) {
            return Err(crate::l10n::text("remote.lanHttpDisabled"));
        }
    }

    let reply = send(
        &origin,
        Method::POST,
        "auth/device",
        None,
        Some(serde_json::json!({ "password": password })),
        None,
    )
    .await?;
    match reply.status {
        200 => {}
        401 => return Err(crate::l10n::text("remote.wrongPassword")),
        403 => return Err(crate::l10n::text("remote.passwordNotConfigured")),
        404 | 405 => return Err(crate::l10n::text("remote.desktopAccessUnsupported")),
        429 => return Err(crate::l10n::text("remote.tooManyAttempts")),
        _ => return Err(crate::l10n::text("remote.authUnavailable")),
    }
    let grant = reply
        .body
        .and_then(|body| serde_json::from_value::<DeviceGrant>(body).ok())
        .filter(|grant| {
            grant.token.len() == 43
                && grant
                    .token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .ok_or_else(|| crate::l10n::text("remote.invalidDeviceAuth"))?;

    let valid = send(
        &origin,
        Method::GET,
        "status",
        Some(&grant.token),
        None,
        None,
    )
    .await;
    let result = match valid {
        Ok(Reply {
            status: 200,
            body: Some(body),
        }) if serde_json::from_value::<runtime::RuntimeStatus>(body.clone())
            .is_ok_and(|status| status.protocol_version == runtime::PROTOCOL_VERSION) =>
        {
            save_token(address.clone(), grant.token.clone()).await
        }
        Err(error) => Err(error),
        _ => Err(crate::l10n::text("remote.authVerifyFailed")),
    };
    if let Err(error) = result {
        revoke(&origin, &grant.token).await;
        return Err(error);
    }
    if !profiles.contains(&address) {
        profiles.push(address.clone());
        if let Err(error) = write_profiles(&app, &profiles) {
            if let Some(previous) = previous {
                let _ = save_token(address, previous).await;
            } else {
                let _ = delete_token(address).await;
            }
            revoke(&origin, &grant.token).await;
            return Err(error);
        }
    }
    if let Some(previous) = previous {
        revoke(&origin, &previous).await;
    }
    Ok(address)
}

#[tauri::command]
pub async fn remote_request(
    address: String,
    method: String,
    path: String,
    body: Option<Value>,
    revision: Option<u64>,
) -> Result<Reply, String> {
    let origin = management_origin(&address)?;
    let method = Method::from_bytes(method.as_bytes())
        .map_err(|_| crate::l10n::text("remote.invalidMethod"))?;
    let session = method == Method::GET && path == "auth/session";
    if (!session && path.starts_with("auth/"))
        || !matches!(
            method,
            Method::GET | Method::POST | Method::PUT | Method::DELETE
        )
        || path == "events"
    {
        return Err(crate::l10n::text("remote.invalidRequest"));
    }
    let token = read_token(origin.origin().ascii_serialization()).await?;
    if token.is_none() && !session {
        return Ok(Reply {
            status: 401,
            body: None,
        });
    }
    send(&origin, method, &path, token.as_deref(), body, revision).await
}

#[tauri::command]
pub async fn remote_forget(
    app: AppHandle,
    writes: tauri::State<'_, CredentialWrites>,
    address: String,
) -> Result<(), String> {
    let origin = management_origin(&address)?;
    let address = origin.origin().ascii_serialization();
    let _guard = writes.0.lock().await;
    let mut profiles = read_profiles(&app)?;
    let token = read_token(address.clone()).await?;
    delete_token(address.clone()).await?;
    profiles.retain(|saved| saved != &address);
    write_profiles(&app, &profiles)?;
    if let Some(token) = token {
        // Allow removing the remote backend locally even while offline.
        revoke(&origin, &token).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn remote_open(
    app: AppHandle,
    caller: WebviewWindow,
    address: Option<String>,
) -> Result<(), String> {
    let Some(address) = address else {
        crate::show_window(&app);
        if caller.label().starts_with("remote-") {
            let _ = caller.close();
        }
        return Ok(());
    };
    let origin = management_origin(&address)?;
    let address = origin.origin().ascii_serialization();
    let label = format!("remote-{:x}", Sha256::digest(address.as_bytes()));
    if caller.label() == label {
        return Ok(());
    }
    if let Some(window) = app.get_webview_window(&label) {
        window
            .unminimize()
            .and_then(|()| window.set_focus())
            .map_err(|_| crate::l10n::text("remote.openFailed"))?;
    } else {
        let dev_origin = app
            .config()
            .build
            .dev_url
            .as_ref()
            .filter(|_| tauri::is_dev())
            .map(Url::origin);
        let address_for_script = serde_json::to_string(&address)
            .map_err(|_| crate::l10n::text("remote.invalidAddressValue"))?;
        let builder = WebviewWindowBuilder::new(&app, label, WebviewUrl::App("index.html".into()))
            .title(format!(
                "Cage · {}",
                origin.host_str().unwrap_or(&address)
            ))
            .inner_size(1100.0, 720.0)
            .min_inner_size(760.0, 570.0)
            .initialization_script(format!("window.__CAGE_REMOTE__ = {address_for_script};"))
            .on_navigation(move |url| {
                (url.scheme() == "tauri" && url.host_str() == Some("localhost"))
                    || (matches!(url.scheme(), "http" | "https")
                        && url.host_str() == Some("tauri.localhost"))
                    || dev_origin
                        .as_ref()
                        .is_some_and(|origin| *origin == url.origin())
            });
        #[cfg(target_os = "macos")]
        let builder = builder
            .title_bar_style(tauri::TitleBarStyle::Overlay)
            .hidden_title(true)
            .traffic_light_position(tauri::LogicalPosition::new(12.0, 19.0))
            .transparent(true)
            .effects(
                tauri::window::EffectsBuilder::new()
                    .effect(tauri::window::Effect::Sidebar)
                    .state(tauri::window::EffectState::FollowsWindowActiveState)
                    .build(),
            );
        builder
            .build()
            .map_err(|_| crate::l10n::text("remote.openFailed"))?;
    }
    if caller.label().starts_with("remote-") {
        let _ = caller.close();
    }
    Ok(())
}
