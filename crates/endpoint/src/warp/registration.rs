//! Automatic device registration, license assignment, and credential storage.
//!
//! Credentials are not written into config: persistent storage lives under `warp/` in the data directory,
//! while in-memory storage expires when the process exits and is deregistered before host shutdown via [`release_memory_devices`].
//! The file format matches usque's `config.json`, additionally storing the configured license and WireGuard credentials.
use super::api::{Api, ApiError};
use outbound::{Direct, Exit};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Mutex, RwLock},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    /// In-memory: retained across config reloads, cleared when the process exits.
    Memory,
    /// File in the data directory, persisted across restarts.
    Persistent,
}

/// Key type registered on the device, determining the available transport. A device can only hold one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tunnel {
    /// P-256 key, MASQUE transport.
    Masque,
    /// X25519 key, WireGuard transport.
    WireGuard,
}

#[derive(Debug, Clone)]
pub struct Registration {
    /// Storage key, derived from the lowercased endpoint name.
    pub key: String,
    pub storage: Storage,
    pub license: Option<String>,
    pub tunnel: Tunnel,
}

/// `endpoint_v4` and `endpoint_v6` hold endpoints for the active key type. When an X25519 key is registered,
/// the P-256 private key and endpoint public key are empty; conversely, WireGuard fields are empty and omitted on serialization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub private_key: String,
    pub endpoint_v4: String,
    #[serde(default)]
    pub endpoint_v6: String,
    pub endpoint_pub_key: String,
    #[serde(default)]
    pub license: String,
    pub id: String,
    pub access_token: String,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    /// License applied via config; used to apply or unbind when config changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_license: Option<String>,
    /// Local WireGuard private key, Base64.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wireguard_private_key: String,
    /// Peer WireGuard public key, Base64.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wireguard_peer_public_key: String,
    /// Reserved bytes for the WireGuard header, Base64.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
}

impl Device {
    pub fn tunnel(&self) -> Tunnel {
        if self.wireguard_private_key.is_empty() {
            Tunnel::Masque
        } else {
            Tunnel::WireGuard
        }
    }
}

static DATA_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);
/// In-memory devices paired with the exit used during registration; deregistration connects directly through the same exit.
static MEMORY: Mutex<Option<HashMap<String, (Device, Exit)>>> = Mutex::new(None);
/// Serializes registration and credential mutations to avoid duplicate registrations for the same endpoint.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Consecutive registration failure count and earliest allowed retry time.
static BACKOFF: Mutex<Option<HashMap<String, (u32, Instant)>>> = Mutex::new(None);

/// Sets the data directory for persistent storage; called by the host at startup.
pub fn set_data_dir(directory: Option<PathBuf>) {
    *DATA_DIR.write().unwrap() = directory;
}

fn path(key: &str) -> Result<PathBuf, String> {
    let directory = DATA_DIR
        .read()
        .unwrap()
        .clone()
        .ok_or("no data directory is available in this runtime mode; WARP credentials must use in-memory storage (storage: memory)")?;
    // Endpoint names may contain arbitrary characters; keep only ASCII letters, digits, `-`, and `_` in filenames and percent-encode all other bytes.
    let mut name = String::new();
    for byte in key.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
            name.push(byte as char);
        } else {
            name.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(directory.join("warp").join(format!("{name}.json")))
}

fn load(registration: &Registration) -> Result<Option<Device>, String> {
    match registration.storage {
        Storage::Memory => Ok(MEMORY
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|devices| devices.get(&registration.key))
            .map(|(device, _)| device.clone())),
        Storage::Persistent => {
            let path = path(&registration.key)?;
            match std::fs::read(&path) {
                Ok(bytes) => serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|error| format!("invalid WARP credentials file {}: {error}", path.display())),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(format!("failed to read WARP credentials file {}: {error}", path.display())),
            }
        }
    }
}

fn save(registration: &Registration, device: &Device, api: &Api) -> Result<(), String> {
    match registration.storage {
        Storage::Memory => {
            MEMORY
                .lock()
                .unwrap()
                .get_or_insert_default()
                .insert(registration.key.clone(), (device.clone(), api.exit()));
            Ok(())
        }
        Storage::Persistent => {
            let path = path(&registration.key)?;
            let mut bytes = serde_json::to_vec_pretty(device).unwrap();
            bytes.push(b'\n');
            write_private(&path, &bytes)
                .map_err(|error| format!("failed to save WARP credentials file {}: {error}", path.display()))
        }
    }
}

fn remove(registration: &Registration) -> Result<(), String> {
    match registration.storage {
        Storage::Memory => {
            if let Some(devices) = MEMORY.lock().unwrap().as_mut() {
                devices.remove(&registration.key);
            }
            Ok(())
        }
        Storage::Persistent => match std::fs::remove_file(path(&registration.key)?) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
            _ => Ok(()),
        },
    }
}

/// Owner read/write only; writes to a temporary file first and renames atomically without deleting the existing file first.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path.parent().unwrap();
    std::fs::create_dir_all(parent)?;
    let staged = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = (|| {
        let mut file = options.open(&staged)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&staged, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result
}

/// Acquires device credentials: reuses saved credentials if present, re-enrolls if the key type does not match the transport, or registers a new device if absent;
/// then applies or removes the license per config.
pub async fn acquire(registration: &Registration, api: &Api) -> Result<Device, String> {
    let _guard = LOCK.lock().await;
    acquire_locked(registration, api).await
}

/// Checks device status after a tunnel failure: if the API rejects the device, deletes credentials, re-registers, and returns the new device; otherwise returns `None`.
pub async fn renew(
    registration: &Registration,
    device: &Device,
    api: &Api,
) -> Result<Option<Device>, String> {
    let _guard = LOCK.lock().await;
    // Another connection may have already re-registered while waiting for the lock.
    if load(registration)?.is_some_and(|current| current.id != device.id) {
        return acquire_locked(registration, api).await.map(Some);
    }
    match account(device, api).await {
        Err(error) if error.rejected() => {
            tracing::warn!(%error, "WARP device is no longer valid; re-registering");
            remove(registration)?;
            acquire_locked(registration, api).await.map(Some)
        }
        _ => Ok(None),
    }
}

async fn acquire_locked(registration: &Registration, api: &Api) -> Result<Device, String> {
    let mut device = match load(registration)? {
        Some(device) if device.tunnel() == registration.tunnel => device,
        Some(device) => match rekey(registration, device, api).await? {
            Some(device) => device,
            None => create(registration, api).await?,
        },
        None => create(registration, api).await?,
    };
    if device.applied_license != registration.license {
        apply_license(registration, &mut device, api).await;
    }
    Ok(device)
}

async fn create(registration: &Registration, api: &Api) -> Result<Device, String> {
    wait_backoff(&registration.key)?;
    match register(api, registration.tunnel).await {
        Ok(device) => {
            clear_backoff(&registration.key);
            save(registration, &device, api)?;
            tracing::info!(device = %abbreviate(&device.id), "WARP device registered");
            Ok(device)
        }
        Err(error) => {
            record_backoff(&registration.key);
            Err(format!("WARP device registration failed: {error}"))
        }
    }
}

/// Enrolls the required transport key for an already saved device. Re-enrolls instead of re-registering so device ID, account, and license stay intact
/// without leaving orphaned devices on the account. If the API rejects the device, deletes credentials and returns `None` to trigger re-registration.
async fn rekey(
    registration: &Registration,
    mut device: Device,
    api: &Api,
) -> Result<Option<Device>, String> {
    wait_backoff(&registration.key)?;
    match enroll(&mut device, registration.tunnel, api).await {
        Ok(()) => {
            clear_backoff(&registration.key);
            save(registration, &device, api)?;
            tracing::info!(device = %abbreviate(&device.id), "WARP device key re-enrolled");
            Ok(Some(device))
        }
        Err(error) if error.rejected() => {
            tracing::warn!(%error, "WARP device is no longer valid; re-registering");
            remove(registration)?;
            Ok(None)
        }
        Err(error) => {
            record_backoff(&registration.key);
            Err(format!("WARP device key enrollment failed: {error}"))
        }
    }
}

/// Applies or removes the license. Failures leave the current state intact and retry on the next tunnel setup without blocking the tunnel.
async fn apply_license(registration: &Registration, device: &mut Device, api: &Api) {
    let path = format!("/reg/{}/account", device.id);
    let token = Some(device.access_token.as_str());
    let result = match &registration.license {
        Some(license) => {
            let body = json!({"id": "", "license": license});
            api.request(http::Method::PUT, &path, token, Some(&body)).await
        }
        None => api.request(http::Method::DELETE, &path, token, None).await,
    };
    match result {
        Ok(_) => {
            if let Some(license) = &registration.license {
                device.license = license.clone();
            }
            device.applied_license = registration.license.clone();
            if let Err(error) = save(registration, device, api) {
                tracing::warn!(%error, "WARP license updated, but failed to save credentials");
            }
            tracing::info!(
                device = %abbreviate(&device.id),
                license = registration.license.as_deref().map(abbreviate).unwrap_or_default(),
                "WARP license updated"
            );
        }
        Err(error) => tracing::warn!(%error, "failed to update WARP license"),
    }
}

/// Deregisters all in-memory devices, called by the host before exit; capped at 5 seconds total, leaving unfinished devices on the account.
pub async fn release_memory_devices() {
    release(super::api::BASE).await;
}

async fn release(base: &str) {
    let Some(devices) = MEMORY.lock().unwrap().take() else {
        return;
    };
    let mut tasks = tokio::task::JoinSet::new();
    for (_, (device, exit)) in devices {
        let api = Api::new(base, std::sync::Arc::new(Direct), exit);
        tasks.spawn(async move {
            let result = api
                .request(
                    http::Method::DELETE,
                    &format!("/reg/{}", device.id),
                    Some(&device.access_token),
                    None,
                )
                .await;
            match result {
                Ok(_) => tracing::info!(device = %abbreviate(&device.id), "WARP device unregistered"),
                Err(error) => {
                    tracing::warn!(device = %abbreviate(&device.id), %error, "failed to unregister WARP device")
                }
            }
        });
    }
    let all = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(5), all).await.is_err() {
        tracing::warn!("WARP device unregistration timed out");
    }
}

async fn account(device: &Device, api: &Api) -> Result<(), ApiError> {
    api.request(
        http::Method::GET,
        &format!("/reg/{}/account", device.id),
        Some(&device.access_token),
        None,
    )
    .await
    .map(|_| ())
}

#[derive(Deserialize)]
struct Registered {
    id: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    account: Account,
    #[serde(default)]
    config: Option<DeviceConfig>,
}

#[derive(Deserialize)]
struct Enrolled {
    #[serde(default)]
    account: Account,
    config: DeviceConfig,
}

#[derive(Deserialize, Default)]
struct Account {
    #[serde(default)]
    license: String,
}

#[derive(Deserialize)]
struct DeviceConfig {
    peers: Vec<Peer>,
    interface: Interface,
    #[serde(default)]
    client_id: String,
}

#[derive(Deserialize)]
struct Peer {
    public_key: String,
    endpoint: PeerEndpoint,
}

#[derive(Deserialize)]
struct PeerEndpoint {
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
}

#[derive(Deserialize)]
struct Interface {
    addresses: Addresses,
}

#[derive(Deserialize)]
struct Addresses {
    v4: String,
    #[serde(default)]
    v6: String,
}

/// Registers as WireGuard to match the official Android client. WireGuard transport keeps this initial local key;
/// MASQUE transport discards the initial key and immediately enrolls a P-256 public key to switch to MASQUE.
async fn register(api: &Api, tunnel: Tunnel) -> Result<Device, String> {
    let random = |len: usize| {
        let mut bytes = vec![0; len];
        getrandom::fill(&mut bytes).map_err(|error| error.to_string())?;
        Ok::<_, String>(bytes)
    };
    let now = time::OffsetDateTime::now_utc();
    let tos = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}+00:00",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond()
    );
    let (private_key, public_key) = generate_key(Tunnel::WireGuard)?;
    let body = json!({
        "key": public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "name": NAME,
        "serial_number": random(8)?.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
    });
    let response = api
        .request(http::Method::POST, "/reg", None, Some(&body))
        .await
        .map_err(|error| error.to_string())?;
    let registered: Registered =
        serde_json::from_slice(&response).map_err(|_| "failed to parse registration response".to_owned())?;
    let mut device = Device {
        access_token: registered.token.ok_or("registration response missing access token")?,
        id: registered.id,
        ..Device::default()
    };
    match tunnel {
        Tunnel::WireGuard => {
            let config = registered.config.ok_or("registration response missing tunnel config")?;
            adopt(&mut device, Tunnel::WireGuard, private_key, registered.account, config)?;
        }
        Tunnel::Masque => enroll(&mut device, Tunnel::Masque, api)
            .await
            .map_err(|error| format!("key enrollment failed: {error}"))?,
    }
    Ok(device)
}

/// Device name shown in the Cloudflare account device list.
const NAME: &str = "Cage";

/// Generates a key pair, returning the storage-formatted private key and API-formatted public key, both in Base64.
fn generate_key(tunnel: Tunnel) -> Result<(String, String), String> {
    match tunnel {
        Tunnel::Masque => {
            let (private_key, public_key) = super::tls::generate_key()?;
            Ok((B64.encode(private_key), B64.encode(public_key)))
        }
        Tunnel::WireGuard => {
            let mut secret = [0; 32];
            getrandom::fill(&mut secret).map_err(|error| error.to_string())?;
            let secret = boringtun::x25519::StaticSecret::from(secret);
            let public = boringtun::x25519::PublicKey::from(&secret);
            Ok((B64.encode(secret.to_bytes()), B64.encode(public.as_bytes())))
        }
    }
}

/// Enrolls a newly generated key on the device and switches its transport type.
async fn enroll(device: &mut Device, tunnel: Tunnel, api: &Api) -> Result<(), ApiError> {
    let (private_key, public_key) = generate_key(tunnel).map_err(ApiError::Other)?;
    let (key_type, tunnel_type) = match tunnel {
        Tunnel::Masque => ("secp256r1", "masque"),
        Tunnel::WireGuard => ("curve25519", "wireguard"),
    };
    let body = json!({
        "key": public_key,
        "key_type": key_type,
        "tunnel_type": tunnel_type,
        "name": NAME,
    });
    let response = api
        .request(
            http::Method::PATCH,
            &format!("/reg/{}", device.id),
            Some(&device.access_token),
            Some(&body),
        )
        .await?;
    let enrolled: Enrolled = serde_json::from_slice(&response)
        .map_err(|_| ApiError::Other("failed to parse key enrollment response".into()))?;
    adopt(device, tunnel, private_key, enrolled.account, enrolled.config).map_err(ApiError::Other)
}

/// Updates device credentials from the API-returned config and clears fields for the other key type.
fn adopt(
    device: &mut Device,
    tunnel: Tunnel,
    private_key: String,
    account: Account,
    config: DeviceConfig,
) -> Result<(), String> {
    let peer = config.peers.into_iter().next().ok_or("response missing endpoint info")?;
    device.endpoint_v4 = host(&peer.endpoint.v4);
    device.endpoint_v6 = host(&peer.endpoint.v6);
    device.ipv4 = config.interface.addresses.v4;
    device.ipv6 = config.interface.addresses.v6;
    if !account.license.is_empty() {
        device.license = account.license;
    }
    match tunnel {
        Tunnel::Masque => {
            device.private_key = private_key;
            device.endpoint_pub_key = peer.public_key;
            device.wireguard_private_key.clear();
            device.wireguard_peer_public_key.clear();
            device.client_id.clear();
        }
        Tunnel::WireGuard => {
            device.wireguard_private_key = private_key;
            device.wireguard_peer_public_key = peer.public_key;
            device.client_id = config.client_id;
            device.private_key.clear();
            device.endpoint_pub_key.clear();
        }
    }
    Ok(())
}

/// The API returns `address:port`, where the port is meaningless; keep only the address.
fn host(endpoint: &str) -> String {
    let host = match endpoint.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => endpoint,
    };
    host.trim_start_matches('[').trim_end_matches(']').to_owned()
}

/// Abbreviates device IDs and licenses in logs to their first and last 4 characters.
fn abbreviate(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "…".into();
    }
    format!(
        "{}…{}",
        chars[..4].iter().collect::<String>(),
        chars[chars.len() - 4..].iter().collect::<String>()
    )
}

fn wait_backoff(key: &str) -> Result<(), String> {
    let backoff = BACKOFF.lock().unwrap();
    if let Some((_, until)) = backoff.as_ref().and_then(|map| map.get(key))
        && let Some(remaining) = until.checked_duration_since(Instant::now())
    {
        return Err(format!(
            "WARP device registration failed; retrying in {}s",
            remaining.as_secs().max(1)
        ));
    }
    Ok(())
}

/// Doubles retry interval on consecutive failures: starts at 10s, capped at 30 minutes.
fn record_backoff(key: &str) {
    let mut backoff = BACKOFF.lock().unwrap();
    let entry = backoff
        .get_or_insert_default()
        .entry(key.to_owned())
        .or_insert((0, Instant::now()));
    entry.0 += 1;
    let delay = Duration::from_secs(10)
        .saturating_mul(1 << (entry.0 - 1).min(8))
        .min(Duration::from_secs(1800));
    entry.1 = Instant::now() + delay;
}

fn clear_backoff(key: &str) {
    if let Some(map) = BACKOFF.lock().unwrap().as_mut() {
        map.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outbound::{Direct, Exit};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    /// Mock device API: records requests and responds by method, path, and enrolled key type;
    /// device IDs in `revoked` return 401 on account checks and key enrollment.
    async fn serve(
        listener: tokio::net::TcpListener,
        requests: Arc<Mutex<Vec<(String, String, serde_json::Value)>>>,
        revoked: Arc<Mutex<Vec<String>>>,
    ) {
        let mut next = 0;
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap().to_owned();
            let path = parts.next().unwrap().trim_start_matches("/v0a4471").to_owned();
            let mut length = 0;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).await.unwrap();
                if header == "\r\n" {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).await.unwrap();
            let body = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            requests.lock().unwrap().push((method.clone(), path.clone(), body.clone()));
            let config = |key_type: &serde_json::Value| match key_type.as_str() {
                Some("secp256r1") => json!({
                    "peers": [{"public_key": "PEM", "endpoint": {"v4": "162.159.198.1:0", "v6": "[2606:4700:103::1]:0"}}],
                    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::2"}}
                }),
                _ => json!({
                    "client_id": "AQID",
                    "peers": [{"public_key": "WG", "endpoint": {"v4": "162.159.192.1:0", "v6": "[2606:4700:d0::1]:0"}}],
                    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::2"}}
                }),
            };
            let revoked = revoked.lock().unwrap().iter().any(|id| path.contains(id.as_str()));
            let (status, reply) = match (method.as_str(), path.as_str()) {
                ("POST", "/reg") => {
                    next += 1;
                    (200, json!({
                        "id": format!("device-{next}"),
                        "token": format!("token-{next}"),
                        "account": {"license": "own-license"},
                        "config": config(&body["key_type"])
                    }))
                }
                ("PATCH" | "GET", _) if revoked => {
                    (401, json!({"errors": [{"code": 1000, "message": "Unauthorized"}]}))
                }
                ("PATCH", _) => (200, json!({
                    "account": {"license": "own-license"},
                    "config": config(&body["key_type"])
                })),
                _ => (200, json!({})),
            };
            let reply = serde_json::to_vec(&reply).unwrap();
            let mut stream = reader.into_inner();
            stream
                .write_all(format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len()).as_bytes())
                .await
                .unwrap();
            stream.write_all(&reply).await.unwrap();
        }
    }

    #[tokio::test]
    async fn devices_register_once_persist_and_follow_license_and_transport_changes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/v0a4471", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let revoked = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn(serve(listener, requests.clone(), revoked.clone()));
        let directory = std::env::temp_dir().join(format!("cage-warp-{}", std::process::id()));
        set_data_dir(Some(directory.clone()));
        let api = Api::new(&base, Arc::new(Direct), Exit::default());
        let calls = || {
            requests
                .lock()
                .unwrap()
                .drain(..)
                .map(|(method, path, _)| format!("{method} {path}"))
                .collect::<Vec<_>>()
        };
        let mut registration = Registration {
            key: "warp café".into(),
            storage: Storage::Persistent,
            license: Some("abc-123".into()),
            tunnel: Tunnel::Masque,
        };

        let device = acquire(&registration, &api).await.unwrap();
        assert_eq!(
            calls(),
            ["POST /reg", "PATCH /reg/device-1", "PUT /reg/device-1/account"]
        );
        assert_eq!((device.endpoint_v4.as_str(), device.endpoint_v6.as_str()), ("162.159.198.1", "2606:4700:103::1"));
        assert_eq!((device.license.as_str(), device.applied_license.as_deref()), ("abc-123", Some("abc-123")));
        let file = directory.join("warp/warp%20caf%C3%A9.json");
        let saved: Device = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(saved, device);
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&file).unwrap()) & 0o777, 0o600);
        // The private key can be used directly to establish a tunnel.
        super::super::tls::Credentials::new(&device.private_key, &format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            B64.encode(super::super::tls::generate_key().unwrap().1)
        ))
        .unwrap();

        // When saved and license is unchanged, do not call the API; removing the license unbinds it.
        assert_eq!(acquire(&registration, &api).await.unwrap(), device);
        assert!(calls().is_empty());
        registration.license = None;
        assert_eq!(acquire(&registration, &api).await.unwrap().applied_license, None);
        assert_eq!(calls(), ["DELETE /reg/device-1/account"]);

        // Do not re-register while the device is valid; delete credentials and re-register if the API rejects it.
        let device = acquire(&registration, &api).await.unwrap();
        assert_eq!(renew(&registration, &device, &api).await.unwrap(), None);
        assert_eq!(calls(), ["GET /reg/device-1/account"]);
        revoked.lock().unwrap().push("device-1".into());
        let renewed = renew(&registration, &device, &api).await.unwrap().unwrap();
        assert_eq!(renewed.id, "device-2");
        assert_eq!(calls(), ["GET /reg/device-1/account", "POST /reg", "PATCH /reg/device-2"]);
        assert_eq!(load(&registration).unwrap().unwrap().id, "device-2");

        // In-memory storage writes no file and registers independently per storage key.
        let memory = Registration { key: "other".into(), storage: Storage::Memory, license: None, tunnel: Tunnel::Masque };
        assert_eq!(acquire(&memory, &api).await.unwrap().id, "device-3");
        assert!(!directory.join("warp/other.json").exists());
        assert_eq!(acquire(&memory, &api).await.unwrap().id, "device-3");
        calls();
        release(&base).await;
        assert_eq!(calls(), ["DELETE /reg/device-3"]);
        assert!(load(&memory).unwrap().is_none());

        // WireGuard transport registers with the local X25519 public key without switching to MASQUE; client_id is persisted too.
        let wireguard = Registration { key: "wg".into(), storage: Storage::Memory, license: None, tunnel: Tunnel::WireGuard };
        let device = acquire(&wireguard, &api).await.unwrap();
        let requests_made = requests.lock().unwrap().drain(..).collect::<Vec<_>>();
        assert_eq!(requests_made.len(), 1);
        let (method, path, body) = &requests_made[0];
        assert_eq!((method.as_str(), path.as_str(), &body["key_type"]), ("POST", "/reg", &json!("curve25519")));
        let secret: [u8; 32] = B64.decode(&device.wireguard_private_key).unwrap().try_into().unwrap();
        let public = boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(secret));
        assert_eq!(body["key"], json!(B64.encode(public.as_bytes())));
        assert_eq!(device.tunnel(), Tunnel::WireGuard);
        assert_eq!(
            (device.endpoint_v4.as_str(), device.wireguard_peer_public_key.as_str(), device.client_id.as_str(), device.private_key.as_str()),
            ("162.159.192.1", "WG", "AQID", "")
        );
        release(&base).await;
        calls();

        // When a saved device's key type does not match the transport, re-enroll via PATCH while keeping device ID and license intact;
        // the file retains usque fields, and switching back to MASQUE omits WireGuard fields again.
        registration.tunnel = Tunnel::WireGuard;
        let switched = acquire(&registration, &api).await.unwrap();
        assert_eq!(calls(), ["PATCH /reg/device-2"]);
        assert_eq!((switched.id.as_str(), switched.tunnel(), switched.endpoint_v4.as_str()), ("device-2", Tunnel::WireGuard, "162.159.192.1"));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("\"private_key\": \"\"") && text.contains("\"client_id\": \"AQID\""), "{text}");
        assert_eq!(load(&registration).unwrap().unwrap(), switched);
        registration.tunnel = Tunnel::Masque;
        let restored = acquire(&registration, &api).await.unwrap();
        assert_eq!(calls(), ["PATCH /reg/device-2"]);
        assert_eq!((restored.id.as_str(), restored.tunnel(), restored.endpoint_pub_key.as_str()), ("device-2", Tunnel::Masque, "PEM"));
        assert!(!std::fs::read_to_string(&file).unwrap().contains("wireguard"));

        // If the API rejects re-enrollment, treat the device as invalid, delete credentials, and register a new device.
        revoked.lock().unwrap().push("device-2".into());
        registration.tunnel = Tunnel::WireGuard;
        let renewed = acquire(&registration, &api).await.unwrap();
        assert_eq!(calls(), ["PATCH /reg/device-2", "POST /reg"]);
        assert_eq!((renewed.id.as_str(), renewed.tunnel()), ("device-5", Tunnel::WireGuard));

        set_data_dir(None);
        let error = acquire(&Registration { key: "new".into(), ..registration }, &api).await.unwrap_err();
        assert!(error.contains("storage: memory"), "{error}");
        std::fs::remove_dir_all(directory).unwrap();
    }
}
