//! Local device management password, browser sessions, and desktop authorizations.

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);
const PAIRING_TTL: Duration = Duration::from_secs(120);
const MAX_PAIRINGS: usize = 8;
const MAX_SESSIONS: usize = 64;
const MAX_DEVICES: usize = 64;
const DEVICE_TTL_SECS: u64 = 90 * 24 * 60 * 60;
const MAX_PASSWORD_CHARS: usize = 256;
const MAX_PASSWORD_BYTES: usize = MAX_PASSWORD_CHARS * 4;

#[derive(Debug)]
pub enum LoginError {
    Unconfigured,
    InvalidPassword,
    TryLater,
    Unavailable,
}

struct Session {
    token: String,
    host: String,
    expires: Instant,
}

#[derive(Clone, Deserialize, Serialize)]
struct Device {
    digest: [u8; 32],
    host: String,
    expires: u64,
}

#[derive(Deserialize, Serialize)]
struct SavedDevices {
    password_generation: Option<[u8; 32]>,
    devices: Vec<Device>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingPrompt {
    pub id: String,
    pub code: String,
    pub remaining_secs: u64,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PairingStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

struct Pairing {
    id: String,
    code: String,
    digest: [u8; 32],
    host: String,
    origin: String,
    expires: Instant,
    status: PairingStatus,
}

fn digest(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default)]
struct State {
    password_hash: Option<Arc<str>>,
    sessions: VecDeque<Session>,
    devices: Vec<Device>,
    pairings: VecDeque<Pairing>,
    failures: u32,
    next_attempt: Option<Instant>,
}

pub struct ManagementAuth {
    path: PathBuf,
    device_path: PathBuf,
    state: Mutex<State>,
    password_work: Mutex<()>,
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| "Failed to generate secure credentials".to_string())?;
    Ok(bytes)
}

impl ManagementAuth {
    pub(super) fn load(state_path: &Path) -> Self {
        let directory = std::env::var_os("CAGE_MANAGEMENT_STATE_DIR")
            .filter(|directory| !directory.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| state_path.parent().unwrap_or(Path::new(".")).to_path_buf());
        let path = directory.join("management-password.phc");
        let mut password_unreadable = false;
        let password_hash: Option<Arc<str>> = match std::fs::read_to_string(&path) {
            Ok(hash) if PasswordHash::new(hash.trim_end()).is_ok() => Some(hash.trim_end().into()),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            _ => {
                password_unreadable = true;
                tracing::warn!("failed to read management password; reset it locally");
                None
            }
        };
        let device_path = directory.join("management-devices.json");
        let devices = match (
            password_hash.as_deref(),
            crate::storage::read_json::<SavedDevices>(&device_path),
        ) {
            (hash, Ok(Some(saved))) if !password_unreadable && saved.password_generation == hash.map(digest) => {
                saved.devices
            }
            (_, Err(error)) => {
                tracing::warn!(%error, "failed to read desktop authorizations");
                Vec::new()
            }
            _ => Vec::new(),
        };
        Self {
            path,
            device_path,
            state: Mutex::new(State {
                password_hash,
                devices,
                ..State::default()
            }),
            password_work: Mutex::new(()),
        }
    }

    pub(super) fn set_password(&self, password: &str) -> Result<(), String> {
        if !(15..=MAX_PASSWORD_CHARS).contains(&password.chars().count()) {
            return Err("Management password must be between 15 and 256 characters.".into());
        }
        let _work = self.password_work.lock().unwrap();
        let salt =
            SaltString::encode_b64(&random_bytes::<16>()?).map_err(|_| "Failed to generate password salt")?;
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| "Failed to save management password")?
            .to_string();

        let mut state = self.state.lock().unwrap();
        let result = crate::storage::write_atomic(&self.path, hash.as_bytes());
        // Even if directory fsync fails after replacing the file, sync in-memory state with the now-visible credential and revoke old sessions.
        if result.is_ok()
            || std::fs::read_to_string(&self.path).is_ok_and(|current| current == hash)
        {
            *state = State {
                password_hash: Some(hash.into()),
                ..State::default()
            };
        }
        result
    }

    pub fn configured(&self) -> bool {
        self.state.lock().unwrap().password_hash.is_some()
    }

    fn verify_password(&self, password: &str) -> Result<(), LoginError> {
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            return Err(LoginError::InvalidPassword);
        }
        let hash = {
            let state = self.state.lock().unwrap();
            let hash = state
                .password_hash
                .clone()
                .ok_or(LoginError::Unconfigured)?;
            if state
                .next_attempt
                .is_some_and(|deadline| deadline > Instant::now())
            {
                return Err(LoginError::TryLater);
            }
            hash
        };
        let parsed = PasswordHash::new(&hash).map_err(|_| LoginError::Unavailable)?;
        let valid = Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        if !valid {
            state.failures = (state.failures + 1).min(6);
            state.next_attempt =
                Some(now + Duration::from_secs((1 << (state.failures - 1)).min(30)));
            return Err(LoginError::InvalidPassword);
        }

        state.failures = 0;
        state.next_attempt = None;
        Ok(())
    }

    pub fn login(&self, password: &str, host: &str) -> Result<String, LoginError> {
        let _work = self
            .password_work
            .try_lock()
            .map_err(|_| LoginError::TryLater)?;
        self.verify_password(password)?;
        let token = new_token()?;
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.sessions.retain(|session| session.expires > now);
        if state.sessions.len() >= MAX_SESSIONS {
            state.sessions.pop_front();
        }
        state.sessions.push_back(Session {
            token: token.clone(),
            host: host.to_ascii_lowercase(),
            expires: now + SESSION_TTL,
        });
        Ok(token)
    }

    pub fn authorize_device(&self, password: &str, host: &str) -> Result<String, LoginError> {
        let _work = self
            .password_work
            .try_lock()
            .map_err(|_| LoginError::TryLater)?;
        self.verify_password(password)?;
        let token = new_token()?;
        let mut state = self.state.lock().unwrap();
        let now = unix_seconds();
        let mut devices = state.devices.clone();
        devices.retain(|device| device.expires > now);
        if devices.len() >= MAX_DEVICES {
            devices.remove(0);
        }
        devices.push(Device {
            digest: digest(&token),
            host: host.to_ascii_lowercase(),
            expires: now + DEVICE_TTL_SECS,
        });
        self.save_devices(&mut state, devices)
            .map_err(|_| LoginError::Unavailable)?;
        Ok(token)
    }

    pub fn start_local_pairing(
        &self,
        digest: [u8; 32],
        host: &str,
        origin: &str,
    ) -> Result<PairingPrompt, LoginError> {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.pairings.retain(|pairing| pairing.expires > now);
        if let Some(pairing) = state.pairings.iter().find(|pairing| {
            pairing.digest == digest && pairing.host == host && pairing.origin == origin
        }) {
            return Ok(pairing.prompt(now));
        }
        if state.pairings.len() >= MAX_DEVICES || state.pairings.iter()
            .filter(|pairing| matches!(pairing.status, PairingStatus::Pending)).count() >= MAX_PAIRINGS {
            return Err(LoginError::TryLater);
        }
        let id = new_token()?;
        let code = format!("{:06}", u32::from_be_bytes(random_bytes().map_err(|_| LoginError::Unavailable)?) % 1_000_000);
        let pairing = Pairing {
            id,
            code,
            digest,
            host: host.into(),
            origin: origin.into(),
            expires: now + PAIRING_TTL,
            status: PairingStatus::Pending,
        };
        let prompt = pairing.prompt(now);
        state.pairings.push_back(pairing);
        Ok(prompt)
    }

    pub fn local_pairing_status(&self, id: &str, host: &str, origin: &str) -> PairingStatus {
        let now = Instant::now();
        self.state.lock().unwrap().pairings.iter()
            .find(|pairing| pairing.id == id && pairing.host == host && pairing.origin == origin && pairing.expires > now)
            .map_or(PairingStatus::Expired, |pairing| pairing.status)
    }

    pub(super) fn next_local_pairing(&self) -> Option<PairingPrompt> {
        let now = Instant::now();
        self.state.lock().unwrap().pairings.iter()
            .find(|pairing| pairing.expires > now && matches!(pairing.status, PairingStatus::Pending))
            .map(|pairing| pairing.prompt(now))
    }

    pub(super) fn decide_local_pairing(&self, id: &str, approve: bool) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        let index = state.pairings.iter().position(|pairing| pairing.id == id && pairing.expires > Instant::now())
            .ok_or("Authorization request has expired.")?;
        let pairing = &state.pairings[index];
        if !matches!(pairing.status, PairingStatus::Pending) {
            return Ok(());
        }
        if approve {
            let device = Device {
                digest: pairing.digest,
                host: pairing.host.to_ascii_lowercase(),
                expires: unix_seconds() + DEVICE_TTL_SECS,
            };
            let mut devices = state.devices.clone();
            let now = unix_seconds();
            devices.retain(|existing| existing.expires > now && !(existing.digest == device.digest && existing.host == device.host));
            if devices.len() >= MAX_DEVICES {
                return Err("Maximum number of authorized devices reached. Revoke one and try again.".into());
            }
            devices.push(device);
            self.save_devices(&mut state, devices)?;
        }
        state.pairings[index].status = if approve { PairingStatus::Approved } else { PairingStatus::Rejected };
        Ok(())
    }

    pub fn device_valid(&self, token: &str, host: &str) -> bool {
        let digest = digest(token);
        let now = unix_seconds();
        self.state.lock().unwrap().devices.iter().any(|device| {
            device.expires > now
                && device.host.eq_ignore_ascii_case(host)
                && device.digest == digest
        })
    }

    pub fn revoke_device(&self, token: &str, host: &str) -> Result<(), String> {
        let digest = digest(token);
        let mut state = self.state.lock().unwrap();
        let mut devices = state.devices.clone();
        devices.retain(|device| !device.host.eq_ignore_ascii_case(host) || device.digest != digest);
        if devices.len() != state.devices.len() {
            self.save_devices(&mut state, devices)?;
        }
        Ok(())
    }

    fn save_devices(&self, state: &mut State, devices: Vec<Device>) -> Result<(), String> {
        let saved = SavedDevices {
            password_generation: state.password_hash.as_deref().map(digest),
            devices,
        };
        let bytes = serde_json::to_vec(&saved).map_err(|error| error.to_string())?;
        let result = crate::storage::write_atomic(&self.device_path, &bytes);
        if result.is_ok() || std::fs::read(&self.device_path).is_ok_and(|current| current == bytes)
        {
            state.devices = saved.devices;
        }
        result
    }

    pub fn session_valid(&self, token: &str, host: &str) -> bool {
        let now = Instant::now();
        self.state.lock().unwrap().sessions.iter().any(|session| {
            session.expires > now
                && session.host.eq_ignore_ascii_case(host)
                && session.token == token
        })
    }

    pub fn logout(&self, token: &str, host: &str) {
        self.state
            .lock()
            .unwrap()
            .sessions
            .retain(|session| !session.host.eq_ignore_ascii_case(host) || session.token != token);
    }
}

impl Pairing {
    fn prompt(&self, now: Instant) -> PairingPrompt {
        PairingPrompt {
            id: self.id.clone(),
            code: self.code.clone(),
            remaining_secs: (self.expires - now).as_secs(),
        }
    }
}

fn new_token() -> Result<String, LoginError> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes::<32>().map_err(|_| LoginError::Unavailable)?))
}
