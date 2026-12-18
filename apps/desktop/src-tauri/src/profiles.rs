mod transaction;

use profile::{
    FileStore, ProfileId, ProfileRevision,
    commands::{self, Command},
};
use serde_json::Value;
use std::fs;
use tauri::Manager;
use transaction::{Observation, Update};

#[tauri::command]
pub async fn profile_sync(
    window: tauri::WebviewWindow,
    credentials: Credentials,
    timestamp: String,
    request: profile::sync::SyncRequest,
) -> Result<profile::sync::SyncResult, String> {
    if window.label() != "main" {
        return Err(crate::l10n::text("profiles.syncUnavailable"));
    }
    profile::cloud_sync::profiles::synchronize(
        credentials.token,
        credentials.password,
        timestamp,
        request,
    )
    .await
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Credentials {
    pub token: String,
    pub password: String,
    pub username: Option<String>,
    #[serde(rename = "sessionToken")]
    pub session_token: Option<String>,
}

#[tauri::command]
pub fn profile_credentials(
    window: tauri::WebviewWindow,
    id: profile::ProfileId,
    save: Option<Credentials>,
) -> Result<Option<Credentials>, String> {
    if window.label() != "main" {
        return Err(crate::l10n::text("profiles.credentialsReadFailed"));
    }
    let entry = keyring::Entry::new("rs.cage.desktop.profiles", &id.0.to_string())
        .map_err(|_| crate::l10n::text("common.keychainUnavailable"))?;
    if let Some(credentials) = save {
        let value = serde_json::to_string(&credentials).map_err(|_| crate::l10n::text("profiles.credentialsSaveFailed"))?;
        entry.set_password(&value).map_err(|_| crate::l10n::text("profiles.credentialsSaveFailed"))?;
        return Ok(None);
    }
    match entry.get_password() {
        Ok(value) => serde_json::from_str(&value).map_err(|_| crate::l10n::text("profiles.credentialsReadFailed")),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(crate::l10n::text("common.keychainUnavailable")),
    }
}

#[derive(serde::Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ProfileRequest {
    List {
        legacy: Option<Value>,
    },
    Edit {
        command: Command,
        observation: Observation,
    },
    RecordRuntime {
        id: ProfileId,
        expected: ProfileRevision,
        config: Value,
        revision: u64,
        instance_id: String,
    },
}

#[tauri::command]
pub async fn profile_command(
    window: tauri::WebviewWindow,
    state: crate::BackendState<'_>,
    request: ProfileRequest,
) -> Result<Update, String> {
    if window.label() != "main" {
        return Err(crate::l10n::text("profiles.manageUnavailable"));
    }
    let directory = window
        .path()
        .app_data_dir()
        .map_err(|_| crate::l10n::text("profiles.dirUnavailable"))?
        .join("profiles");
    crate::blocking(state, move |backend| {
        // Other desktop windows or processes must wait until apply or rollback completes before reading or mutating the catalog.
        // Runtime IPC does not hold the FileStore file lock used for atomic replacement.
        fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join("desktop.lock"))
            .map_err(|e| e.to_string())?;
        lock.lock().map_err(|e| e.to_string())?;
        let store = FileStore::in_directory(directory);
        let profiles = match request {
            ProfileRequest::List { legacy } => {
                commands::run(&store, Command::List { legacy }).map_err(|e| e.to_string())?
            }
            ProfileRequest::Edit {
                command,
                observation,
            } => {
                return transaction::edit(
                    &store,
                    command,
                    observation,
                    |config| backend.validate(config),
                    |config, revision, instance| backend.apply(config, revision, instance),
                );
            }
            // Status refreshes only record already-applied configs; discard stale reads after a profile switch.
            ProfileRequest::RecordRuntime {
                id,
                expected,
                config,
                revision,
                instance_id,
            } => {
                let status = backend.status()?;
                if status.revision != revision || status.instance_id != instance_id {
                    return Err(crate::l10n::text("profiles.stale"));
                }
                transaction::record_runtime(&store, id, expected, config)?
            }
        };
        Ok(Update {
            profiles,
            status: None,
        })
    })
    .await
}
