//! Desktop profile catalog and runtime commit transactions. Callers must hold the desktop profile operation lock.
use engine::ProxyConfig;
use profile::{
    FileStore, ProfileId, ProfileRevision, ProfileSet, SyncAccess,
    commands::{self, Command},
};
use runtime::RuntimeStatus;
use serde_json::Value;
use std::io;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub active_id: Option<ProfileId>,
    pub revision: Option<u64>,
    pub instance_id: Option<String>,
}

#[derive(serde::Serialize)]
pub struct Update {
    pub profiles: ProfileSet<Value>,
    pub status: Option<RuntimeStatus>,
}

fn conflict() -> io::Error {
    io::Error::other(crate::l10n::text("profiles.stale"))
}

fn inherit_device_settings(target: &mut Value, current: &Value) -> Result<(), String> {
    let target = target.as_object_mut().ok_or_else(|| crate::l10n::text("profiles.invalidFormat"))?;
    let current = current.as_object().ok_or_else(|| crate::l10n::text("profiles.invalidFormat"))?;
    for key in [
        "capture",
        "egress",
        "observability",
        "controller",
        "inbounds",
    ] {
        if let Some(value) = current.get(key) {
            target.insert(key.into(), value.clone());
        } else {
            target.remove(key);
        }
    }
    Ok(())
}

fn decode(config: &Value) -> Result<ProxyConfig, String> {
    serde_json::from_value(config.clone()).map_err(|error| error.to_string())
}

// Directory fsync may still fail after atomic replacement; re-read to verify the catalog actually on disk.
fn replace(
    store: &FileStore,
    expected: &ProfileSet<Value>,
    next: &ProfileSet<Value>,
) -> Result<(), String> {
    if expected == next {
        return Ok(());
    }
    let result = store.update(|profiles| {
        if profiles != expected {
            return Err(conflict());
        }
        profiles.clone_from(next);
        Ok(())
    });
    match result {
        Err(_) if store.load().ok().flatten().as_ref() == Some(next) => Ok(()),
        other => other.map_err(|error| error.to_string()),
    }
}

/// Records runtime changes made by the backend or tray only if the profile is still active at the expected revision.
pub fn record_runtime(
    store: &FileStore,
    id: ProfileId,
    expected: ProfileRevision,
    config: Value,
) -> Result<ProfileSet<Value>, String> {
    let before = commands::run(store, Command::List { legacy: None }).map_err(|e| e.to_string())?;
    let Some(active) = before.profiles.iter().find(|profile| profile.id == id) else {
        return Ok(before);
    };
    if before.active_profile_id != Some(id)
        || active.revision != expected
        || active.config == config
    {
        return Ok(before);
    }
    let mut comparable = config.clone();
    inherit_device_settings(&mut comparable, &active.config)?;
    let local_state_only = comparable == active.config
        || active
            .sync
            .as_ref()
            .is_some_and(|s| s.access == SyncAccess::ReadOnly);
    let mut next = before.clone();
    Command::Save {
        id,
        expected,
        config,
        local_state_only,
    }
    .apply_to(&mut next)
    .map_err(|e| e.to_string())?;
    replace(store, &before, &next)?;
    Ok(next)
}

pub fn edit(
    store: &FileStore,
    command: Command,
    observed: Observation,
    validate: impl FnOnce(&ProxyConfig) -> Result<(), String>,
    apply: impl FnOnce(ProxyConfig, Option<u64>, Option<String>) -> Result<RuntimeStatus, String>,
) -> Result<Update, String> {
    let before = commands::run(store, Command::List { legacy: None }).map_err(|e| e.to_string())?;
    if before.active_profile_id != observed.active_id {
        return Err(conflict().to_string());
    }
    let active = before
        .profiles
        .iter()
        .find(|p| Some(p.id) == before.active_profile_id);
    let apply_to_runtime = match &command {
        Command::Activate { id, .. } => Some(*id) != before.active_profile_id,
        Command::Create { activate, .. } => *activate || active.is_none(),
        Command::Duplicate { activate, .. } => *activate,
        Command::AcceptRemote { id, .. } => Some(*id) == before.active_profile_id,
        Command::Save {
            id,
            local_state_only: false,
            ..
        } => {
            let current = active
                .filter(|p| p.id == *id)
                .ok_or_else(|| conflict().to_string())?;
            if current
                .sync
                .as_ref()
                .is_some_and(|s| s.access == SyncAccess::ReadOnly)
            {
                return Err(crate::l10n::text("profiles.readOnlySync"));
            }
            true
        }
        Command::Save {
            local_state_only: true,
            ..
        }
        | Command::List { .. }
        | Command::ImportRemote { .. } => {
            return Err(crate::l10n::text("profiles.unsupportedAction"));
        }
        _ => false,
    };
    if !apply_to_runtime
        && let Command::Create { config, .. } | Command::AcceptRemote { config, .. } = &command
    {
        validate(&decode(config)?)?;
    }

    let mut next = before.clone();
    command.apply_to(&mut next).map_err(|e| e.to_string())?;
    let config = if apply_to_runtime {
        let target = next
            .profiles
            .iter_mut()
            .find(|p| Some(p.id) == next.active_profile_id)
            .ok_or_else(|| conflict().to_string())?;
        if let Some(previous) = active
            && previous.id != target.id
        {
            inherit_device_settings(&mut target.config, &previous.config)?;
        }
        Some(decode(&target.config)?)
    } else {
        None
    };

    replace(store, &before, &next)?;
    let status = if let Some(config) = config {
        match apply(config, observed.revision, observed.instance_id) {
            Ok(status) => Some(status),
            Err(reason) => {
                replace(store, &next, &before)
                    .map_err(|error| {
                        crate::l10n::format(
                            "profiles.rollbackFailed",
                            &[("reason", &reason), ("detail", &error.to_string())],
                        )
                    })?;
                return Err(reason);
            }
        }
    } else {
        None
    };
    Ok(Update {
        profiles: next,
        status,
    })
}

#[cfg(test)]
mod tests;
