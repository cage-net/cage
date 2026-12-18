//! Profile operations exposed to local clients.

use crate::{
    FileStore, Profile, ProfileId, ProfileRevision, ProfileSet, SyncAccess, SyncBaseline,
    SyncBinding, SyncTarget,
};
use serde::Deserialize;
use serde_json::Value;
use std::io;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Command {
    List {
        legacy: Option<Value>,
    },
    Create {
        name: String,
        config: Value,
        #[serde(default)]
        activate: bool,
    },
    Duplicate {
        id: ProfileId,
        name: String,
        #[serde(default)]
        activate: bool,
    },
    Rename {
        id: ProfileId,
        name: String,
    },
    Delete {
        id: ProfileId,
    },
    Activate {
        id: ProfileId,
        expected: ProfileRevision,
    },
    Save {
        id: ProfileId,
        expected: ProfileRevision,
        config: Value,
        #[serde(default)]
        local_state_only: bool,
    },
    BindRemote {
        id: ProfileId,
        expected: ProfileRevision,
        target: SyncTarget,
        remote_revision: String,
        writable: bool,
    },
    Unbind {
        id: ProfileId,
    },
    ImportRemote {
        name: String,
        target: SyncTarget,
        remote_revision: String,
        writable: bool,
        config: Value,
    },
    AcceptRemote {
        id: ProfileId,
        expected: ProfileRevision,
        target: SyncTarget,
        baseline: Option<SyncBaseline>,
        remote_revision: String,
        writable: bool,
        config: Value,
    },
    AcknowledgeUpload {
        id: ProfileId,
        uploaded: ProfileRevision,
        target: SyncTarget,
        baseline: Option<SyncBaseline>,
        remote_revision: String,
    },
}

pub fn run(store: &FileStore, command: Command) -> io::Result<ProfileSet<Value>> {
    if let Command::List { legacy } = command {
        if let Some(profiles) = store.load()? {
            return Ok(profiles);
        }
        let Some(config) = legacy else {
            return Ok(ProfileSet {
                active_profile_id: None,
                profiles: Vec::new(),
            });
        };
        return store.initialize(|| {
            let mut profiles = ProfileSet {
                active_profile_id: None,
                profiles: Vec::new(),
            };
            insert(&mut profiles, "Default".into(), config, true)?;
            Ok(profiles)
        });
    }
    store.update(|profiles: &mut ProfileSet<Value>| {
        command.apply_to(profiles)?;
        Ok(profiles.clone())
    })
}

impl Command {
    /// Applies the mutation to the pending profile set while preserving revision and sync-binding checks.
    pub fn apply_to(self, profiles: &mut ProfileSet<Value>) -> io::Result<()> {
        match self {
            Command::List { .. } => return Err(io::Error::other("Listing profiles does not modify the store")),
            Command::Create {
                name,
                config,
                activate,
            } => insert(profiles, name, config, activate)?,
            Command::Duplicate { id, name, activate } => {
                let config = profiles
                    .profiles
                    .iter()
                    .find(|p| p.id == id)
                    .ok_or_else(not_found)?
                    .config
                    .clone();
                insert(profiles, name, config, activate)?;
            }
            Command::Rename { id, name } => entry(profiles, id)?.name = checked_name(name)?,
            Command::Delete { id } => {
                entry(profiles, id)?;
                if profiles.active_profile_id == Some(id) {
                    if profiles.profiles.len() > 1 {
                        return Err(io::Error::other("Switch to another profile first"));
                    }
                    profiles.active_profile_id = None;
                }
                profiles.profiles.retain(|profile| profile.id != id);
            }
            Command::Activate { id, expected } => {
                check_revision(entry(profiles, id)?, expected)?;
                profiles.active_profile_id = Some(id);
            }
            Command::Save {
                id,
                expected,
                config,
                local_state_only,
            } => {
                let profile = entry(profiles, id)?;
                check_revision(profile, expected)?;
                if profile.config != config {
                    if !local_state_only {
                        if profile
                            .sync
                            .as_ref()
                            .is_some_and(|sync| matches!(sync.access, SyncAccess::ReadOnly))
                        {
                            return Err(io::Error::other("This profile is read-only synced; duplicate it as a local profile first"));
                        }
                        advance(profile)?;
                        if let Some(SyncBinding {
                            access:
                                SyncAccess::ReadWrite {
                                    pending_upload_revision,
                                },
                            ..
                        }) = &mut profile.sync
                        {
                            *pending_upload_revision = Some(profile.revision);
                        }
                    }
                    profile.config = config;
                }
            }
            Command::BindRemote {
                id,
                expected,
                target,
                remote_revision,
                writable,
            } => {
                let profile = entry(profiles, id)?;
                check_revision(profile, expected)?;
                if profile.sync.is_some() {
                    return Err(conflict());
                }
                profile.sync = Some(remote_binding(
                    target,
                    writable,
                    SyncBaseline {
                        local_revision: expected,
                        remote_revision,
                    },
                ));
            }
            Command::Unbind { id } => entry(profiles, id)?.sync = None,
            Command::ImportRemote {
                name,
                target,
                remote_revision,
                writable,
                config,
            } => {
                if !profiles.profiles.is_empty() {
                    return Err(conflict());
                }
                insert(profiles, name, config, true)?;
                let profile = profiles.profiles.last_mut().expect("profile was inserted");
                profile.sync = Some(remote_binding(
                    target,
                    writable,
                    SyncBaseline {
                        local_revision: profile.revision,
                        remote_revision,
                    },
                ));
            }
            Command::AcceptRemote {
                id,
                expected,
                target,
                baseline,
                remote_revision,
                writable,
                config,
            } => {
                let profile = entry(profiles, id)?;
                check_revision(profile, expected)?;
                if let Some(sync) = &profile.sync {
                    check_binding(sync, &target, &baseline)?;
                } else if baseline.is_some() {
                    return Err(conflict());
                }
                if profile.config != config {
                    advance(profile)?;
                    profile.config = config;
                }
                let baseline = SyncBaseline {
                    local_revision: profile.revision,
                    remote_revision,
                };
                if let Some(sync) = &mut profile.sync {
                    sync.baseline = Some(baseline);
                    if !writable {
                        sync.access = SyncAccess::ReadOnly;
                    } else if let SyncAccess::ReadWrite {
                        pending_upload_revision,
                    } = &mut sync.access
                    {
                        *pending_upload_revision = None;
                    }
                } else {
                    profile.sync = Some(remote_binding(target, writable, baseline));
                }
            }
            Command::AcknowledgeUpload {
                id,
                uploaded,
                target,
                baseline,
                remote_revision,
            } => {
                let profile = entry(profiles, id)?;
                if uploaded > profile.revision {
                    return Err(conflict());
                }
                let sync = profile.sync.as_mut().ok_or_else(conflict)?;
                check_binding(sync, &target, &baseline)?;
                let SyncAccess::ReadWrite {
                    pending_upload_revision,
                } = &mut sync.access
                else {
                    return Err(conflict());
                };
                if *pending_upload_revision == Some(uploaded) {
                    *pending_upload_revision = None;
                }
                sync.baseline = Some(SyncBaseline {
                    local_revision: uploaded,
                    remote_revision,
                });
            }
        }
        Ok(())
    }
}

fn insert(
    profiles: &mut ProfileSet<Value>,
    name: String,
    config: Value,
    activate: bool,
) -> io::Result<()> {
    let id = ProfileId(Uuid::new_v4());
    profiles.profiles.push(Profile {
        id,
        name: checked_name(name)?,
        revision: ProfileRevision(1),
        config,
        sync: None,
    });
    if activate || profiles.active_profile_id.is_none() {
        profiles.active_profile_id = Some(id);
    }
    Ok(())
}

fn checked_name(name: String) -> io::Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(io::Error::other("Profile name must be 1 to 100 characters"));
    }
    Ok(name.into())
}

fn entry(profiles: &mut ProfileSet<Value>, id: ProfileId) -> io::Result<&mut Profile<Value>> {
    profiles
        .profiles
        .iter_mut()
        .find(|profile| profile.id == id)
        .ok_or_else(not_found)
}

fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "Profile not found")
}

fn conflict() -> io::Error {
    io::Error::other("Profile has changed; reload and try again")
}

fn check_revision(profile: &Profile<Value>, expected: ProfileRevision) -> io::Result<()> {
    if profile.revision == expected {
        Ok(())
    } else {
        Err(conflict())
    }
}

fn advance(profile: &mut Profile<Value>) -> io::Result<()> {
    profile.revision.0 = profile.revision.0.checked_add(1).ok_or_else(conflict)?;
    Ok(())
}

fn remote_binding(target: SyncTarget, writable: bool, baseline: SyncBaseline) -> SyncBinding {
    SyncBinding {
        target,
        baseline: Some(baseline),
        access: if writable {
            SyncAccess::ReadWrite {
                pending_upload_revision: None,
            }
        } else {
            SyncAccess::ReadOnly
        },
        credential_ref: None,
        decryption_key_ref: None,
    }
}

fn check_binding(
    sync: &SyncBinding,
    target: &SyncTarget,
    baseline: &Option<SyncBaseline>,
) -> io::Result<()> {
    if &sync.target == target && sync.baseline == *baseline {
        Ok(())
    } else {
        Err(conflict())
    }
}
