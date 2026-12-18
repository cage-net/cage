use profile::{
    FileStore, Profile, ProfileId, ProfileRevision, SyncAccess, SyncBinding, SyncTarget,
    commands::{self, Command},
};
use serde_json::json;
use std::{io, thread};
use uuid::Uuid;

fn create_profile(store: &FileStore) {
    let id = ProfileId(Uuid::from_u128(1));
    store
        .update(|profiles| {
            profiles.active_profile_id = Some(id);
            profiles.profiles.push(Profile {
                id,
                name: "Test".into(),
                revision: ProfileRevision(1),
                config: 1_u64,
                sync: Some(SyncBinding {
                    target: SyncTarget::Gist {
                        gist_id: "example".into(),
                    },
                    access: SyncAccess::ReadWrite {
                        pending_upload_revision: Some(ProfileRevision(1)),
                    },
                    baseline: None,
                    credential_ref: None,
                    decryption_key_ref: None,
                }),
            });
            Ok(())
        })
        .unwrap();
}

fn assert_saved(store: &FileStore, expected: u64) {
    let profiles = store.load::<u64>().unwrap().unwrap();
    let profile = &profiles.profiles[0];
    assert_eq!(profiles.active_profile_id, Some(profile.id));
    assert_eq!(profile.config, expected);
    assert_eq!(profile.revision, ProfileRevision(expected));
    assert_eq!(
        profile.sync.as_ref().unwrap().access,
        SyncAccess::ReadWrite {
            pending_upload_revision: Some(ProfileRevision(expected)),
        },
    );
}

#[test]
fn reopens_with_configuration_revision_and_pending_upload_together() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("profiles");
    let store = FileStore::in_directory(&directory);
    assert!(store.load::<u64>().unwrap().is_none());
    create_profile(&store);
    assert_saved(&FileStore::in_directory(&directory), 1);
}

#[test]
fn rejected_update_preserves_previously_committed_snapshot() {
    let directory = tempfile::tempdir().unwrap();
    let store = FileStore::in_directory(directory.path());
    create_profile(&store);
    let error = store
        .update::<u64, _>(|profiles| {
            let profile = &mut profiles.profiles[0];
            profile.config = 2;
            profile.revision = ProfileRevision(2);
            Ok(())
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_saved(&store, 1);
}

#[test]
fn concurrent_updates_use_the_latest_committed_revision() {
    let directory = tempfile::tempdir().unwrap();
    let store = FileStore::in_directory(directory.path());
    create_profile(&store);

    thread::scope(|scope| {
        for _ in 0..4 {
            let store = FileStore::in_directory(directory.path());
            scope.spawn(move || {
                store
                    .update::<u64, _>(|profiles| {
                        let profile = &mut profiles.profiles[0];
                        profile.config += 1;
                        profile.revision = ProfileRevision(profile.config);
                        profile.sync.as_mut().unwrap().access = SyncAccess::ReadWrite {
                            pending_upload_revision: Some(profile.revision),
                        };
                        Ok(())
                    })
                    .unwrap();
            });
        }
    });
    assert_saved(&store, 5);
}

#[test]
fn upload_acknowledgement_preserves_newer_pending_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let store = FileStore::in_directory(directory.path());
    let original = commands::run(
        &store,
        Command::List {
            legacy: Some(json!({"rules": ["MATCH,DIRECT"]})),
        },
    )
    .unwrap();
    let id = original.active_profile_id.unwrap();
    let bound = commands::run(
        &store,
        Command::BindRemote {
            id,
            expected: ProfileRevision(1),
            target: SyncTarget::Gist {
                gist_id: "abcd".into(),
            },
            remote_revision: "initial".into(),
            writable: true,
        },
    )
    .unwrap();
    let baseline = bound.profiles[0].sync.as_ref().unwrap().baseline.clone();
    for (revision, config) in [
        (1, json!({"rules": ["MATCH,REJECT"]})),
        (2, json!({"rules": []})),
    ] {
        commands::run(
            &store,
            Command::Save {
                id,
                expected: ProfileRevision(revision),
                config,
                local_state_only: false,
            },
        )
        .unwrap();
    }
    let result = commands::run(
        &store,
        Command::AcknowledgeUpload {
            id,
            target: SyncTarget::Gist {
                gist_id: "abcd".into(),
            },
            uploaded: ProfileRevision(2),
            baseline,
            remote_revision: "second".into(),
        },
    )
    .unwrap();
    let current = &result.profiles[0];
    assert_eq!(current.config, json!({"rules": []}));
    assert_eq!(current.revision, ProfileRevision(3));
    let sync = current.sync.as_ref().unwrap();
    assert_eq!(
        sync.baseline.as_ref().unwrap().local_revision,
        ProfileRevision(2)
    );
    assert_eq!(
        sync.access,
        SyncAccess::ReadWrite {
            pending_upload_revision: Some(ProfileRevision(3))
        }
    );
}
