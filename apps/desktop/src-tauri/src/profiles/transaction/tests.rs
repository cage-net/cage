use super::*;
use profile::{ProfileRevision, SyncTarget};
use serde_json::json;

fn create(name: &str, config: Value, activate: bool) -> Command {
    Command::Create {
        name: name.into(),
        config,
        activate,
    }
}

fn observed(profiles: &ProfileSet<Value>) -> Observation {
    Observation {
        active_id: profiles.active_profile_id,
        revision: Some(17),
        instance_id: Some("runtime".into()),
    }
}

fn status() -> RuntimeStatus {
    serde_json::from_value(json!({"protocolVersion":1,"backendVersion":"1","backend":"listeners","instanceId":"runtime","revision":18,"phase":"connected","enabled":true,"canToggle":true,"message":"","capabilities":[]}))
    .unwrap()
}

fn no_apply(_: ProxyConfig, _: Option<u64>, _: Option<String>) -> Result<RuntimeStatus, String> {
    panic!("unexpected runtime write")
}

fn setup() -> (tempfile::TempDir, FileStore, ProfileSet<Value>) {
    let directory = tempfile::tempdir().unwrap();
    let store = FileStore::in_directory(directory.path());
    commands::run(
        &store,
        create(
            "A",
            json!({"capture":{"sourceMacInterfaces":["en0"]},"inbounds":[]}),
            true,
        ),
    )
    .unwrap();
    let profiles = commands::run(
        &store,
        create(
            "B",
            json!({"rules":["FINAL,REJECT"],"inbounds":[{"name":"profile-only","type":"mixed","listen":"127.0.0.1:1080"}]}),
            false,
        ),
    )
    .unwrap();
    let profiles = commands::run(
        &store,
        Command::BindRemote {
            id: profiles.profiles[1].id,
            expected: ProfileRevision(1),
            target: SyncTarget::Gist {
                gist_id: "remote".into(),
            },
            remote_revision: "v1".into(),
            writable: false,
        },
    )
    .unwrap();
    (directory, store, profiles)
}

#[test]
fn switch_inherits_device_fields_and_preserves_read_only_binding_and_revision() {
    let (_directory, store, before) = setup();
    let target = &before.profiles[1];
    let result = edit(
        &store,
        Command::Activate {
            id: target.id,
            expected: target.revision,
        },
        observed(&before),
        |_| panic!("unexpected validation"),
        |config, revision, instance| {
            assert_eq!(revision, Some(17));
            assert_eq!(instance.as_deref(), Some("runtime"));
            assert_eq!(config.source_mac_interfaces, ["en0"]);
            assert!(config.backend.is_none() && config.inbounds.is_empty());
            assert_eq!(config.rules, ["FINAL,REJECT"]);
            Ok(status())
        },
    )
    .unwrap();
    let saved = store.load::<Value>().unwrap().unwrap();
    assert!(result.profiles == saved);
    assert_eq!(result.status.unwrap().revision, 18);
    assert_eq!(saved.active_profile_id, Some(target.id));
    assert_eq!(
        saved.profiles[1].config,
        json!({"rules":["FINAL,REJECT"],"capture":{"sourceMacInterfaces":["en0"]},"inbounds":[]})
    );
    assert_eq!(saved.profiles[1].sync, target.sync);
    assert_eq!(saved.profiles[1].revision, target.revision);
}

#[test]
fn runtime_rejection_restores_switch_save_create_and_download() {
    let (_directory, store, before) = setup();
    let active = &before.profiles[0];
    let target = &before.profiles[1];
    let config = json!({"rules":["FINAL,DIRECT"]});
    for command in [
        Command::Activate {
            id: target.id,
            expected: target.revision,
        },
        Command::Save {
            id: active.id,
            expected: active.revision,
            config: config.clone(),
            local_state_only: false,
        },
        create("C", config.clone(), true),
        Command::Duplicate {
            id: target.id,
            name: "Copy".into(),
            activate: true,
        },
        Command::AcceptRemote {
            id: active.id,
            expected: active.revision,
            target: SyncTarget::Gist {
                gist_id: "another".into(),
            },
            baseline: None,
            remote_revision: "v2".into(),
            writable: true,
            config,
        },
    ] {
        let error = edit(
            &store,
            command,
            observed(&before),
            |_| panic!("unexpected validation"),
            |_, _, _| Err("background service restarted".into()),
        )
        .err()
        .unwrap();
        assert_eq!(error, "background service restarted");
        assert!(store.load::<Value>().unwrap().unwrap() == before);
    }
}

#[test]
fn first_profile_can_be_retried_after_runtime_failure() {
    let directory = tempfile::tempdir().unwrap();
    let store = FileStore::in_directory(directory.path());
    let empty = commands::run(&store, Command::List { legacy: None }).unwrap();
    let command = |activate| create("A", json!({}), activate);
    assert!(
        edit(
            &store,
            command(true),
            observed(&empty),
            |_| Ok(()),
            |_, _, _| Err("rejected".into())
        )
        .is_err()
    );
    assert!(store.load::<Value>().unwrap().unwrap() == empty);
    let result = edit(
        &store,
        command(false),
        observed(&empty),
        |_| Ok(()),
        |config, _, _| {
            assert!(config.backend.is_none());
            Ok(status())
        },
    )
    .unwrap();
    assert_eq!(result.profiles.profiles.len(), 1);
    assert_eq!(
        result.profiles.active_profile_id,
        Some(result.profiles.profiles[0].id)
    );
}

#[test]
fn catalog_write_failure_leaves_the_running_profile_alone() {
    let (directory, store, before) = setup();
    let lock = directory.path().join("profiles.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(lock).unwrap();

    let target = &before.profiles[1];
    let result = edit(
        &store,
        Command::Activate {
            id: target.id,
            expected: target.revision,
        },
        observed(&before),
        |_| Ok(()),
        no_apply,
    );
    assert!(result.is_err());
    assert!(store.load::<Value>().unwrap().unwrap() == before);
}

#[test]
fn stale_observations_and_invalid_catalog_changes_never_reach_runtime() {
    let (_directory, store, before) = setup();
    let target = &before.profiles[1];
    let mut stale = observed(&before);
    stale.active_id = Some(target.id);
    for (command, observation) in [
        (
            Command::Activate {
                id: target.id,
                expected: target.revision,
            },
            stale,
        ),
        (
            Command::Activate {
                id: target.id,
                expected: ProfileRevision(0),
            },
            observed(&before),
        ),
        (
            Command::AcceptRemote {
                id: before.profiles[0].id,
                expected: ProfileRevision(1),
                target: target.sync.as_ref().unwrap().target.clone(),
                remote_revision: "v2".into(),
                writable: true,
                baseline: None,
                config: json!({}),
            },
            observed(&before),
        ),
    ] {
        assert!(edit(&store, command, observation, |_| Ok(()), no_apply).is_err());
        assert!(store.load::<Value>().unwrap().unwrap() == before);
    }
}

#[test]
fn inactive_download_validates_then_updates_only_the_catalog() {
    let (_directory, store, before) = setup();
    let target = &before.profiles[1];
    let sync = target.sync.as_ref().unwrap();
    let command = || Command::AcceptRemote {
        id: target.id,
        expected: target.revision,
        target: sync.target.clone(),
        baseline: sync.baseline.clone(),
        remote_revision: "v2".into(),
        writable: false,
        config: json!({"rules":["FINAL,DIRECT"]}),
    };
    let error = edit(
        &store,
        command(),
        observed(&before),
        |_| Err("invalid config".into()),
        no_apply,
    )
    .err()
    .unwrap();
    assert_eq!(error, "invalid config");
    assert!(store.load::<Value>().unwrap().unwrap() == before);
    let result = edit(
        &store,
        command(),
        observed(&before),
        |config| {
            assert_eq!(config.rules, ["FINAL,DIRECT"]);
            Ok(())
        },
        no_apply,
    )
    .unwrap();
    assert!(result.status.is_none());
    assert_eq!(result.profiles.active_profile_id, before.active_profile_id);
    assert_eq!(result.profiles.profiles[1].revision, ProfileRevision(2));
    assert_eq!(
        result.profiles.profiles[1]
            .sync
            .as_ref()
            .unwrap()
            .baseline
            .as_ref()
            .unwrap()
            .remote_revision,
        "v2"
    );
}

#[test]
fn runtime_refresh_only_marks_shared_changes_for_upload() {
    let (_directory, store, before) = setup();
    let active = &before.profiles[0];
    commands::run(
        &store,
        Command::BindRemote {
            id: active.id,
            expected: active.revision,
            target: SyncTarget::Gist {
                gist_id: "writable".into(),
            },
            remote_revision: "v1".into(),
            writable: true,
        },
    )
    .unwrap();
    let device = json!({"capture":{"sourceMacInterfaces":["en1"]},"inbounds":[]});
    let saved = record_runtime(&store, active.id, active.revision, device).unwrap();
    assert_eq!(saved.profiles[0].revision, active.revision);
    assert_eq!(
        saved.profiles[0].sync.as_ref().unwrap().access,
        SyncAccess::ReadWrite {
            pending_upload_revision: None
        }
    );

    let updated = json!({"rules":["FINAL,DIRECT"],"capture":{"sourceMacInterfaces":["en1"]}});
    let saved = record_runtime(&store, active.id, active.revision, updated).unwrap();
    assert_eq!(saved.profiles[0].revision, ProfileRevision(2));
    assert_eq!(
        saved.profiles[0].sync.as_ref().unwrap().access,
        SyncAccess::ReadWrite {
            pending_upload_revision: Some(ProfileRevision(2))
        }
    );
    let inactive = &saved.profiles[1];
    assert!(record_runtime(&store, inactive.id, inactive.revision, json!({})).unwrap() == saved);
    assert!(record_runtime(&store, active.id, active.revision, json!({})).unwrap() == saved);
}

#[test]
fn rollback_preserves_a_newer_catalog_and_reports_both_errors() {
    let (_directory, store, before) = setup();
    let target = &before.profiles[1];
    let error = edit(
        &store,
        Command::Activate {
            id: target.id,
            expected: target.revision,
        },
        observed(&before),
        |_| Ok(()),
        |_, _, _| {
            commands::run(
                &store,
                Command::Rename {
                    id: target.id,
                    name: "External change".into(),
                },
            )
            .unwrap();
            Err("runtime rejected config".into())
        },
    )
    .err()
    .unwrap();
    assert!(error.contains("runtime rejected config") && error.contains("failed to restore profile"));
    assert_eq!(
        store.load::<Value>().unwrap().unwrap().profiles[1].name,
        "External change"
    );
}
