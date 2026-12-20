use maintenance::{
    Backend, Component, Deployment, Error, Manifest, PayloadFile, Phase, Result, Transaction,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

/// Canonical `TempDir` wrapper so macOS `/var -> /private/var` symlinks do not trigger
/// `inspect_directory` ancestor link rejections in tests.
struct TempDir(tempfile::TempDir);
impl TempDir {
    fn new() -> std::io::Result<Self> {
        let base = fs::canonicalize(std::env::temp_dir())?;
        tempfile::TempDir::new_in(base).map(Self)
    }
    fn path(&self) -> &Path {
        self.0.path()
    }
}

#[derive(Default)]
struct Service {
    calls: Vec<&'static str>,
    fail_preflight: bool,
    fail_verify: bool,
    fail_restore: bool,
    running: bool,
}
impl Backend for Service {
    fn remove(&mut self, _: &Deployment, _: &Value) -> Result<()> {
        self.calls.push("remove");
        self.running = false;
        Ok(())
    }
    fn prepare(&mut self, _: &Deployment) -> Result<()> {
        self.calls.push("prepare");
        if self.fail_preflight {
            return Err(Error("configuration preflight failed".into()));
        }
        Ok(())
    }
    fn snapshot(&mut self, _: &Deployment) -> Result<Value> {
        self.calls.push("snapshot");
        Ok(json!({"running": self.running, "enabled": false}))
    }
    fn quiesce(&mut self, _: &Deployment, _: &Value) -> Result<()> {
        self.calls.push("stop");
        self.running = false;
        Ok(())
    }
    fn apply(&mut self, _: &Deployment, snapshot: &Value) -> Result<()> {
        self.calls.push("apply");
        self.running = snapshot["running"].as_bool().unwrap();
        Ok(())
    }
    fn verify(&mut self, _: &Deployment, _: &Value) -> Result<()> {
        self.calls.push("verify");
        if self.fail_verify {
            Err(Error("health check failed".into()))
        } else {
            Ok(())
        }
    }
    fn restore(&mut self, _: &Deployment, snapshot: &Value) -> Result<()> {
        self.calls.push("restore");
        if self.fail_restore {
            return Err(Error("restore failed".into()));
        }
        self.running = snapshot["running"].as_bool().unwrap();
        Ok(())
    }
}

fn package(root: &Path, version: &str, runtime: &[u8]) -> Manifest {
    fs::create_dir_all(root).unwrap();
    let mut files = Vec::new();
    for (name, bytes, component) in [
        ("desktop.exe", version.as_bytes(), Component::Desktop),
        ("cage.exe", runtime, Component::Runtime),
    ] {
        fs::write(root.join(name), bytes).unwrap();
        files.push(PayloadFile {
            path: name.into(),
            size: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(bytes)),
            component,
        });
    }
    Manifest {
        schema: 1,
        version: version.into(),
        target: "x86_64-pc-windows-msvc".into(),
        runtime_protocol: 1,
        runtime_version: version.into(),
        files,
    }
}

#[test]
fn failed_preflight_leaves_live_service_and_installed_release_untouched() {
    let temp = TempDir::new().unwrap();
    let tx = Transaction::open(temp.path().join("app")).unwrap();
    let mut service = Service {
        running: true,
        ..Default::default()
    };
    let old = package(&temp.path().join("old"), "1.0.0", b"runtime1");
    tx.prepare(&old, &temp.path().join("old"), &mut service, |_| {})
        .unwrap();
    tx.apply(&mut service, |_| {}).unwrap();
    let installed = tx.installed().unwrap().unwrap();
    service.calls.clear();
    service.fail_preflight = true;
    let new = package(&temp.path().join("new"), "2.0.0", b"runtime2");
    assert!(
        tx.prepare(&new, &temp.path().join("new"), &mut service, |_| {})
            .is_err()
    );
    assert!(tx.apply(&mut service, |_| {}).is_err());
    tx.recover(&mut service, |_| {}).unwrap();
    assert_eq!(service.calls, ["prepare"]);
    assert!(service.running);
    assert_eq!(tx.installed().unwrap().unwrap().release, installed.release);
}

#[test]
fn install_update_preserves_intent_and_keeps_verified_rollback_copy() {
    let temp = TempDir::new().unwrap();
    let first = package(&temp.path().join("v1"), "1.0.0", b"runtime1");
    let second = package(&temp.path().join("v2"), "2.0.0", b"runtime2");
    let tx = Transaction::open(temp.path().join("app")).unwrap();
    let mut service = Service {
        running: true,
        ..Default::default()
    };
    tx.prepare(&first, &temp.path().join("v1"), &mut service, |_| {})
        .unwrap();
    assert!(service.running, "preparation must leave traffic running");
    assert_eq!(service.calls, ["prepare"]);
    tx.apply(&mut service, |_| {}).unwrap();
    let old = tx.installed().unwrap().unwrap();
    service.calls.clear();
    tx.prepare(&second, &temp.path().join("v2"), &mut service, |_| {})
        .unwrap();
    tx.apply(&mut service, |_| {}).unwrap();
    assert!(service.running);
    assert_eq!(tx.installed().unwrap().unwrap().manifest.version, "2.0.0");
    first
        .verify(&temp.path().join("app/versions").join(old.release))
        .unwrap();
    assert_eq!(
        service.calls,
        ["prepare", "snapshot", "stop", "apply", "verify"]
    );
}

#[test]
fn frontend_only_update_does_not_quiesce_backend() {
    let temp = TempDir::new().unwrap();
    let v1 = package(&temp.path().join("v1"), "1.0.0", b"same runtime");
    let v2 = package(&temp.path().join("v2"), "1.1.0", b"same runtime");
    let tx = Transaction::open(temp.path().join("app")).unwrap();
    let mut service = Service::default();
    tx.prepare(&v1, &temp.path().join("v1"), &mut service, |_| {})
        .unwrap();
    tx.apply(&mut service, |_| {}).unwrap();
    service.calls.clear();
    tx.prepare(&v2, &temp.path().join("v2"), &mut service, |_| {})
        .unwrap();
    tx.apply(&mut service, |_| {}).unwrap();
    assert!(!service.calls.contains(&"stop"));
    assert!(
        !service.running,
        "a previously stopped service must stay stopped"
    );
}

#[test]
fn health_failure_restores_old_install_and_service_intent() {
    let temp = TempDir::new().unwrap();
    let v1 = package(&temp.path().join("v1"), "1.0.0", b"old");
    let v2 = package(&temp.path().join("v2"), "2.0.0", b"new");
    let tx = Transaction::open(temp.path().join("app")).unwrap();
    let mut service = Service {
        running: true,
        ..Default::default()
    };
    tx.prepare(&v1, &temp.path().join("v1"), &mut service, |_| {})
        .unwrap();
    tx.apply(&mut service, |_| {}).unwrap();
    let previous = tx.installed().unwrap();
    tx.prepare(&v2, &temp.path().join("v2"), &mut service, |_| {})
        .unwrap();
    service.fail_verify = true;
    assert!(tx.apply(&mut service, |_| {}).is_err());
    assert_eq!(tx.pending().unwrap(), Some(Phase::RolledBack));
    assert_eq!(tx.installed().unwrap(), previous);
    assert!(service.running);
}

#[test]
fn incomplete_rollback_survives_restart_and_blocks_new_operations() {
    let temp = TempDir::new().unwrap();
    let manifest = package(&temp.path().join("payload"), "1.0.0", b"runtime");
    let root = temp.path().join("app");
    let tx = Transaction::open(&root).unwrap();
    let mut service = Service {
        fail_verify: true,
        fail_restore: true,
        ..Default::default()
    };
    tx.prepare(
        &manifest,
        &temp.path().join("payload"),
        &mut service,
        |_| {},
    )
    .unwrap();
    assert!(tx.apply(&mut service, |_| {}).is_err());
    assert_eq!(tx.pending().unwrap(), Some(Phase::RecoveryRequired));
    drop(tx);
    let tx = Transaction::open(root).unwrap();
    assert!(
        tx.prepare(
            &manifest,
            &temp.path().join("payload"),
            &mut service,
            |_| {}
        )
        .is_err()
    );
    service.fail_restore = false;
    tx.recover(&mut service, |_| {}).unwrap();
    assert_eq!(tx.pending().unwrap(), Some(Phase::RolledBack));
    assert!(tx.installed().unwrap().is_none());
}

#[test]
fn interrupted_switch_recovers_from_snapshot_persisted_before_stop() {
    let temp = TempDir::new().unwrap();
    let manifest = package(&temp.path().join("payload"), "1.0.0", b"runtime");
    let root = temp.path().join("app");
    let tx = Transaction::open(&root).unwrap();
    let mut service = Service {
        running: true,
        ..Default::default()
    };
    tx.prepare(
        &manifest,
        &temp.path().join("payload"),
        &mut service,
        |_| {},
    )
    .unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tx.apply(&mut service, |event| {
            if event.phase == Phase::Switching {
                panic!("simulated process termination");
            }
        })
        .unwrap();
    }));
    assert!(panic.is_err());
    drop(tx);
    let tx = Transaction::open(root).unwrap();
    assert_eq!(tx.pending().unwrap(), Some(Phase::Switching));
    tx.recover(&mut service, |_| {}).unwrap();
    assert!(service.running);
    assert!(service.calls.contains(&"restore"));
}

#[test]
fn corrupt_payload_never_stops_service_and_can_be_cancelled_after_restart() {
    let temp = TempDir::new().unwrap();
    let manifest = package(&temp.path().join("payload"), "1.0.0", b"runtime");
    fs::write(temp.path().join("payload/cage.exe"), b"tampered").unwrap();
    let root = temp.path().join("app");
    let tx = Transaction::open(&root).unwrap();
    let mut service = Service::default();
    assert!(
        tx.prepare(
            &manifest,
            &temp.path().join("payload"),
            &mut service,
            |_| {}
        )
        .is_err()
    );
    assert!(service.calls.is_empty());
    drop(tx);
    let tx = Transaction::open(root).unwrap();
    tx.recover(&mut service, |_| {}).unwrap();
    assert_eq!(tx.pending().unwrap(), Some(Phase::RolledBack));
}

#[test]
fn staged_copy_is_reverified_before_snapshot_and_service_mutation() {
    let temp = TempDir::new().unwrap();
    let manifest = package(&temp.path().join("payload"), "1.0.0", b"runtime");
    let root = temp.path().join("app");
    let tx = Transaction::open(&root).unwrap();
    let mut service = Service::default();
    tx.prepare(
        &manifest,
        &temp.path().join("payload"),
        &mut service,
        |_| {},
    )
    .unwrap();
    let release = fs::read_dir(root.join("versions"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(release.join("cage.exe"), b"tampered").unwrap();
    assert!(tx.apply(&mut service, |_| {}).is_err());
    assert_eq!(service.calls, ["prepare"]);
}

#[test]
fn rejects_unsafe_windows_names_aliases_and_component_conflicts() {
    let temp = TempDir::new().unwrap();
    let base = package(&temp.path().join("payload"), "1.0.0", b"runtime");
    for path in [
        "../escape",
        "C:/escape",
        "\\\\server\\file",
        "a/../file",
        "a//file",
        "a/CON.txt",
        "a/LPT1",
        "file:stream",
        "file.",
        "file ",
        "/absolute",
        "a\\b",
    ] {
        let mut manifest = base.clone();
        manifest.files[0].path = path.into();
        assert!(manifest.validate().is_err(), "{path}");
    }
    let mut duplicate = base.clone();
    duplicate.files[1].path = "DESKTOP.exe".into();
    assert!(duplicate.validate().is_err());
    let mut parent = base.clone();
    parent.files[1].path = "desktop.exe/child".into();
    assert!(parent.validate().is_err());
}

#[test]
fn refuses_downgrade() {
    let temp = TempDir::new().unwrap();
    let installed = package(&temp.path().join("installed"), "2.0.0", b"old");
    let tx = Transaction::open(temp.path().join("app")).unwrap();
    let mut service = Service::default();
    tx.prepare(
        &installed,
        &temp.path().join("installed"),
        &mut service,
        |_| {},
    )
    .unwrap();
    tx.apply(&mut service, |_| {}).unwrap();
    let source = temp.path().join("downgrade");
    let manifest = package(&source, "1.0.0", b"changed");
    let error = tx
        .prepare(&manifest, &source, &mut service, |_| {})
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("release downgrade is not allowed")
    );
}

#[test]
fn same_version_reinstall_verifies_payload_and_preserves_rollback() {
    for (runtime, fail_verify) in [(b"old".as_slice(), false), (b"new", false), (b"new", true)] {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("app");
        let first = package(&temp.path().join("first"), "2.0.0", b"old");
        let second = package(&temp.path().join("second"), "2.0.0", runtime);
        let tx = Transaction::open(&root).unwrap();
        let mut service = Service {
            running: true,
            ..Default::default()
        };
        tx.prepare(&first, &temp.path().join("first"), &mut service, |_| {})
            .unwrap();
        tx.apply(&mut service, |_| {}).unwrap();
        let old = tx.installed().unwrap().unwrap();
        service.calls.clear();
        service.fail_verify = fail_verify;
        tx.prepare(&second, &temp.path().join("second"), &mut service, |_| {})
            .unwrap();
        let result = tx.apply(&mut service, |_| {});
        let installed = tx.installed().unwrap().unwrap();
        assert!(service.running);
        assert_eq!(service.calls.contains(&"stop"), runtime != b"old");
        first
            .verify(&root.join("versions").join(&old.release))
            .unwrap();
        if fail_verify {
            assert!(result.is_err());
            assert_eq!(installed.release, old.release);
            assert_eq!(installed.manifest, first);
            assert!(service.calls.contains(&"restore"));
        } else {
            result.unwrap();
            assert_ne!(installed.release, old.release);
            assert_eq!(installed.manifest, second);
            second
                .verify(&root.join("versions").join(installed.release))
                .unwrap();
        }
    }
}

#[test]
fn lock_excludes_concurrent_install_and_releases_after_process_owner_drops() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("app");
    let first = Transaction::open(&root).unwrap();
    assert!(Transaction::open(&root).is_err());
    drop(first);
    assert!(Transaction::open(root).is_ok());
}

#[test]
fn refuses_unmanaged_directory_and_corrupt_persistent_record() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("other-app");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("user-file"), b"keep").unwrap();
    assert!(Transaction::open(&root).is_err());
    assert_eq!(fs::read(root.join("user-file")).unwrap(), b"keep");
    let root = temp.path().join("managed");
    let tx = Transaction::open(&root).unwrap();
    fs::write(root.join("installation.json"), b"{broken").unwrap();
    assert!(tx.installed().is_err());
}

#[test]
fn driver_or_shared_resource_change_requires_backend_switch() {
    for component in [Component::Driver, Component::Resource] {
        let temp = TempDir::new().unwrap();
        let mut v1 = package(&temp.path().join("v1"), "1.0.0", b"same runtime");
        let mut v2 = package(&temp.path().join("v2"), "1.1.0", b"same runtime");
        for (manifest, root, bytes) in [
            (&mut v1, temp.path().join("v1"), b"old"),
            (&mut v2, temp.path().join("v2"), b"new"),
        ] {
            fs::write(root.join("shared.dat"), bytes).unwrap();
            manifest.files.push(PayloadFile {
                path: "shared.dat".into(),
                size: 3,
                sha256: format!("{:x}", Sha256::digest(bytes)),
                component,
            });
        }
        let tx = Transaction::open(temp.path().join("app")).unwrap();
        let mut service = Service::default();
        tx.prepare(&v1, &temp.path().join("v1"), &mut service, |_| {})
            .unwrap();
        tx.apply(&mut service, |_| {}).unwrap();
        service.calls.clear();
        tx.prepare(&v2, &temp.path().join("v2"), &mut service, |_| {})
            .unwrap();
        tx.apply(&mut service, |_| {}).unwrap();
        assert!(service.calls.contains(&"stop"), "{component:?}");
    }
}

#[test]
fn verification_interruption_restores_but_committed_operation_is_not_rolled_back() {
    for phase in [Phase::Verifying, Phase::Committed] {
        let temp = TempDir::new().unwrap();
        let manifest = package(&temp.path().join("payload"), "1.0.0", b"runtime");
        let root = temp.path().join("app");
        let tx = Transaction::open(&root).unwrap();
        let mut service = Service::default();
        tx.prepare(
            &manifest,
            &temp.path().join("payload"),
            &mut service,
            |_| {},
        )
        .unwrap();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tx.apply(&mut service, |event| {
                    if event.phase == phase {
                        panic!("interruption");
                    }
                })
                .unwrap();
            }))
            .is_err()
        );
        drop(tx);
        let tx = Transaction::open(&root).unwrap();
        tx.recover(&mut service, |_| {}).unwrap();
        assert_eq!(tx.installed().unwrap().is_some(), phase == Phase::Committed);
        assert_eq!(
            service.calls.contains(&"restore"),
            phase != Phase::Committed
        );
    }
}

#[test]
fn external_protected_state_is_bound_to_exactly_one_installation() {
    let temp = TempDir::new().unwrap();
    let state = temp.path().join("state");
    let root = temp.path().join("app");
    let transaction = Transaction::open_with_state(&root, &state).unwrap();
    assert!(state.join("instance.json").is_file());
    assert!(!root.join(".maintenance").exists());
    assert!(Transaction::open_with_state(temp.path().join("other-app"), &state).is_err());
    drop(transaction);
    assert!(Transaction::open_with_state(root, state).is_ok());
}

#[test]
fn removal_commits_only_after_platform_removal_and_preserves_rollback_files() {
    let temp = TempDir::new().unwrap();
    let manifest = package(&temp.path().join("payload"), "1.0.0", b"runtime");
    let root = temp.path().join("app");
    let transaction = Transaction::open(&root).unwrap();
    let mut service = Service {
        running: true,
        ..Default::default()
    };
    transaction
        .prepare(
            &manifest,
            &temp.path().join("payload"),
            &mut service,
            |_| {},
        )
        .unwrap();
    transaction.apply(&mut service, |_| {}).unwrap();
    let installed = transaction.installed().unwrap().unwrap();
    service.calls.clear();
    transaction.prepare_removal(|_| {}).unwrap();
    assert!(transaction.installed().unwrap().is_some());
    transaction.apply(&mut service, |_| {}).unwrap();
    assert!(transaction.installed().unwrap().is_none());
    assert!(!service.running);
    assert_eq!(service.calls, ["snapshot", "stop", "remove"]);
    manifest
        .verify(&root.join("versions").join(installed.release))
        .unwrap();
}

#[test]
fn interrupted_removal_restores_previous_installation_record() {
    let temp = TempDir::new().unwrap();
    let manifest = package(&temp.path().join("payload"), "1.0.0", b"runtime");
    let root = temp.path().join("app");
    let transaction = Transaction::open(&root).unwrap();
    let mut service = Service {
        running: true,
        ..Default::default()
    };
    transaction
        .prepare(
            &manifest,
            &temp.path().join("payload"),
            &mut service,
            |_| {},
        )
        .unwrap();
    transaction.apply(&mut service, |_| {}).unwrap();
    let installed = transaction.installed().unwrap();
    transaction.prepare_removal(|_| {}).unwrap();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            transaction
                .apply(&mut service, |event| {
                    if event.phase == Phase::Verifying {
                        panic!("power loss after service removal");
                    }
                })
                .unwrap();
        }))
        .is_err()
    );
    drop(transaction);
    let transaction = Transaction::open(root).unwrap();
    transaction.recover(&mut service, |_| {}).unwrap();
    assert!(service.running);
    assert_eq!(transaction.installed().unwrap(), installed);
}
