use crate::{Component, Manifest, Result, inspect_directory, reject};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Installation {
    pub schema: u32,
    pub release: String,
    pub manifest: Manifest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    Preparing,
    Prepared,
    Switching,
    Verifying,
    Committed,
    RollingBack,
    RolledBack,
    RecoveryRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub phase: Phase,
    pub progress: u8,
    pub can_cancel: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Journal {
    id: String,
    schema: u32,
    phase: Phase,
    old: Option<Installation>,
    new: Installation,
    snapshot: Option<Value>,
    backend_changed: bool,
    #[serde(default)]
    removing: bool,
}

/// Implementations must be idempotent on recovery. `prepare` is online/read-only;
/// `snapshot` captures the final intent immediately before the short switch window.
/// Restore must handle a partially applied service/driver change, not just file copies.
pub trait Backend {
    fn prepare(&mut self, deployment: &Deployment) -> Result<()>;
    fn snapshot(&mut self, deployment: &Deployment) -> Result<Value>;
    fn quiesce(&mut self, deployment: &Deployment, snapshot: &Value) -> Result<()>;
    fn apply(&mut self, deployment: &Deployment, snapshot: &Value) -> Result<()>;
    fn verify(&mut self, deployment: &Deployment, snapshot: &Value) -> Result<()>;
    fn restore(&mut self, deployment: &Deployment, snapshot: &Value) -> Result<()>;
    fn remove(&mut self, _: &Deployment, _: &Value) -> Result<()> {
        Err(reject("removal is not supported by this platform adapter"))
    }
}

pub struct Deployment {
    pub transaction: String,
    pub previous: Option<PathBuf>,
    pub next: PathBuf,
    pub backend_changed: bool,
}

/// A transaction holds an OS file lock until dropped, including during recovery.
/// Release directories are immutable and retained for diagnostics/rollback.
pub struct Transaction {
    root: PathBuf,
    state: PathBuf,
    _lock: File,
}

impl Transaction {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let state = root.join(".maintenance");
        Self::open_with_state(root, state)
    }

    /// Production uses a protected ProgramData directory for snapshots and journal.
    /// The caller must bind this location to one installation instance.
    pub fn open_with_state(root: impl Into<PathBuf>, state: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let state = state.into();
        inspect_directory(&root)?;
        inspect_directory(&state)?;
        fs::create_dir_all(&root)?;
        if !state.exists() && fs::read_dir(&root)?.next().is_some() {
            return Err(reject(
                "installation directory is not managed by this installer",
            ));
        }
        fs::create_dir_all(&state)?;
        let binding = state.join("instance.json");
        let instance: Option<PathBuf> = read_optional(&binding)?;
        if let Some(instance) = instance {
            if instance != root {
                return Err(reject("maintenance state belongs to another installation"));
            }
        } else if fs::read_dir(&root)?.next().is_some() && state != root.join(".maintenance") {
            return Err(reject("cannot adopt an unmanaged installation directory"));
        }
        let lock_path = state.join("lock");
        inspect_directory(&lock_path)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)?;
        lock.try_lock()
            .map_err(|_| reject("another maintenance operation is running"))?;
        if !binding.exists() {
            write_json(&binding, &root)?;
        }
        let versions = root.join("versions");
        inspect_directory(&versions)?;
        fs::create_dir_all(versions)?;
        Ok(Self {
            root,
            state,
            _lock: lock,
        })
    }

    pub fn installed(&self) -> Result<Option<Installation>> {
        let record: Option<Installation> = read_optional(&self.root.join("installation.json"))?;
        if let Some(record) = &record {
            validate_record(record)?;
        }
        Ok(record)
    }

    pub fn pending(&self) -> Result<Option<Phase>> {
        Ok(self.journal()?.map(|j| j.phase))
    }

    pub fn prepare(
        &self,
        manifest: &Manifest,
        source: &Path,
        backend: &mut impl Backend,
        mut emit: impl FnMut(Event),
    ) -> Result<()> {
        manifest.validate()?;
        if let Some(journal) = self.journal()?
            && !matches!(journal.phase, Phase::Committed | Phase::RolledBack)
        {
            return Err(reject("an interrupted operation must be recovered first"));
        }
        let old = self.installed()?;
        if let Some(old) = &old {
            let current = semver::Version::parse(&old.manifest.version).unwrap();
            let next = semver::Version::parse(&manifest.version).unwrap();
            if next < current {
                return Err(reject("release downgrade is not allowed"));
            }
            // The old copy must be a verified rollback source before any service interruption.
            old.manifest.verify(&self.release_path(old))?;
        }
        let changed = old.as_ref().is_none_or(|old| {
            let components = |m: &Manifest| {
                let mut files: Vec<_> = m
                    .files
                    .iter()
                    // Resources may be consumed by the runtime. Only an explicitly
                    // desktop-only change can skip backend interruption safely.
                    .filter(|f| f.component != Component::Desktop)
                    .map(|f| {
                        (
                            f.path.clone(),
                            f.sha256.to_ascii_lowercase(),
                            f.component as u8,
                        )
                    })
                    .collect();
                files.sort();
                files
            };
            components(&old.manifest) != components(manifest)
        });
        let mut journal = Journal {
            id: Uuid::new_v4().to_string(),
            schema: 1,
            phase: Phase::Preparing,
            old,
            new: Installation {
                schema: 1,
                release: Uuid::new_v4().to_string(),
                manifest: manifest.clone(),
            },
            snapshot: None,
            backend_changed: changed,
            removing: false,
        };
        self.save(&journal)?;
        emit(event(Phase::Preparing));
        manifest.stage(source, &self.release_path(&journal.new))?;
        backend.prepare(&self.deployment(&journal))?;
        journal.phase = Phase::Prepared;
        self.save(&journal)?;
        emit(event(Phase::Prepared));
        Ok(())
    }

    /// Cancellation is allowed only before the switch. No backend mutation has occurred.
    pub fn cancel(&self, mut emit: impl FnMut(Event)) -> Result<()> {
        let mut journal = self
            .journal()?
            .ok_or_else(|| reject("no maintenance operation"))?;
        if !matches!(journal.phase, Phase::Preparing | Phase::Prepared) {
            return Err(reject("the version switch cannot be cancelled"));
        }
        journal.phase = Phase::RolledBack;
        self.save(&journal)?;
        emit(event(Phase::RolledBack));
        Ok(())
    }

    pub fn prepare_removal(&self, mut emit: impl FnMut(Event)) -> Result<()> {
        if let Some(journal) = self.journal()?
            && !matches!(journal.phase, Phase::Committed | Phase::RolledBack)
        {
            return Err(reject("an interrupted operation must be recovered first"));
        }
        let old = self
            .installed()?
            .ok_or_else(|| reject("installation is not present"))?;
        old.manifest.verify(&self.release_path(&old))?;
        let journal = Journal {
            id: Uuid::new_v4().to_string(),
            schema: 1,
            phase: Phase::Prepared,
            new: old.clone(),
            old: Some(old),
            snapshot: None,
            backend_changed: true,
            removing: true,
        };
        self.save(&journal)?;
        emit(event(Phase::Prepared));
        Ok(())
    }

    pub fn apply(&self, backend: &mut impl Backend, mut emit: impl FnMut(Event)) -> Result<()> {
        let mut journal = self
            .journal()?
            .ok_or_else(|| reject("no prepared operation"))?;
        if journal.phase != Phase::Prepared {
            return Err(reject("operation is not prepared"));
        }
        journal
            .new
            .manifest
            .verify(&self.release_path(&journal.new))?;
        let deployment = self.deployment(&journal);
        // Persist snapshot + Switching BEFORE the first mutating platform call.
        journal.snapshot = Some(backend.snapshot(&deployment)?);
        journal.phase = Phase::Switching;
        self.save(&journal)?;
        emit(event(Phase::Switching));
        let snapshot = journal.snapshot.as_ref().unwrap().clone();
        let apply = (|| {
            if deployment.backend_changed {
                backend.quiesce(&deployment, &snapshot)?;
            }
            if journal.removing {
                backend.remove(&deployment, &snapshot)?;
            } else {
                backend.apply(&deployment, &snapshot)?;
            }
            journal.phase = Phase::Verifying;
            self.save(&journal)?;
            emit(event(Phase::Verifying));
            if journal.removing {
                fs::remove_file(self.root.join("installation.json"))?;
            } else {
                backend.verify(&deployment, &snapshot)?;
                write_json(&self.root.join("installation.json"), &journal.new)?;
            }
            journal.phase = Phase::Committed;
            self.save(&journal)?;
            Ok(())
        })();
        if let Err(error) = apply {
            if let Err(recovery) = self.restore(&mut journal, backend, &mut emit) {
                return Err(reject(format!("{error}; recovery incomplete: {recovery}")));
            }
            return Err(error);
        }
        emit(event(Phase::Committed));
        Ok(())
    }

    pub fn recover(&self, backend: &mut impl Backend, mut emit: impl FnMut(Event)) -> Result<()> {
        let Some(mut journal) = self.journal()? else {
            return Ok(());
        };
        match journal.phase {
            Phase::Committed | Phase::RolledBack => Ok(()),
            Phase::Preparing | Phase::Prepared => self.cancel(emit),
            _ => self.restore(&mut journal, backend, &mut emit),
        }
    }

    fn restore(
        &self,
        journal: &mut Journal,
        backend: &mut impl Backend,
        emit: &mut impl FnMut(Event),
    ) -> Result<()> {
        journal.phase = Phase::RollingBack;
        self.save(journal)?;
        emit(event(Phase::RollingBack));
        let restored = (|| {
            if let Some(old) = &journal.old {
                old.manifest.verify(&self.release_path(old))?;
            }
            let snapshot = journal
                .snapshot
                .as_ref()
                .ok_or_else(|| reject("missing recovery snapshot"))?;
            backend.restore(&self.deployment(journal), snapshot)?;
            let record = self.root.join("installation.json");
            if let Some(old) = &journal.old {
                write_json(&record, old)?;
            } else if record.exists() {
                fs::remove_file(record)?;
            }
            Ok(())
        })();
        journal.phase = if restored.is_ok() {
            Phase::RolledBack
        } else {
            Phase::RecoveryRequired
        };
        self.save(journal)?;
        emit(event(journal.phase));
        restored
    }

    fn release_path(&self, record: &Installation) -> PathBuf {
        self.root.join("versions").join(&record.release)
    }
    fn deployment(&self, journal: &Journal) -> Deployment {
        Deployment {
            transaction: journal.id.clone(),
            previous: journal.old.as_ref().map(|old| self.release_path(old)),
            next: self.release_path(&journal.new),
            backend_changed: journal.backend_changed,
        }
    }
    fn journal(&self) -> Result<Option<Journal>> {
        let journal: Option<Journal> = read_optional(&self.state.join("active.json"))?;
        if let Some(journal) = &journal {
            Uuid::parse_str(&journal.id).map_err(|_| reject("invalid transaction identity"))?;
            if journal.schema != 1 {
                return Err(reject("unsupported transaction schema"));
            }
            validate_record(&journal.new)?;
            if let Some(old) = &journal.old {
                validate_record(old)?;
            }
        }
        Ok(journal)
    }
    fn save(&self, journal: &Journal) -> Result<()> {
        write_json(&self.state.join("active.json"), journal)
    }
}

fn validate_record(record: &Installation) -> Result<()> {
    if record.schema != 1
        || Uuid::parse_str(&record.release).is_err()
        || record.release.len() != 36
        || record.release.contains(['/', '\\'])
    {
        return Err(reject("invalid installation record"));
    }
    record.manifest.validate()
}

fn event(phase: Phase) -> Event {
    let progress = match phase {
        Phase::Preparing => 2,
        Phase::Prepared => 35,
        Phase::Switching => 55,
        Phase::Verifying => 90,
        Phase::Committed => 100,
        Phase::RollingBack | Phase::RecoveryRequired => 55,
        Phase::RolledBack => 0,
    };
    Event {
        phase,
        progress,
        can_cancel: matches!(phase, Phase::Preparing | Phase::Prepared),
    }
}

fn read_optional<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    inspect_directory(path)?;
    match File::open(path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(16 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > 16 * 1024 * 1024 {
                return Err(reject("maintenance record too large"));
            }
            Ok(Some(serde_json::from_slice(&bytes)?))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    inspect_directory(path)?;
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(&serde_json::to_vec_pretty(value)?)?;
        file.sync_all()?;
        drop(file);
        replace(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(windows)]
pub(crate) fn replace(source: &Path, destination: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let wide = |p: &Path| {
        p.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>()
    };
    let (source, destination) = (wide(source), wide(destination));
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace(source: &Path, destination: &Path) -> Result<()> {
    fs::rename(source, destination)?;
    if let Some(parent) = destination.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}
