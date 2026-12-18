use crate::{ProfileSet, SyncAccess};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const STORE_VERSION: u32 = 1;
const STORE_FILE: &str = "profiles.json";
const LOCK_FILE: &str = "profiles.lock";

#[derive(Serialize, Deserialize)]
struct StoredProfiles<C> {
    version: u32,
    profiles: ProfileSet<C>,
}

/// Shared file-backed profile store; callers provide a private writable directory per daemon instance.
#[derive(Debug, Clone)]
pub struct FileStore {
    directory: PathBuf,
}

impl FileStore {
    pub fn in_directory(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    /// Loads a complete committed snapshot, returning `None` if the store file does not exist yet.
    pub fn load<C: DeserializeOwned>(&self) -> io::Result<Option<ProfileSet<C>>> {
        let file = match File::open(self.directory.join(STORE_FILE)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let stored: StoredProfiles<C> = serde_json::from_reader(BufReader::new(file))?;
        if stored.version != STORE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsupported profile store version",
            ));
        }
        validate(&stored.profiles)?;
        Ok(Some(stored.profiles))
    }

    /// Loads the latest snapshot under an exclusive lock, applies `change`, and commits the result.
    /// Starts from an empty profile set if the store file does not exist yet.
    ///
    /// The callback must update the configuration, revision, and pending-upload state atomically
    /// in a single mutation; if it returns an error, the previous snapshot is preserved.
    /// Keep the callback purely in-memory—perform network requests and other storage operations
    /// outside the lock. If directory sync fails after replacing the file, an error is returned
    /// and the caller can reload to confirm whether the commit succeeded.
    pub fn update<C, R>(
        &self,
        change: impl FnOnce(&mut ProfileSet<C>) -> io::Result<R>,
    ) -> io::Result<R>
    where
        C: Serialize + DeserializeOwned,
    {
        let _lock = self.lock()?;
        let mut profiles = self.load()?.unwrap_or_else(|| ProfileSet {
            active_profile_id: None,
            profiles: Vec::new(),
        });
        let result = change(&mut profiles)?;
        validate(&profiles)?;
        write_snapshot(&self.directory, profiles)?;
        Ok(result)
    }

    pub(crate) fn initialize<C>(
        &self,
        initial: impl FnOnce() -> io::Result<ProfileSet<C>>,
    ) -> io::Result<ProfileSet<C>>
    where
        C: Clone + Serialize + DeserializeOwned,
    {
        let _lock = self.lock()?;
        if let Some(profiles) = self.load()? {
            return Ok(profiles);
        }
        let profiles = initial()?;
        validate(&profiles)?;
        write_snapshot(&self.directory, profiles.clone())?;
        Ok(profiles)
    }

    fn lock(&self) -> io::Result<File> {
        fs::create_dir_all(&self.directory)?;
        // Keep the lock file separate so other processes still acquire the same lock when the data file is replaced.
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.directory.join(LOCK_FILE))?;
        lock.lock()?;
        Ok(lock)
    }
}

fn validate<C>(profiles: &ProfileSet<C>) -> io::Result<()> {
    let mut ids = HashSet::new();
    let mut targets = HashSet::new();
    for profile in &profiles.profiles {
        if !ids.insert(profile.id) {
            return invalid("Duplicate profile ID");
        }
        if let Some(sync) = &profile.sync {
            if !targets.insert(&sync.target) {
                return invalid("A sync target can only be bound to one profile");
            }
            if let Some(baseline) = &sync.baseline
                && baseline.local_revision > profile.revision
            {
                return invalid("Sync baseline is ahead of current profile revision");
            }
            if let SyncAccess::ReadWrite {
                pending_upload_revision: Some(revision),
            } = sync.access
                && revision != profile.revision
            {
                return invalid("Pending upload revision does not match current profile revision");
            }
        }
    }
    let active_is_valid = match profiles.active_profile_id {
        Some(active) => ids.contains(&active),
        None => ids.is_empty(),
    };
    if !active_is_valid {
        return invalid("Active profile is not in the profile list");
    }
    Ok(())
}

fn invalid(message: &str) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::InvalidData, message))
}

fn write_snapshot<C: Serialize>(directory: &Path, profiles: ProfileSet<C>) -> io::Result<()> {
    let mut staged = NamedTempFile::new_in(directory)?;
    {
        let mut writer = BufWriter::new(staged.as_file_mut());
        serde_json::to_writer(
            &mut writer,
            &StoredProfiles {
                version: STORE_VERSION,
                profiles,
            },
        )?;
        writer.flush()?;
    }
    staged.as_file().sync_all()?;
    staged
        .persist(directory.join(STORE_FILE))
        .map_err(|error| error.error)?;
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(())
}
