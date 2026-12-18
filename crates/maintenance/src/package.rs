use crate::{Result, reject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, io::Read, path::Path};

const MAX_FILES: usize = 20_000;
const MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Component {
    Desktop,
    Runtime,
    Driver,
    Resource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PayloadFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub component: Component,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub version: String,
    pub target: String,
    pub runtime_protocol: u32,
    pub runtime_version: String,
    pub files: Vec<PayloadFile>,
}

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if self.schema != 1 || self.runtime_protocol != 1 {
            return Err(reject("unsupported maintenance or runtime protocol"));
        }
        semver::Version::parse(&self.version).map_err(|_| reject("invalid release version"))?;
        let runtime = semver::Version::parse(&self.runtime_version)
            .map_err(|_| reject("invalid runtime component version"))?;
        if runtime > semver::Version::parse(&self.version).unwrap() {
            return Err(reject("runtime component is newer than this release"));
        }
        if self.target != "x86_64-pc-windows-msvc" {
            return Err(reject("this maintenance package only supports Windows x64"));
        }
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return Err(reject("invalid payload file count"));
        }
        let mut paths = BTreeSet::new();
        let mut bytes = 0u64;
        for file in &self.files {
            if file.path.eq_ignore_ascii_case(".maintenance-release.json") {
                return Err(reject("reserved release marker path"));
            }
            validate_relative(&file.path)?;
            if file.sha256.len() != 64 || !file.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(reject("invalid SHA-256"));
            }
            bytes = bytes
                .checked_add(file.size)
                .ok_or_else(|| reject("payload too large"))?;
            if bytes > MAX_BYTES || !paths.insert(file.path.to_ascii_lowercase()) {
                return Err(reject("oversized payload or duplicate Windows path"));
            }
        }
        for path in &paths {
            let mut parent = path.as_str();
            while let Some((head, _)) = parent.rsplit_once('/') {
                if paths.contains(head) {
                    return Err(reject("payload file conflicts with directory"));
                }
                parent = head;
            }
        }
        for component in [Component::Desktop, Component::Runtime] {
            if self
                .files
                .iter()
                .filter(|f| f.component == component)
                .count()
                != 1
            {
                return Err(reject(
                    "exactly one desktop and runtime executable are required",
                ));
            }
        }
        Ok(())
    }

    pub fn verify(&self, root: &Path) -> Result<()> {
        self.validate()?;
        inspect_directory(root)?;
        for file in &self.files {
            verify_file(root, file)?;
        }
        Ok(())
    }

    pub(crate) fn stage(&self, source: &Path, destination: &Path) -> Result<()> {
        self.validate()?;
        inspect_directory(source)?;
        // create_dir, rather than create_dir_all: never merge a release with stale files.
        fs::create_dir(destination)?;
        crate::transaction::write_json(&destination.join(".maintenance-release.json"), self)?;
        for entry in &self.files {
            let source_file = source.join(&entry.path);
            inspect_directory(&source_file)?;
            if !fs::symlink_metadata(&source_file)?.is_file() {
                return Err(reject("payload entry is not a regular file"));
            }
            let target = destination.join(&entry.path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut input = fs::File::open(source_file)?.take(entry.size + 1);
            let mut output = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&target)?;
            if std::io::copy(&mut input, &mut output)? != entry.size {
                return Err(reject("payload size mismatch"));
            }
            output.sync_all()?;
            verify_file(destination, entry)?;
        }
        Ok(())
    }
}

fn verify_file(root: &Path, entry: &PayloadFile) -> Result<()> {
    let path = root.join(&entry.path);
    inspect_directory(&path)?;
    let mut file = fs::File::open(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != entry.size {
        return Err(reject(format!(
            "payload size/type mismatch: {}",
            entry.path
        )));
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut bounded = (&mut file).take(entry.size + 1);
    loop {
        let count = bounded.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    if format!("{:x}", hash.finalize()) != entry.sha256.to_ascii_lowercase() {
        return Err(reject(format!("payload hash mismatch: {}", entry.path)));
    }
    Ok(())
}

fn validate_relative(path: &str) -> Result<()> {
    if path.is_empty() || !path.is_ascii() || path.len() > 200 || path.contains('\\') {
        return Err(reject("invalid payload path"));
    }
    for part in path.split('/') {
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with([' ', '.'])
            || part.bytes().any(|c| c < 32 || b"<>:\"|?*".contains(&c))
            || matches!(
                stem.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
            )
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && matches!(stem.as_bytes()[3], b'1'..=b'9'))
        {
            return Err(reject("unsafe Windows payload path"));
        }
    }
    Ok(())
}

/// Reject links/junctions at every existing ancestor. Privileged callers must also
/// secure ancestor ACLs; these checks alone cannot prevent a hostile concurrent rename.
pub fn inspect_directory(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(reject("absolute path required"));
    }
    for ancestor in path.ancestors() {
        if ancestor.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        }) {
            return Err(reject("non-normalized path"));
        }
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                let link = metadata.file_type().is_symlink();
                #[cfg(windows)]
                let link = {
                    use std::os::windows::fs::MetadataExt;
                    link || metadata.file_attributes() & 0x400 != 0
                };
                if link {
                    return Err(reject("links and reparse points are not allowed"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
