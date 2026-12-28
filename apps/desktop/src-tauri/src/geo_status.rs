use geo::{DataFile, DataFiles};
use std::{path::PathBuf, sync::Mutex, time::UNIX_EPOCH};

#[derive(Clone, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FileStatus {
    #[serde(skip)]
    path: PathBuf,
    bytes: u64,
    modified: Option<u128>,
    source: &'static str,
    valid: bool,
}

#[derive(Clone, Default, PartialEq, serde::Serialize)]
pub(crate) struct Status {
    ip: Option<FileStatus>,
    site: Option<FileStatus>,
    asn: Option<FileStatus>,
}

static CACHE: Mutex<Option<(Status, DataFiles)>> = Mutex::new(None);

pub(crate) fn files() -> DataFiles {
    CACHE
        .lock()
        .unwrap()
        .as_ref()
        .map(|(_, files)| files.clone())
        .unwrap_or_default()
}

fn inspect(files: &DataFiles, file: DataFile, previous: Option<&FileStatus>) -> Option<FileStatus> {
    let path = files.path(file).ok()?;
    let metadata = path.metadata().ok().filter(|m| m.is_file())?;
    let bytes = metadata.len();
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis());
    if let Some(old) = previous
        && old.path == path
        && old.bytes == bytes
        && modified.is_some()
        && old.modified == modified
    {
        return Some(old.clone());
    }
    let source = if file.default_cache_directory().as_deref() == path.parent() {
        "default"
    } else if file.local_path().ok().as_ref() == Some(&path) {
        "local"
    } else {
        "provider"
    };
    let valid = bytes > 0
        && bytes <= geo::MAX_IMPORT_BYTES as u64
        && std::fs::read(&path).is_ok_and(|data| file.validate(&data).is_ok());
    Some(FileStatus {
        path,
        bytes,
        modified,
        source,
        valid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_only_valid_geo_files_as_ready_without_exposing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geosite.dat");
        let mut files = DataFiles::default();
        files.set(DataFile::Site, path.clone());
        assert!(inspect(&files, DataFile::Site, None).is_none());
        std::fs::write(&path, b"invalid").unwrap();
        let invalid = inspect(&files, DataFile::Site, None).unwrap();
        assert!(!invalid.valid);
        std::fs::write(&path, b"\x0a\x04\x0a\x02CN").unwrap();
        let valid = inspect(&files, DataFile::Site, Some(&invalid)).unwrap();
        assert!(valid.valid);
        assert_eq!(valid.bytes, 6);
        assert!(serde_json::to_value(valid).unwrap().get("path").is_none());
    }
}

#[tauri::command]
pub(crate) async fn geo_data_status(state: crate::BackendState<'_>) -> Result<Status, String> {
    crate::blocking(state, |backend| {
        // Match the active platform's provider overrides without fetching any data.
        let files = backend
            .saved_config()
            .ok()
            .flatten()
            .map(|config| engine::providers::geo_data_files(&config))
            .transpose()?
            .unwrap_or_default();
        let mut cache = CACHE.lock().unwrap();
        let previous = cache.as_ref().map(|(status, _)| status);
        let status = Status {
            ip: inspect(&files, DataFile::Ip, previous.and_then(|s| s.ip.as_ref())),
            site: inspect(
                &files,
                DataFile::Site,
                previous.and_then(|s| s.site.as_ref()),
            ),
            asn: inspect(&files, DataFile::Asn, previous.and_then(|s| s.asn.as_ref())),
        };
        if previous != Some(&status) {
            *cache = Some((status.clone(), files));
            drop(cache);
            *crate::IP_LOOKUP.lock().unwrap() = None;
        }
        Ok(status)
    })
    .await
}
