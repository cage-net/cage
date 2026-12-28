use geo::{DataFile, DataFiles};
use std::{path::PathBuf, time::UNIX_EPOCH};

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileStatus {
    #[serde(skip)]
    path: PathBuf,
    bytes: u64,
    modified: Option<u128>,
    pub source: String,
    pub valid: bool,
}

#[derive(Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Status {
    pub ip: Option<FileStatus>,
    pub site: Option<FileStatus>,
    pub asn: Option<FileStatus>,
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
        source: source.into(),
        valid,
    })
}

#[derive(Default)]
pub struct Cache {
    pub status: Status,
    files: DataFiles,
    lookup: Option<geo::IpLookup>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct IpInfo {
    pub lan: bool,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    pub network: Option<String>,
}

impl Cache {
    pub fn refresh(&mut self, files: DataFiles) {
        let status = Status {
            ip: inspect(&files, DataFile::Ip, self.status.ip.as_ref()),
            site: inspect(&files, DataFile::Site, self.status.site.as_ref()),
            asn: inspect(&files, DataFile::Asn, self.status.asn.as_ref()),
        };
        if self.status.ip != status.ip || self.status.asn != status.asn {
            self.lookup = None;
        }
        self.files = files;
        self.status = status;
    }

    pub fn sites(&self) -> Result<Vec<String>, String> {
        geo::site_categories_with(&self.files).map_err(|e| e.to_string())
    }

    pub fn lookup(&mut self, ips: &[std::net::IpAddr]) -> Result<Vec<IpInfo>, String> {
        if ips.len() > 256 {
            return Err("Too many IP addresses in geo lookup".into());
        }
        let lookup = self
            .lookup
            .get_or_insert_with(|| geo::IpLookup::from_files(&self.files));
        Ok(ips
            .iter()
            .map(|ip| {
                let info = lookup.lookup(*ip);
                IpInfo {
                    lan: info.lan,
                    country: info.country,
                    asn: info.asn,
                    organization: info.organization,
                    network: info.network,
                }
            })
            .collect())
    }
}
