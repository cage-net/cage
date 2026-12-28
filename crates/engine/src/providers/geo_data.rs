//! Provider-backed Geo files are cached separately from subscription snapshots.
use super::{FetchError, FetchOutcome, Provider, ProviderFormat, fetch_geo};
use crate::{Engine, ProxyConfig};
use geo::{DataFile, DataFiles};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

const UPSTREAM: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release";
const FILES: [DataFile; 3] = [DataFile::Ip, DataFile::Site, DataFile::Asn];

#[derive(Clone, Copy)]
pub enum GeoRefresh<'a> {
    Due,
    /// Check every available source, even when no active rule references it.
    All,
    Source(&'a str),
}

struct GeoSource {
    provider: Provider,
    directory: PathBuf,
}

fn default_source(file: DataFile) -> Option<Provider> {
    let (id, name, upstream, format) = match file {
        DataFile::Ip => ("geoip", "GeoIP", "country.mmdb", ProviderFormat::GeoipMmdb),
        DataFile::Site => (
            "geosite",
            "GeoSite",
            "geosite.dat",
            ProviderFormat::GeositeDat,
        ),
        DataFile::Asn => return None,
    };
    Some(Provider {
        id: id.into(),
        name: name.into(),
        url: format!("{UPSTREAM}/{upstream}"),
        format,
        provider_update: None,
        user_agent: None,
        authorization: None,
        oauth_credential_id: None,
        update_interval_hours: 24,
    })
}

fn selection(
    providers: &[Provider],
    file: DataFile,
) -> Result<(Option<PathBuf>, Option<GeoSource>), String> {
    if let Ok(Some(path)) = geo::override_path(file)
        && path.is_file()
    {
        return Ok((Some(path), None));
    }
    let configured = providers.iter().find(|p| p.format.geo_file() == Some(file));
    if configured.is_none()
        && let Ok(path) = file.local_path()
        && path.is_file()
    {
        return Ok((Some(path), None));
    }
    let source = configured.cloned().or_else(|| default_source(file));
    let Some((provider, root)) = source.zip(geo::data_directory()) else {
        return Ok((None, None));
    };
    let directory = if configured.is_some() {
        source_directory(root, &provider)?
    } else {
        file.default_cache_directory()
            .expect("host data directory is set")
    };
    let path = directory.join(file.name());
    Ok((
        Some(path),
        Some(GeoSource {
            provider,
            directory,
        }),
    ))
}

fn source_directory(root: &Path, provider: &Provider) -> Result<PathBuf, String> {
    let identity = serde_json::to_vec(&(
        &provider.id,
        &provider.url,
        provider.format,
        &provider.authorization,
        &provider.oauth_credential_id,
        &provider.user_agent,
    ))
    .map_err(|error| error.to_string())?;
    Ok(root
        .join("providers")
        .join(format!("{:x}", Sha256::digest(identity))))
}

/// Resolve per-source files for the current platform, without downloading anything.
pub fn geo_data_files(config: &ProxyConfig) -> Result<DataFiles, String> {
    let providers = config.provider_definitions()?;
    let mut result = DataFiles::default();
    for file in FILES {
        if let (Some(path), _) = selection(&providers, file)? {
            result.set(file, path);
        }
    }
    Ok(result)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FileStamp {
    modified: SystemTime,
    length: u64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let metadata = path.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    Some(FileStamp {
        modified: metadata.modified().ok()?,
        length: metadata.len(),
    })
}

#[derive(Serialize, Deserialize)]
struct GeoCache {
    stamp: FileStamp,
    checked_at: u64,
    etag: Option<String>,
}

impl GeoSource {
    fn update_lock(&self) -> std::io::Result<fs::File> {
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.directory.join("update.lock"))?;
        lock.lock()?;
        Ok(lock)
    }

    fn cache(&self, stamp: &FileStamp) -> Option<GeoCache> {
        let bytes = fs::read(self.directory.join("snapshot.json")).ok()?;
        let cache: GeoCache = serde_json::from_slice(&bytes).ok()?;
        (&cache.stamp == stamp).then_some(cache)
    }

    fn record(&self, path: &Path, etag: Option<String>) -> std::io::Result<()> {
        let Some(stamp) = file_stamp(path) else {
            return Ok(());
        };
        let checked_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut metadata = NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(
            &mut metadata,
            &GeoCache {
                stamp,
                checked_at,
                etag,
            },
        )?;
        metadata.persist(self.directory.join("snapshot.json"))?;
        Ok(())
    }

    fn record_attempt(
        &self,
        path: &Path,
        previous: &Option<FileStamp>,
        etag: Option<String>,
    ) -> std::io::Result<()> {
        let _lock = self.update_lock()?;
        if &file_stamp(path) == previous {
            self.record(path, etag)?;
        }
        Ok(())
    }
}

pub struct GeoCacheStatus {
    pub updated_at: u64,
    pub checked_at: Option<u64>,
    pub etag: Option<String>,
}

pub fn geo_cache_status(provider: &Provider) -> Option<GeoCacheStatus> {
    let file = provider.format.geo_file()?;
    let directory = source_directory(geo::data_directory()?, provider).ok()?;
    let stamp = file_stamp(&directory.join(file.name()))?;
    let source = GeoSource {
        provider: provider.clone(),
        directory,
    };
    let cache = source.cache(&stamp);
    Some(GeoCacheStatus {
        updated_at: stamp.modified.duration_since(UNIX_EPOCH).ok()?.as_secs(),
        checked_at: cache.as_ref().map(|state| state.checked_at),
        etag: cache.and_then(|state| state.etag),
    })
}

struct Staged {
    source: GeoSource,
    destination: PathBuf,
    previous: Option<FileStamp>,
    file: NamedTempFile,
    etag: Option<String>,
}

impl Staged {
    fn publish(self) -> Result<bool, String> {
        // Shared mobile containers can be prepared by the app and VPN extension at the same time.
        let _lock = self
            .source
            .update_lock()
            .map_err(|error| error.to_string())?;
        if file_stamp(&self.destination) != self.previous {
            return Ok(false);
        }
        self.file
            .persist(&self.destination)
            .map_err(|error| error.to_string())?;
        if let Err(error) = self.source.record(&self.destination, self.etag) {
            tracing::warn!(%error, "Failed to record geo data update state");
        }
        Ok(true)
    }
}

/// Prepare rule data for a foreground service or an already authorized profile.
pub async fn prepare_geo(config: &ProxyConfig, mobile: Option<bool>) -> Result<bool, String> {
    prepare_geo_with(
        config,
        mobile,
        GeoRefresh::Due,
        async |provider, draft, directory, etag| {
            if provider.oauth_credential_id.is_some() {
                return Err(
                    "Geo data provider requires authorization via app or system service".into(),
                );
            }
            fetch_geo(provider, draft, directory, etag).await
        },
    )
    .await
}

pub async fn prepare_geo_with(
    config: &ProxyConfig,
    mobile: Option<bool>,
    refresh: GeoRefresh<'_>,
    fetch: impl AsyncFn(
        &Provider,
        &ProxyConfig,
        &Path,
        Option<&str>,
    ) -> Result<FetchOutcome<NamedTempFile>, FetchError>,
) -> Result<bool, String> {
    let effective = config.effective()?;
    let required = match refresh {
        GeoRefresh::All => FILES.to_vec(),
        GeoRefresh::Due => crate::engine::required_geo_files(&effective, mobile)?,
        GeoRefresh::Source(id) => vec![
            effective
                .providers
                .iter()
                .find(|provider| provider.id == id)
                .and_then(|provider| provider.format.geo_file())
                .ok_or("Geo data provider not found")?,
        ],
    };
    let force = !matches!(refresh, GeoRefresh::Due);
    let mut paths = geo_data_files(&effective)?;
    let mut staged = Vec::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for file in required {
        let (Some(destination), Some(source)) = selection(&effective.providers, file)? else {
            continue;
        };
        let previous = file_stamp(&destination);
        let cache = previous.as_ref().and_then(|stamp| source.cache(stamp));
        if previous.is_some() && !force {
            let interval = source.provider.update_interval_hours * 3600;
            let last_checked = cache.as_ref().map_or_else(
                || {
                    previous
                        .as_ref()
                        .and_then(|stamp| stamp.modified.duration_since(UNIX_EPOCH).ok())
                        .map_or(now, |time| time.as_secs())
                },
                |cache| cache.checked_at,
            );
            if interval == 0 || now.saturating_sub(last_checked) < interval {
                continue;
            }
        }
        let previous_etag = cache.and_then(|cache| cache.etag);
        let load = async {
            fs::create_dir_all(&source.directory).map_err(|error| error.to_string())?;
            let response = fetch(
                &source.provider,
                config,
                &source.directory,
                previous_etag.as_deref(),
            )
            .await
            .map_err(|error| error.message)?;
            match response {
                FetchOutcome::NotModified { .. } => {
                    source
                        .record_attempt(&destination, &previous, previous_etag.clone())
                        .map_err(|error| error.to_string())?;
                    Ok(None)
                }
                FetchOutcome::Modified { body, headers, .. } => {
                    file.validate(&fs::read(body.path()).map_err(|error| error.to_string())?)?;
                    let etag = headers
                        .into_iter()
                        .find(|(name, _)| name == "etag")
                        .map(|(_, value)| value);
                    Ok(Some((body, etag)))
                }
            }
        }
        .await;
        let fetched: Result<Option<(NamedTempFile, Option<String>)>, String> = load;
        match fetched {
            Ok(Some((body, etag))) => {
                paths.set(file, body.path().to_owned());
                staged.push(Staged {
                    source,
                    destination,
                    previous,
                    file: body,
                    etag,
                });
            }
            Ok(None) => {}
            Err(error) if !force && previous.is_some() => {
                let _ = source.record_attempt(&destination, &previous, previous_etag);
                tracing::warn!(
                    %error,
                    file = file.name(),
                    "Geo data update failed; continuing with cached data"
                );
            }
            Err(error) => return Err(format!("Failed to fetch geo data '{}': {error}", file.name())),
        }
    }
    if staged.is_empty() {
        return Ok(false);
    }
    if let Err(error) = Engine::build_with_geo(&effective, mobile, &paths) {
        if !force && staged.iter().all(|item| item.previous.is_some()) {
            for item in &staged {
                let etag = item
                    .previous
                    .as_ref()
                    .and_then(|stamp| item.source.cache(stamp))
                    .and_then(|cache| cache.etag);
                let _ = item
                    .source
                    .record_attempt(&item.destination, &item.previous, etag);
            }
            tracing::warn!(%error, "Geo data validation failed; continuing with cached data");
            return Ok(false);
        }
        return Err(error);
    }
    let mut changed = false;
    for item in staged {
        changed |= item.publish()?;
    }
    Ok(changed)
}
