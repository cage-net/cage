use super::Snapshot;
use crate::{Controller, SavedState};
use engine::{ProxyConfig, providers::Provider};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CachedSnapshot {
    #[serde(flatten)]
    pub(super) snapshot: Snapshot,
    // Stale snapshots can still serve resources; their ETag may come from a failed response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) request_key: Option<String>,
}

pub(super) fn request_key(provider: &Provider) -> String {
    let identity = (
        &provider.url,
        provider.format,
        &provider.authorization,
        &provider.oauth_credential_id,
        &provider.user_agent,
        env!("CARGO_PKG_VERSION"),
    );
    let bytes = serde_json::to_vec(&identity).expect("serializable provider identity");
    format!("{:x}", Sha256::digest(bytes))
}

pub(super) fn path(directory: &Path, id: &str) -> std::path::PathBuf {
    directory.join("providers").join(format!("{id}.json"))
}
pub(crate) fn hydrate(config: &mut ProxyConfig, directory: &Path) -> Result<(), String> {
    let mut resources = std::collections::BTreeMap::new();
    let mut ids = std::collections::HashSet::new();
    for provider in config.provider_definitions()?.iter() {
        provider.validate()?;
        if !ids.insert(&provider.id) {
            return Err(format!("Duplicate provider ID: {}", provider.id));
        }
        if provider.format.geo_file().is_some() {
            continue;
        }
        match crate::storage::read_json::<Snapshot>(&path(directory, &provider.id)) {
            Ok(Some(snapshot)) if snapshot.last_updated_at.is_some() => {
                resources.insert(provider.id.clone(), snapshot.resources);
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "Failed to read provider cache"),
        }
    }
    config.provider_resources = resources;
    Ok(())
}

impl Controller {
    pub(crate) fn provider_snapshots(&self, config: Option<&ProxyConfig>) -> Vec<Snapshot> {
        config
            .and_then(|config| config.provider_definitions().ok())
            .unwrap_or_default()
            .iter()
            .map(|p| {
                if p.format.geo_file().is_some() {
                    let status = engine::providers::geo_cache_status(p);
                    return Snapshot {
                        id: p.id.clone(),
                        url: p.url.clone(),
                        last_attempt_at: status.as_ref().and_then(|data| data.checked_at),
                        last_updated_at: status.as_ref().map(|data| data.updated_at),
                        etag: status.and_then(|data| data.etag),
                        ..Snapshot::default()
                    };
                }
                let mut snapshot =
                    crate::storage::read_json::<Snapshot>(&path(self.provider_directory(), &p.id))
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| Snapshot {
                            id: p.id.clone(),
                            url: p.url.clone(),
                            ..Snapshot::default()
                        });
                if snapshot.url != p.url {
                    snapshot
                        .error
                        .get_or_insert_with(|| "Provider URL changed; waiting for update".into());
                    snapshot.url = p.url.clone();
                    snapshot.etag = None;
                    snapshot.stop_auto_refresh = false;
                    snapshot.retry_after_at = None;
                }
                snapshot.node_ids = snapshot
                    .resources
                    .proxies
                    .iter()
                    .map(|node| {
                        let reference =
                            format!("{}/{}", p.id, node.id.as_deref().unwrap_or(&node.name));
                        let identity = engine::providers::node_identity(&reference);
                        (reference, identity)
                    })
                    .collect();
                snapshot
            })
            .collect()
    }
    pub(crate) fn provider_directory(&self) -> &Path {
        self.storage.state.parent().unwrap_or(Path::new("."))
    }
    pub(super) fn save_provider(&self, snapshot: &CachedSnapshot) -> Result<(), String> {
        crate::storage::write_atomic(
            &path(self.provider_directory(), &snapshot.snapshot.id),
            &serde_json::to_vec_pretty(snapshot).map_err(|e| e.to_string())?,
        )
    }

    pub(crate) fn save_submission(
        &self,
        saved: &SavedState,
        snapshots: &[CachedSnapshot],
    ) -> Result<(), String> {
        let files = snapshots
            .iter()
            .map(|snapshot| {
                let bytes =
                    serde_json::to_vec_pretty(snapshot).map_err(|error| error.to_string())?;
                Ok((path(self.provider_directory(), &snapshot.snapshot.id), bytes))
            })
            .collect::<Result<Vec<_>, String>>()?;
        crate::storage::save_state_with_files(&self.storage, saved, files)
    }
}
