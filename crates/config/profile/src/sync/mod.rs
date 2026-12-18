//! Shared version reconciliation with provider-specific transport implementations.

mod gist;
mod object;
mod s3;

use crate::SyncTarget;
use gist::GistClient;
use object::ObjectClient;
use reqwest::{Client, RequestBuilder, Response, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

const LIMIT: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SyncIntent {
    Automatic,
    Upload,
    Download,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRequest {
    pub address: Option<String>,
    pub target: Option<SyncTarget>,
    pub username: Option<String>,
    pub session_token: Option<String>,
    pub baseline: Option<String>,
    pub confirmed_remote_revision: Option<String>,
    pub pending: bool,
    pub intent: SyncIntent,
    pub local: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteVersion {
    pub target: SyncTarget,
    pub remote_revision: String,
    pub writable: bool,
}

#[derive(Serialize)]
#[serde(tag = "operation", rename_all = "camelCase")]
pub enum SyncResult {
    Unchanged,
    Uploaded {
        #[serde(flatten)]
        version: RemoteVersion,
    },
    Downloaded {
        #[serde(flatten)]
        version: RemoteVersion,
        config: Value,
    },
    Conflict {
        #[serde(flatten)]
        version: RemoteVersion,
        config: Value,
    },
}

struct RemoteFile {
    version: RemoteVersion,
    content: String,
}

enum Backend {
    Gist {
        client: GistClient,
        id: Option<String>,
    },
    Object(Box<ObjectClient>),
}

impl Backend {
    async fn read(&self) -> Result<Option<RemoteFile>, String> {
        match self {
            Self::Gist {
                client,
                id: Some(id),
            } => client.read(id).await.map(|snapshot| Some(snapshot.into())),
            Self::Gist { id: None, .. } => Ok(None),
            Self::Object(client) => client.read().await,
        }
    }

    async fn write(
        &self,
        previous: Option<&RemoteVersion>,
        content: &str,
    ) -> Result<RemoteVersion, String> {
        check_content(content)?;
        match self {
            Self::Gist {
                client,
                id: Some(id),
            } => {
                let previous = previous.ok_or("Gist revision not found")?;
                let remote_revision = client.push(id, &previous.remote_revision, content).await?;
                Ok(RemoteVersion {
                    target: previous.target.clone(),
                    remote_revision,
                    writable: true,
                })
            }
            Self::Gist { client, id: None } => {
                let snapshot = client.create(content).await?;
                if snapshot.content != content {
                    return Err("Remote configuration has changed; reload it".into());
                }
                Ok(RemoteFile::from(snapshot).version)
            }
            Self::Object(client) => client.write(previous, content).await,
        }
    }
}

impl From<gist::Snapshot> for RemoteFile {
    fn from(snapshot: gist::Snapshot) -> Self {
        Self {
            version: RemoteVersion {
                target: SyncTarget::Gist {
                    gist_id: snapshot.gist_id,
                },
                remote_revision: snapshot.revision,
                writable: true,
            },
            content: snapshot.content,
        }
    }
}

pub async fn synchronize(
    token: String,
    request: SyncRequest,
    pack: impl FnOnce(&Value) -> Result<String, String>,
    unpack: impl FnOnce(&str) -> Result<Value, String>,
) -> Result<SyncResult, String> {
    use SyncIntent::{Automatic, Download, Upload};
    let username = request.username.unwrap_or_default();
    let backend = match request.target {
        Some(SyncTarget::Gist { gist_id }) => Backend::Gist {
            client: GistClient::new(token)?,
            id: Some(gist::gist_id(&gist_id)?),
        },
        Some(target) => Backend::Object(Box::new(ObjectClient::new(
            target,
            username,
            token,
            request.session_token,
        )?)),
        None => {
            let id = request
                .address
                .filter(|address| !address.trim().is_empty())
                .map(|address| gist::gist_id(&address))
                .transpose()?;
            Backend::Gist {
                client: GistClient::new(token)?,
                id,
            }
        }
    };
    let Some(remote) = backend.read().await? else {
        if matches!(request.intent, Upload)
            && request.baseline.is_none()
            && request.confirmed_remote_revision.is_none()
        {
            let version = backend.write(None, &pack(&request.local)?).await?;
            return Ok(SyncResult::Uploaded { version });
        }
        return Err("Remote configuration not found".into());
    };
    let same_revision = request.baseline.as_deref() == Some(&remote.version.remote_revision);
    if matches!(request.intent, Automatic) && same_revision && !request.pending {
        return Ok(SyncResult::Unchanged);
    }
    let config = unpack(&remote.content)?;
    if config == request.local && remote.version.writable && !matches!(request.intent, Download) {
        return Ok(SyncResult::Uploaded {
            version: remote.version,
        });
    }
    if matches!(request.intent, Download)
        || (matches!(request.intent, Automatic) && !request.pending)
    {
        return Ok(SyncResult::Downloaded {
            version: remote.version,
            config,
        });
    }
    let allowed_to_replace = match request.confirmed_remote_revision.as_deref() {
        Some(expected) => {
            matches!(request.intent, Upload) && expected == remote.version.remote_revision
        }
        None => same_revision,
    };
    if !allowed_to_replace || !remote.version.writable {
        return Ok(SyncResult::Conflict {
            version: remote.version,
            config,
        });
    }
    let version = backend
        .write(Some(&remote.version), &pack(&request.local)?)
        .await?;
    Ok(SyncResult::Uploaded { version })
}

fn https_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value.trim()).map_err(|_| "Enter a valid HTTPS URL")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Enter a valid HTTPS URL without embedded credentials".into());
    }
    Ok(url)
}

fn http_client() -> Result<Client, String> {
    let tls = tls::client_config(&[], false, false).map_err(|_| "Failed to initialize TLS")?;
    Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Cage")
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|_| "Failed to build sync HTTP client".into())
}

fn check_content(content: &str) -> Result<(), String> {
    if content.len() > LIMIT {
        return Err("Configuration content is too large".into());
    }
    Ok(())
}

async fn response(request: RequestBuilder) -> Result<Vec<u8>, String> {
    let response = request.send().await.map_err(|_| "Failed to connect to GitHub")?;
    let status = response.status().as_u16();
    match status {
        200..=299 => read_bounded(response, LIMIT * 2).await,
        401 | 403 => Err("GitHub denied access; check Gist permissions".into()),
        404 => Err("Specified Gist not found".into()),
        _ => Err(format!("Gist request failed ({status})")),
    }
}

async fn read_bounded(mut response: Response, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "Failed to read sync response")? {
        if chunk.len() > limit - bytes.len() {
            return Err("Sync content is too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
