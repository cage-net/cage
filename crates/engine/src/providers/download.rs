use super::{Provider, ProviderUpdate, compose, validate_update};
use crate::ProxyConfig;
use std::time::Duration;

const GEO_TRANSFER_TIMEOUT: Duration = Duration::from_secs(90);
const GEO_IDLE_TIMEOUT: Duration = Duration::from_secs(12);

/// Conditional fetch result distinguishing updated content (2xx) from unchanged (304 Not Modified).
#[derive(Debug, Clone)]
pub enum FetchOutcome<B = Vec<u8>> {
    Modified {
        body: B,
        headers: Vec<(String, String)>,
        via: String,
    },
    NotModified {
        headers: Vec<(String, String)>,
        via: String,
    },
}

/// Provider fetch error preserving HTTP status code, response headers, and bounded error body for standard error interpretation upstream.
#[derive(Debug, Clone)]
pub struct FetchError {
    pub message: String,
    pub status: Option<u16>,
    pub body: Option<Vec<u8>>,
    pub headers: Vec<(String, String)>,
    pub network: bool,
}

impl FetchError {
    fn plain(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: None,
            body: None,
            headers: Vec::new(),
            network: false,
        }
    }

    fn network(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: None,
            body: None,
            headers: Vec::new(),
            network: true,
        }
    }
}

impl From<String> for FetchError {
    fn from(message: String) -> Self {
        Self::plain(message)
    }
}

impl From<&str> for FetchError {
    fn from(message: &str) -> Self {
        Self::plain(message)
    }
}

/// Fetch a provider using the current config and cache, independent of transparent proxy and global routing mode.
pub async fn fetch(
    provider: &Provider,
    config: &ProxyConfig,
) -> Result<(Vec<u8>, Vec<(String, String)>, String), String> {
    fetch_detailed(provider, config, false)
        .await
        .map_err(|error| error.message)
}

/// Download a newly referenced provider using a config that cannot yet be fully composed.
pub async fn fetch_initial(
    provider: &Provider,
    config: &ProxyConfig,
) -> Result<(Vec<u8>, Vec<(String, String)>, String), String> {
    fetch_detailed(provider, config, true)
        .await
        .map_err(|error| error.message)
}

pub async fn fetch_detailed(
    provider: &Provider,
    config: &ProxyConfig,
    initial: bool,
) -> Result<(Vec<u8>, Vec<(String, String)>, String), FetchError> {
    match fetch_with(
        provider,
        Some(config),
        initial,
        None,
        None,
        collect_subscription,
    )
    .await?
    {
        FetchOutcome::Modified { body, headers, via } => Ok((body, headers, via)),
        FetchOutcome::NotModified { .. } => Err("Provider returned HTTP 304".into()),
    }
}

/// Conditionally fetch a provider: supports `If-None-Match` -> `304 Not Modified`, falling back through `refresh_urls` on network errors.
///
/// Security: automatically strips the `Authorization` header when a fallback URL has a different origin from the primary URL.
pub async fn fetch_conditional(
    provider: &Provider,
    config: &ProxyConfig,
    if_none_match: Option<&str>,
    refresh_urls: &[String],
) -> Result<FetchOutcome, FetchError> {
    match fetch_with(
        provider,
        Some(config),
        false,
        if_none_match,
        None,
        collect_subscription,
    )
    .await
    {
        Ok(outcome) => Ok(outcome),
        Err(primary_err) if primary_err.network && !refresh_urls.is_empty() => {
            let primary_origin = url::Url::parse(&provider.url).ok().map(|u| u.origin());
            for backup_url in refresh_urls {
                let Ok(parsed_backup) = url::Url::parse(backup_url) else {
                    continue;
                };
                if parsed_backup.as_str() == provider.url {
                    continue;
                }
                let mut candidate = provider.clone();
                candidate.url = backup_url.clone();
                if primary_origin.as_ref() != Some(&parsed_backup.origin()) {
                    candidate.authorization = None;
                }
                if let Ok(FetchOutcome::Modified {
                    body,
                    mut headers,
                    via,
                }) = fetch_with(
                    &candidate,
                    Some(config),
                    false,
                    None,
                    None,
                    collect_subscription,
                )
                .await
                {
                    headers.retain(|(name, _)| name != "etag");
                    return Ok(FetchOutcome::Modified { body, headers, via });
                }
            }
            Err(primary_err)
        }
        Err(error) => Err(error),
    }
}

/// Fetch read-only endpoints such as service discovery or rule-set catalogs over the same anti-loop HTTP channel used for providers.
pub async fn fetch_url(
    url: &str,
    authorization: Option<&str>,
    config: Option<&ProxyConfig>,
) -> Result<(Vec<u8>, Vec<(String, String)>), FetchError> {
    let provider = Provider {
        id: "discovery".into(),
        name: "discovery".into(),
        url: url.to_owned(),
        format: super::ProviderFormat::Auto,
        provider_update: None,
        user_agent: None,
        authorization: authorization.map(str::to_owned),
        oauth_credential_id: None,
        update_interval_hours: 0,
    };
    match fetch_with(&provider, config, false, None, None, collect_subscription).await? {
        FetchOutcome::Modified { body, headers, .. } => Ok((body, headers)),
        FetchOutcome::NotModified { .. } => Err(FetchError::plain("Service returned HTTP 304")),
    }
}

pub async fn fetch_geo(
    provider: &Provider,
    config: &ProxyConfig,
    directory: &std::path::Path,
    etag: Option<&str>,
) -> Result<FetchOutcome<tempfile::NamedTempFile>, FetchError> {
    fetch_with(
        provider,
        Some(config),
        true,
        etag,
        Some(GEO_TRANSFER_TIMEOUT),
        async |incoming| {
            use tokio::io::{AsyncWriteExt, BufWriter};

            let file = tempfile::NamedTempFile::new_in(directory)
                .map_err(|error| format!("Failed to stage geo data: {error}"))?;
            let write_handle = file
                .as_file()
                .try_clone()
                .map_err(|error| error.to_string())?;
            let mut output =
                BufWriter::with_capacity(256 * 1024, tokio::fs::File::from_std(write_handle));
            collect_body(
                incoming,
                geo::MAX_IMPORT_BYTES,
                Some(GEO_IDLE_TIMEOUT),
                async |bytes| {
                    output
                        .write_all(bytes)
                        .await
                        .map_err(|error| error.to_string().into())
                },
            )
            .await?;
            output.flush().await.map_err(|error| error.to_string())?;
            output
                .get_ref()
                .sync_all()
                .await
                .map_err(|error| error.to_string())?;
            Ok(file)
        },
    )
    .await
}

async fn fetch_with<B>(
    provider: &Provider,
    config: Option<&ProxyConfig>,
    initial: bool,
    if_none_match: Option<&str>,
    transfer_timeout: Option<Duration>,
    collect: impl AsyncFn(hyper::body::Incoming) -> Result<B, FetchError> + Copy,
) -> Result<FetchOutcome<B>, FetchError> {
    use std::sync::Arc;
    let Some(config) = config else {
        let exit = outbound::Exit::default();
        return match download_with(
            provider,
            exit,
            Arc::new(outbound::Direct),
            Duration::from_secs(30),
            if_none_match,
            transfer_timeout,
            collect,
        )
        .await?
        {
            RawDownload::Modified { body, headers } => Ok(FetchOutcome::Modified {
                body,
                headers,
                via: "DIRECT".into(),
            }),
            RawDownload::NotModified { headers } => Ok(FetchOutcome::NotModified {
                headers,
                via: "DIRECT".into(),
            }),
        };
    };

    let mut snapshot = config.provider_view(std::env::consts::OS)?;
    snapshot.provider_update = provider
        .provider_update
        .clone()
        .or(snapshot.provider_update);
    let effective = if initial {
        // Initial downloads only need anti-loop settings and the download exit; routing rules depend on resources not yet fetched.
        snapshot.resources_resolved = true;
        std::borrow::Cow::Borrowed(&snapshot)
    } else {
        snapshot.effective()?
    };
    let config = effective.as_ref();
    let policy = config.provider_update.clone().unwrap_or_default();
    if initial {
        policy.validate()?;
    } else {
        validate_update(config)?;
    }
    let mut exit = config.dns_exit()?;
    exit.dscp = (config.bypass_dscp != 0).then_some(config.bypass_dscp);
    let via = |name: &str| -> Result<(Arc<dyn outbound::Outbound>, String), String> {
        let resolved;
        let config = if initial {
            let mut download = config.clone();
            download.rules.clear();
            download.rule_sets.clear();
            download.scripts.clear();
            download.routing = None;
            download.dns = None;
            download
                .proxy_groups
                .retain(|group| group.name.eq_ignore_ascii_case(name));
            for provider in &mut download.providers {
                provider.provider_update = None;
            }
            for resources in download.provider_resources.values_mut() {
                resources.rule_sets.clear();
                resources.scripts.clear();
            }
            resolved = compose(&download)?;
            validate_update(&resolved)?;
            &resolved
        } else {
            config
        };
        let name = config
            .provider_update
            .as_ref()
            .and_then(ProviderUpdate::outbound)
            .unwrap_or(name);
        let outbounds = config.outbounds()?;
        let direct: Arc<dyn outbound::Outbound> = Arc::new(outbound::Direct);
        let group = config
            .proxy_groups
            .iter()
            .find(|group| group.name.eq_ignore_ascii_case(name));
        if group.is_some_and(|group| group.members(&config.proxies).is_empty()) {
            return Err("No available nodes in selected update outbound".into());
        }
        let mut outbound = crate::dns_group::resolve(config, &outbounds, &direct, name)
            .map_err(|_| "Selected update outbound is unavailable")?;
        if group.is_some() {
            let host = url::Url::parse(&provider.url).map_err(|_| "Invalid provider URL")?;
            outbound = outbound
                .selected_outbound_for(host.host_str().ok_or("Invalid provider URL")?)
                .ok_or("No available nodes in selected update outbound")?;
        }
        Ok((outbound, name.to_owned()))
    };
    let run = async {
        let direct_error = if !matches!(policy, ProviderUpdate::Outbound { .. }) {
            let timeout = if matches!(policy, ProviderUpdate::DirectFirst { .. }) {
                10
            } else {
                30
            };
            match download_with(
                provider,
                exit.clone(),
                Arc::new(outbound::Direct),
                Duration::from_secs(timeout),
                if_none_match,
                transfer_timeout,
                collect,
            )
            .await
            {
                Ok(RawDownload::Modified { body, headers }) => {
                    return Ok(FetchOutcome::Modified {
                        body,
                        headers,
                        via: "DIRECT".into(),
                    });
                }
                Ok(RawDownload::NotModified { headers }) => {
                    return Ok(FetchOutcome::NotModified {
                        headers,
                        via: "DIRECT".into(),
                    });
                }
                Err(error)
                    if error.network && matches!(policy, ProviderUpdate::DirectFirst { .. }) =>
                {
                    Some(error)
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let name = policy.outbound().expect("proxy update policy");
        let result = async {
            let (outbound, name) = via(name).map_err(FetchError::plain)?;
            let timeout = if direct_error.is_some() { 20 } else { 30 };
            match download_with(
                provider,
                exit,
                outbound,
                Duration::from_secs(timeout),
                if_none_match,
                transfer_timeout,
                collect,
            )
            .await?
            {
                RawDownload::Modified { body, headers } => Ok(FetchOutcome::Modified {
                    body,
                    headers,
                    via: name,
                }),
                RawDownload::NotModified { headers } => {
                    Ok(FetchOutcome::NotModified { headers, via: name })
                }
            }
        }
        .await;
        result.map_err(|mut error: FetchError| {
            if let Some(direct) = direct_error {
                error.message = format!("Direct: {}; Outbound: {}", direct.message, error.message);
                error.network = error.network || direct.network;
            }
            error
        })
    };
    tokio::time::timeout(
        Duration::from_secs(30) + transfer_timeout.unwrap_or_default(),
        run,
    )
    .await
    .map_err(|_| FetchError::network("Provider update timed out"))?
}

enum RawDownload<B> {
    Modified {
        body: B,
        headers: Vec<(String, String)>,
    },
    NotModified {
        headers: Vec<(String, String)>,
    },
}

/// Download directly via the daemon's anti-loop exit; retained for standalone callers.
pub async fn download(
    provider: &Provider,
    exit: outbound::Exit,
) -> Result<(Vec<u8>, Vec<(String, String)>), String> {
    match download_with(
        provider,
        exit,
        std::sync::Arc::new(outbound::Direct),
        Duration::from_secs(30),
        None,
        None,
        collect_subscription,
    )
    .await
    {
        Ok(RawDownload::Modified { body, headers }) => Ok((body, headers)),
        Ok(RawDownload::NotModified { .. }) => Err("Provider returned HTTP 304".into()),
        Err(error) => Err(error.message),
    }
}

async fn download_with<B>(
    provider: &Provider,
    exit: outbound::Exit,
    outbound: std::sync::Arc<dyn outbound::Outbound>,
    timeout: Duration,
    if_none_match: Option<&str>,
    transfer_timeout: Option<Duration>,
    collect: impl AsyncFn(hyper::body::Incoming) -> Result<B, FetchError>,
) -> Result<RawDownload<B>, FetchError> {
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;

    struct Driver(tokio::task::JoinHandle<()>);
    impl Drop for Driver {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let response = tokio::time::timeout_at(deadline, async {
        provider.validate()?;
        let mut url = url::Url::parse(&provider.url).map_err(|_| "Invalid provider URL")?;
        let origin = url.origin();
        let mut authorization = provider.authorization.as_deref();
        let mut redirected = false;
        for _ in 0..6 {
            if !matches!(url.scheme(), "http" | "https")
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err("Invalid provider URL".into());
            }
            let host = url
                .host_str()
                .ok_or("Invalid provider URL")?
                .trim_matches(['[', ']']);
            let target = outbound::Target {
                host: host.into(),
                port: url.port_or_known_default().ok_or("Invalid provider port")?,
            };
            // Reconnect on each redirect; avoid logging URLs that may contain subscription secrets in error messages.
            let stream = outbound
                .connect_tcp(&target, exit.clone())
                .await
                .map_err(|_| FetchError::network("Unable to connect to provider"))?;
            let stream: outbound::BoxStream = if url.scheme() == "https" {
                let tls = tls::client_config(&[b"http/1.1".to_vec()], false, false)?;
                Box::new(
                    tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls))
                        .connect(tls::server_name(host)?, stream)
                        .await
                        .map_err(|error| {
                            if error.kind() == std::io::ErrorKind::InvalidData {
                                FetchError::plain("Provider TLS handshake failed")
                            } else {
                                FetchError::network("Provider TLS handshake failed")
                            }
                        })?,
                )
            } else {
                stream
            };
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| FetchError::network("Provider connection failed"))?;
            let driver = Driver(tokio::spawn(async move {
                let _ = connection.await;
            }));
            let uri: http::Uri = url.as_str().parse().map_err(|_| "Invalid provider URL")?;
            let mut request = http::Request::builder()
                .uri(uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"))
                .header("host", uri.authority().unwrap().as_str())
                .header("accept-encoding", "identity")
                .header(
                    "user-agent",
                    provider
                        .user_agent
                        .as_deref()
                        .unwrap_or(concat!("Cage/", env!("CARGO_PKG_VERSION"))),
                );
            if let Some(value) = authorization {
                request = request.header(http::header::AUTHORIZATION, value);
            }
            let validator = if_none_match
                .filter(|_| !redirected)
                .map(str::trim)
                .filter(|v| {
                    let tag = v.strip_prefix("W/").unwrap_or(v);
                    tag.strip_prefix('"')
                        .and_then(|tag| tag.strip_suffix('"'))
                        .is_some_and(|tag| {
                            tag.bytes().all(|b| b == b'!' || (b'#'..=b'~').contains(&b))
                        })
                });
            if let Some(etag) = validator {
                request = request.header(http::header::IF_NONE_MATCH, etag);
            }
            let request = request
                .body(Empty::<bytes::Bytes>::new())
                .map_err(|_| "Invalid provider request")?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| FetchError::network("Provider request failed"))?;
            let status = response.status();
            let headers: Vec<(String, String)> = response
                .headers()
                .iter()
                .filter(|(key, _)| !redirected || *key != http::header::ETAG)
                .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().into(), v.into())))
                .collect();
            if status == http::StatusCode::NOT_MODIFIED {
                if validator.is_none() {
                    return Err("Provider returned unexpected HTTP 304".into());
                }
                return Ok(RawDownload::NotModified { headers });
            }
            if status.is_redirection() {
                let location = response
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or("Invalid provider redirect")?;
                let next = url.join(location).map_err(|_| "Invalid provider redirect")?;
                if url.scheme() == "https" && next.scheme() != "https" {
                    return Err("Provider redirect downgraded connection security".into());
                }
                // Once redirected cross-origin, never forward credentials again, even if redirected back to the original origin.
                if next.origin() != origin {
                    authorization = None;
                }
                redirected = true;
                url = next;
                continue;
            }
            if !status.is_success() {
                let mut incoming = response.into_body();
                let mut err_body = Vec::new();
                while let Some(Ok(frame)) = incoming.frame().await {
                    if let Ok(data) = frame.into_data() {
                        let take = (64 * 1024usize).saturating_sub(err_body.len());
                        if take == 0 {
                            break;
                        }
                        err_body.extend_from_slice(&data[..data.len().min(take)]);
                    }
                }
                return Err(FetchError {
                    message: format!("Provider returned HTTP {}", status.as_u16()),
                    status: Some(status.as_u16()),
                    body: (!err_body.is_empty()).then_some(err_body),
                    headers,
                    network: false,
                });
            }
            return Ok(RawDownload::Modified {
                body: (response.into_body(), driver),
                headers,
            });
        }
        Err("Too many provider redirects".into())
    })
    .await
    .map_err(|_| FetchError::network("Provider update timed out"))??;
    match response {
        RawDownload::Modified {
            body: (incoming, _driver),
            headers,
        } => {
            let deadline =
                transfer_timeout.map_or(deadline, |timeout| tokio::time::Instant::now() + timeout);
            let body = tokio::time::timeout_at(deadline, collect(incoming))
                .await
                .map_err(|_| FetchError::network("Provider update timed out"))??;
            Ok(RawDownload::Modified { body, headers })
        }
        RawDownload::NotModified { headers } => Ok(RawDownload::NotModified { headers }),
    }
}

async fn collect_subscription(incoming: hyper::body::Incoming) -> Result<Vec<u8>, FetchError> {
    let mut body = Vec::new();
    collect_body(incoming, 8 * 1024 * 1024, None, async |data| {
        body.extend_from_slice(data);
        Ok(())
    })
    .await?;
    Ok(body)
}

async fn collect_body(
    mut incoming: hyper::body::Incoming,
    limit: usize,
    idle: Option<Duration>,
    mut write: impl AsyncFnMut(&[u8]) -> Result<(), FetchError>,
) -> Result<(), FetchError> {
    use http_body_util::BodyExt;

    let mut size = 0;
    loop {
        let frame = if let Some(idle) = idle {
            tokio::time::timeout(idle, incoming.frame())
                .await
                .map_err(|_| FetchError::network("Timed out reading provider response"))?
        } else {
            incoming.frame().await
        };
        let Some(frame) = frame else { break };
        let frame = frame.map_err(|_| FetchError::network("Failed to read provider response"))?;
        if let Ok(data) = frame.into_data() {
            size += data.len();
            if size > limit {
                return Err(format!("Provider response exceeded {} MiB", limit / (1024 * 1024)).into());
            }
            write(&data).await?;
        }
    }
    Ok(())
}
