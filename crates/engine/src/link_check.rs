//! HTTPS response check on a specific path, bypassing routing rules and session tracking.
use crate::ProxyConfig;
use bytes::Bytes;
use http::{Request, Uri, header};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use outbound::{Outbound, Target};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone)]
pub enum ProbeError {
    NetworkUnavailable,
    Other(String),
}
impl From<&str> for ProbeError {
    fn from(value: &str) -> Self {
        Self::Other(value.into())
    }
}
impl From<String> for ProbeError {
    fn from(value: String) -> Self {
        Self::Other(value)
    }
}
impl ProbeError {
    pub fn message(&self) -> &str {
        match self {
            Self::NetworkUnavailable => "Network unavailable",
            Self::Other(message) => message,
        }
    }
    fn connect(error: outbound::Error) -> Self {
        let outbound::Error::Connect(error) = error else {
            return "Connection failed".into();
        };
        use std::io::ErrorKind;
        match error.kind() {
            ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::NotConnected
            | ErrorKind::AddrNotAvailable => Self::NetworkUnavailable,
            _ => "Connection failed".into(),
        }
    }
}

/// Accept only HTTPS URLs with verifiable certificates, without credentials or fragments.
pub fn validate_url(url: &str) -> Result<Uri, String> {
    let uri: Uri = url.parse().map_err(|_| "Invalid probe URL")?;
    if url.len() > 2048
        || url.contains('#')
        || uri.scheme_str() != Some("https")
        || uri.host().is_none()
        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
    {
        return Err("Please enter a valid HTTPS probe URL".into());
    }
    Ok(uri)
}

pub async fn probe(
    config: ProxyConfig,
    name: Option<String>,
    url: String,
    expected: u16,
) -> Result<u64, ProbeError> {
    probe_bound(config, name, url, expected, None).await
}

pub async fn probe_bound(
    config: ProxyConfig,
    name: Option<String>,
    url: String,
    expected: u16,
    interface: Option<u32>,
) -> Result<u64, ProbeError> {
    let uri = validate_url(&url)?;
    tokio::time::timeout(Duration::from_secs(10), async {
        let config = config
            .effective()
            .map_err(|_| "Probe configuration is unavailable")?
            .into_owned();
        let mut exit = config.dns_exit().map_err(|_| "Egress is unavailable")?;
        exit.interface_index = interface.or(exit.interface_index);
        exit.dscp = (config.bypass_dscp != 0).then_some(config.bypass_dscp);
        let outbound: Arc<dyn Outbound> = match name {
            Some(name) => config
                .proxy_outbound(&name)
                .map_err(|_| "Proxy is unavailable")?,
            None => Arc::new(outbound::Direct),
        };
        let host = uri.host().unwrap().trim_matches(['[', ']']).to_owned();
        let target = Target {
            host: host.clone(),
            port: uri.port_u16().unwrap_or(443),
        };
        let started = Instant::now();
        let stream = outbound
            .connect_tcp(&target, exit)
            .await
            .map_err(ProbeError::connect)?;
        let tls = tls::client_config(&[b"http/1.1".to_vec()], false, false)
            .map_err(|_| "Failed to configure TLS")?;
        let server = tls::server_name(&host).map_err(|_| "Invalid probe URL")?;
        let stream = TlsConnector::from(Arc::new(tls))
            .connect(server, stream)
            .await
            .map_err(|_| "TLS handshake failed")?;
        request(Box::new(stream), &uri, expected, started)
            .await
            .map_err(ProbeError::from)
    })
    .await
    .map_err(|_| ProbeError::from("Probe timed out"))?
}

async fn request(
    stream: outbound::BoxStream,
    uri: &Uri,
    expected: u16,
    started: Instant,
) -> Result<u64, String> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| "Connection failed")?;
    struct Driver(tokio::task::JoinHandle<()>);
    impl Drop for Driver {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request = Request::builder()
        .uri(uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"))
        .header(header::HOST, uri.authority().unwrap().as_str())
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| "Request failed")?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| "Request failed")?;
    if response.status().as_u16() != expected {
        return Err("Unexpected probe response status".into());
    }
    Ok(started.elapsed().as_millis().max(1) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_https_without_credentials_or_fragments() {
        for url in [
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com/#x",
            "garbage",
        ] {
            assert!(validate_url(url).is_err(), "{url}");
        }
        for url in [
            "https://example.com/generate_204",
            "https://[::1]:8443/check?q=1",
        ] {
            assert!(validate_url(url).is_ok());
        }
    }
}

/// Direct-path results depend only on egress configuration and the core build.
pub fn direct_revision(config: &ProxyConfig) -> String {
    use sha2::{Digest, Sha256};
    let interfaces: Vec<_> = config
        .inbounds
        .iter()
        .map(|i| serde_json::json!({"interface":i.bypass_interface,"mark":i.bypass_mark}))
        .collect();
    let value = serde_json::json!({"interfaces":interfaces,"tweak":config.tweak,"core":env!("CAGE_CORE_BUILD"),"egress":config.egress,"dscp":config.bypass_dscp});
    Sha256::digest(serde_json::to_vec(&value).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod response_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    async fn reply(status: u16) -> Result<u64, String> {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "GET /check?q=1 HTTP/1.1\r\n");
            loop {
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            server
                .write_all(
                    format!("HTTP/1.1 {status} Test\r\nContent-Length: 100\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            // Response headers are sufficient for the check; no need to download the body.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        tokio::time::timeout(
            Duration::from_secs(1),
            request(
                Box::new(client),
                &validate_url("https://example.com/check?q=1").unwrap(),
                200,
                Instant::now(),
            ),
        )
        .await
        .unwrap()
    }
    #[tokio::test]
    async fn measures_until_headers_and_checks_status_without_following_redirects() {
        assert!(reply(200).await.unwrap() >= 20);
        assert_eq!(
            reply(302).await.unwrap_err(),
            "Unexpected probe response status"
        );
        assert_eq!(
            reply(503).await.unwrap_err(),
            "Unexpected probe response status"
        );
    }
}

/// Include both proxy settings and local egress in the probe revision so interface changes invalidate cached results.
pub fn path_revision(config: &ProxyConfig, revision: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("{revision}:{}", direct_revision(config)))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Use the same core build identifier as passive quality telemetry.
pub fn core_version() -> &'static str {
    concat!(env!("CARGO_PKG_VERSION"), "+", env!("CAGE_CORE_BUILD"))
}
