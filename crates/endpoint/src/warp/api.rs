//! Minimal HTTP/1.1 client for the WARP device API. Connections are dialed through the outbound using the same exit as the tunnel.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use outbound::{BoxStream, Exit, Outbound, Target};
use serde::Deserialize;
use std::{fmt, sync::Arc, time::Duration};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

pub const BASE: &str = "https://api.cloudflareclient.com/v0a4471";
const CLIENT_VERSION: &str = "a-6.35-4471";
const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub enum ApiError {
    /// API returned a non-2xx status along with the error details from the response.
    Status(u16, String),
    Other(String),
}

impl ApiError {
    /// Device has been deregistered or the token is no longer valid.
    pub fn rejected(&self) -> bool {
        matches!(self, ApiError::Status(401 | 403 | 404, _))
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Status(status, detail) if detail.is_empty() => write!(f, "HTTP {status}"),
            ApiError::Status(status, detail) => write!(f, "HTTP {status}: {detail}"),
            ApiError::Other(message) => f.write_str(message),
        }
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    errors: Vec<ErrorItem>,
}

#[derive(Deserialize)]
struct ErrorItem {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

pub struct Api {
    tls: bool,
    host: String,
    port: u16,
    prefix: String,
    outbound: Arc<dyn Outbound>,
    exit: Exit,
}

impl Api {
    pub fn new(base: &str, outbound: Arc<dyn Outbound>, exit: Exit) -> Self {
        let (tls, rest) = match base.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (false, base.strip_prefix("http://").unwrap_or(base)),
        };
        let (authority, prefix) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if port.parse::<u16>().is_ok() => (host, port.parse().unwrap()),
            _ => (authority, if tls { 443 } else { 80 }),
        };
        Self {
            tls,
            host: host.into(),
            port,
            prefix: format!("/{}", prefix.trim_matches('/')),
            outbound,
            exit,
        }
    }

    pub fn exit(&self) -> Exit {
        self.exit
    }

    /// Sends a request and returns the response body; non-2xx statuses are converted into errors.
    pub async fn request(
        &self,
        method: http::Method,
        path: &str,
        token: Option<&str>,
        body: Option<&serde_json::Value>,
    ) -> Result<Bytes, ApiError> {
        tokio::time::timeout(TIMEOUT, self.send(method, path, token, body))
            .await
            .map_err(|_| ApiError::Other("request timed out".into()))?
    }

    async fn send(
        &self,
        method: http::Method,
        path: &str,
        token: Option<&str>,
        body: Option<&serde_json::Value>,
    ) -> Result<Bytes, ApiError> {
        let other = |error: &dyn fmt::Display| ApiError::Other(error.to_string());
        let target = Target {
            host: self.host.clone(),
            port: self.port,
        };
        let stream = self
            .outbound
            .connect_tcp(&target, self.exit)
            .await
            .map_err(|error| other(&error))?;
        let stream: BoxStream = if self.tls {
            let config = tls::warp_api_client_config().map_err(|error| other(&error))?;
            let name = ServerName::try_from(self.host.clone()).map_err(|error| other(&error))?;
            Box::new(
                TlsConnector::from(Arc::new(config))
                    .connect(name, stream)
                    .await
                    .map_err(|error| other(&error))?,
            )
        } else {
            stream
        };
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| other(&error))?;
        let driver = tokio::spawn(connection);
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.prefix.trim_end_matches('/')))
            .header(http::header::HOST, &self.host)
            .header(http::header::USER_AGENT, "WARP for Android")
            .header("CF-Client-Version", CLIENT_VERSION)
            .header(http::header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let payload = match body {
            Some(body) => {
                request = request.header(http::header::CONTENT_TYPE, "application/json; charset=UTF-8");
                Bytes::from(serde_json::to_vec(body).unwrap())
            }
            None => Bytes::new(),
        };
        let request = request.body(Full::new(payload)).map_err(|error| other(&error))?;
        let response = sender.send_request(request).await.map_err(|error| other(&error));
        let result = async {
            let response = response?;
            let status = response.status();
            let body = response
                .into_body()
                .collect()
                .await
                .map_err(|error| other(&error))?
                .to_bytes();
            if !status.is_success() {
                let detail = serde_json::from_slice::<ErrorBody>(&body)
                    .map(|body| {
                        body.errors
                            .iter()
                            .map(|error| format!("{} ({})", error.message, error.code))
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                    .unwrap_or_default();
                return Err(ApiError::Status(status.as_u16(), detail));
            }
            Ok(body)
        }
        .await;
        driver.abort();
        result
    }
}
