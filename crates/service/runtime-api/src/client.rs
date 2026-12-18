//! Local control client and endpoint discovery.
#[cfg(windows)]
use crate::ipc::current_sid;
use crate::ipc::{MAX_FRAME, action_timeout, read_frame, write_frame};
use crate::{
    Action, CodedError, PROTOCOL_VERSION, Request, Response, RuntimeStatus, check_response_coded,
    providers,
};
use std::collections::BTreeMap;
use std::io;
#[cfg(windows)]
use std::time::Duration;

pub fn service_endpoint() -> String {
    #[cfg(windows)]
    {
        r"\\.\pipe\cage-service".into()
    }
    #[cfg(unix)]
    {
        "/run/cage/control.sock".into()
    }
}

pub fn portable_endpoint() -> String {
    if let Ok(endpoint) = std::env::var("CAGE_CONTROL_ENDPOINT") {
        return endpoint;
    }
    #[cfg(windows)]
    {
        format!(
            r"\\.\pipe\cage-{}",
            current_sid().unwrap_or_else(|_| "user".into())
        )
    }
    #[cfg(unix)]
    {
        session::management::runtime_directory()
            .join("control.sock")
            .to_string_lossy()
            .into()
    }
}

/// Reason a control request failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// Control endpoint does not exist or refused the connection (the background service is not running); callers may use this to start it.
    NotRunning,
    /// Failure carrying a structured error code and parameters; clients prefer localizing by `code` and fall back to `message`.
    Coded {
        code: String,
        params: BTreeMap<String, String>,
        message: String,
    },
    /// Other failures and daemon-rejected requests; the text is intended for display only.
    Failed(String),
}

impl ClientError {
    pub fn coded(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Coded {
            code: code.into(),
            params: BTreeMap::new(),
            message: message.into(),
        }
    }

    pub fn code(&self) -> Option<&str> {
        match self {
            Self::NotRunning => Some("runtime.notRunning"),
            Self::Coded { code, .. } => Some(code.as_str()),
            Self::Failed(_) => None,
        }
    }

    pub fn params(&self) -> Option<&BTreeMap<String, String>> {
        match self {
            Self::Coded { params, .. } => Some(params),
            _ => None,
        }
    }
}

impl From<CodedError> for ClientError {
    fn from(error: CodedError) -> Self {
        match error.code {
            Some(code) => Self::Coded {
                code,
                params: error.params,
                message: error.message,
            },
            None => Self::Failed(error.message),
        }
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRunning => f.write_str("Background service is not running."),
            Self::Coded { message, .. } | Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<ClientError> for String {
    fn from(error: ClientError) -> Self {
        error.to_string()
    }
}

#[derive(Clone)]
pub struct RuntimeClient {
    pub endpoint: String,
}

impl RuntimeClient {
    pub fn new(endpoint: String) -> Self {
        Self { endpoint }
    }
    pub fn discover() -> Result<Self, ClientError> {
        let endpoints = if let Ok(endpoint) = std::env::var("CAGE_CONTROL_ENDPOINT") {
            vec![endpoint]
        } else {
            vec![service_endpoint(), portable_endpoint()]
        };
        for endpoint in endpoints {
            let client = Self::new(endpoint);
            match client.status() {
                Ok(_) => return Ok(client),
                Err(ClientError::NotRunning) => {}
                Err(error) => return Err(error),
            }
        }
        Err(ClientError::NotRunning)
    }
    pub fn status(&self) -> Result<RuntimeStatus, ClientError> {
        Ok(self.call(Action::Status)?.status)
    }
    /// Diagnostics and control must not silently pick among multiple daemons; explicit endpoints or environment variables take precedence.
    pub fn discover_unique() -> Result<Self, ClientError> {
        if let Ok(endpoint) = std::env::var("CAGE_CONTROL_ENDPOINT") {
            let trimmed = endpoint.trim();
            if trimmed.is_empty() {
                return Err(ClientError::Failed(
                    "Environment variable CAGE_CONTROL_ENDPOINT cannot be empty".into(),
                ));
            }
            let client = Self::new(trimmed.to_owned());
            client
                .status()
                .map_err(|error| ClientError::Failed(format!("Unable to connect to control endpoint \"{trimmed}\": {error}")))?;
            return Ok(client);
        }
        Self::discover_unique_at(vec![service_endpoint(), portable_endpoint()])
    }
    /// Resolves the target daemon in order `--endpoint` > `CAGE_CONTROL_ENDPOINT` > unique default endpoint, including the endpoint address on explicit-target failures.
    pub fn resolve(explicit: Option<String>) -> Result<Self, ClientError> {
        if let Some(endpoint) = explicit {
            let trimmed = endpoint.trim();
            if trimmed.is_empty() {
                return Err(ClientError::Failed("Control endpoint cannot be empty".into()));
            }
            let client = Self::new(trimmed.to_owned());
            client
                .status()
                .map_err(|error| ClientError::Failed(format!("Unable to connect to control endpoint \"{trimmed}\": {error}")))?;
            return Ok(client);
        }
        Self::discover_unique()
    }
    /// Finds the unique running daemon among the caller-supplied endpoints.
    pub fn discover_unique_at(mut endpoints: Vec<String>) -> Result<Self, ClientError> {
        endpoints.dedup();
        let mut found = None;
        for endpoint in endpoints {
            let client = Self::new(endpoint);
            match client.status() {
                Ok(_) if found.is_some() => {
                    return Err(ClientError::Failed(
                        "Multiple running background services detected; specify a target with --endpoint or CAGE_CONTROL_ENDPOINT"
                            .into(),
                    ));
                }
                Ok(_) => found = Some(client),
                Err(ClientError::NotRunning) => {}
                Err(error) => return Err(error),
            }
        }
        found.ok_or(ClientError::NotRunning)
    }
    pub fn call(&self, action: Action) -> Result<Response, ClientError> {
        self.send(Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: session::instance_id(),
            action,
        })
    }
    pub fn providers(&self, request: providers::Request) -> Result<Response, ClientError> {
        self.call(Action::Providers { request })
    }

    pub fn send(&self, request: Request) -> Result<Response, ClientError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| ClientError::Failed(e.to_string()))?;
        let response = runtime
            .block_on(async {
                tokio::time::timeout(action_timeout(&request.action), async {
                    #[cfg(unix)]
                    let mut socket = tokio::net::UnixStream::connect(&self.endpoint).await?;
                    #[cfg(windows)]
                    let mut socket = {
                        let mut attempts = 0;
                        loop {
                            match tokio::net::windows::named_pipe::ClientOptions::new()
                                .open(&self.endpoint)
                            {
                                Ok(socket) => break socket,
                                Err(e) if e.raw_os_error() == Some(231) && attempts < 20 => {
                                    attempts += 1;
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                    };
                    write_frame(&mut socket, &request).await?;
                    read_frame::<_, Response>(&mut socket, MAX_FRAME).await
                })
                .await
            })
            .map_err(|_| {
                ClientError::coded(
                    "service.requestTimeout",
                    "Background service request timed out. Refresh status and try again.",
                )
            })?
            .map_err(connection_error)?;
        check_response_coded(&request.request_id, response).map_err(ClientError::from)
    }
}

impl session::management::ConnectionProvider for RuntimeClient {
    fn name(&self) -> &str {
        "Background Service"
    }
    fn snapshot(&self) -> Result<session::ConnectionSnapshot, String> {
        self.call(Action::Snapshot)?
            .snapshot
            .ok_or("Invalid background service snapshot".into())
    }
    fn summary(&self) -> Result<session::ConnectionSnapshot, String> {
        self.call(Action::Stats)?
            .snapshot
            .ok_or("Invalid background service snapshot".into())
    }
    fn close(&self, id: u64) -> Result<(), String> {
        self.call(Action::Close { id })?;
        Ok(())
    }
    fn close_all(&self) -> Result<(), String> {
        self.call(Action::CloseAll)?;
        Ok(())
    }
}

fn connection_error(error: io::Error) -> ClientError {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ClientError::NotRunning,
        io::ErrorKind::PermissionDenied => ClientError::coded(
            "service.accessDenied",
            "No permission to access the background service. Check service authorization.",
        ),
        _ => ClientError::Failed(format!("Background service communication failed: {error}")),
    }
}
