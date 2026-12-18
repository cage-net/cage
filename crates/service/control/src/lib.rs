//! Local HTTP control API and WebUI. Business state is owned by the runtime controller; this crate handles protocol translation only.
#![allow(
    clippy::result_large_err,
    reason = "Error variants are HTTP responses that only live briefly during request handling"
)]
mod assets;
mod auth;

use bytes::Bytes;
use engine::ControllerConfig;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use runtime::measurement::{LatencySnapshot, Request as Measurement};
use runtime::{Action, Controller, Listener, RuntimeStatus};
use serde::{Deserialize, Serialize};
use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, RwLock, Weak},
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc};

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 64;
const EVENT_INTERVAL: Duration = Duration::from_secs(1);

pub const WEBUI_SUPPORTED: bool = cfg!(feature = "webui");

pub fn build_features() -> Vec<&'static str> {
    let mut features = runtime::build_features();
    if WEBUI_SUPPORTED {
        features.push("webui");
    }
    features.sort_unstable();
    features.dedup();
    features
}

/// Control interface listener, reconfigured as settings change. Listeners share a single async runtime;
/// rebinding closes only the old listening sockets, so established connections (including the request triggering the change) finish normally.
pub struct Endpoint {
    controller: Weak<Controller>,
    runtime: Option<tokio::runtime::Runtime>,
    current: Mutex<Option<Active>>,
    /// Control domain and HTTPS entry hostnames updated alongside configuration.
    hosts: Arc<RwLock<Vec<String>>>,
}

struct Active {
    listen: Vec<SocketAddr>,
    lan_http: Option<SocketAddr>,
    webui: bool,
    tasks: Vec<tokio::task::JoinHandle<std::io::Result<()>>>,
    closed: Vec<std::sync::mpsc::Receiver<()>>,
}

#[derive(Deserialize)]
struct SpeedTestInput {
    config: engine::ProxyConfig,
    name: String,
}

/// Fields drop in declaration order: close the listening socket first, then notify the reconfigurer.
struct Bound {
    listener: tokio::net::TcpListener,
    _closed: std::sync::mpsc::SyncSender<()>,
}

impl Endpoint {
    /// Attaches to the controller and begins listening according to the saved configuration.
    pub fn attach(controller: &Arc<Controller>) -> Result<Arc<Self>, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("cage-control")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let endpoint = Arc::new(Self {
            controller: Arc::downgrade(controller),
            runtime: Some(runtime),
            current: Mutex::new(None),
            hosts: Arc::default(),
        });
        controller.attach(endpoint.clone())?;
        Ok(endpoint)
    }

    /// Returns whether any listener task terminated unexpectedly.
    pub fn is_finished(&self) -> bool {
        self.current
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|active| active.tasks.iter().any(|task| task.is_finished()))
    }

    /// Starts serving only after all configured addresses bind successfully.
    fn start(&self, listen: &[SocketAddr], lan_http: Option<SocketAddr>, webui: bool) -> Result<Active, String> {
        let runtime = self.runtime.as_ref().ok_or("Control interface has stopped")?;
        let listeners = listen
            .iter()
            .copied()
            .chain(lan_http)
            .map(|address| {
                let listener = std::net::TcpListener::bind(address)
                    .map_err(|error| format!("Failed to bind control listener {address}: {error}"))?;
                listener.set_nonblocking(true).map_err(|e| e.to_string())?;
                Ok((listener, lan_http == Some(address)))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let _guard = runtime.enter();
        let service = Service {
            controller: self.controller.clone(),
            webui,
            hosts: self.hosts.clone(),
            lan_http: None,
        };
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut active = Active {
            listen: listen.to_vec(),
            lan_http,
            webui,
            tasks: Vec::new(),
            closed: Vec::new(),
        };
        for (listener, is_lan) in listeners {
            let service = Arc::new(Service {
                lan_http: lan_http.filter(|_| is_lan),
                ..service.clone()
            });
            let (sender, receiver) = std::sync::mpsc::sync_channel(1);
            let bound = Bound {
                listener: tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?,
                _closed: sender,
            };
            active.closed.push(receiver);
            active
                .tasks
                .push(runtime.spawn(accept(bound, service.clone(), permits.clone())));
        }
        Ok(active)
    }

    /// Waits for old listening sockets to close so the same addresses can be rebound.
    fn stop(active: Active) {
        active.tasks.iter().for_each(|task| task.abort());
        for closed in active.closed {
            let _ = closed.recv_timeout(Duration::from_secs(2));
        }
    }
}

impl Listener for Endpoint {
    fn reconcile(&self, settings: Option<&ControllerConfig>) -> Result<(), String> {
        let hosts = settings.into_iter()
            .flat_map(|settings| [&settings.domain, &settings.https_host])
            .filter_map(|host| host.as_deref())
            .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
            .collect();
        let mut current = self.current.lock().unwrap();
        let wanted = settings.map(|settings| (settings.listen.as_slice(), settings.lan_http, settings.webui));
        if current
            .as_ref()
            .map(|active| (active.listen.as_slice(), active.lan_http, active.webui))
            == wanted
        {
            *self.hosts.write().unwrap() = hosts;
            return Ok(());
        }
        let previous = current.take().map(|active| {
            let restore = (active.listen.clone(), active.lan_http, active.webui);
            Self::stop(active);
            restore
        });
        let Some((listen, lan_http, webui)) = wanted else {
            self.hosts.write().unwrap().clear();
            return Ok(());
        };
        match self.start(listen, lan_http, webui) {
            Ok(active) => {
                *self.hosts.write().unwrap() = hosts;
                *current = Some(active);
                Ok(())
            }
            Err(error) => {
                // Restore previous listeners; if that also fails, the control interface becomes unavailable.
                *current = previous.and_then(|(listen, lan_http, webui)| self.start(&listen, lan_http, webui).ok());
                Err(error)
            }
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // May be dropped on a control request thread; cannot block waiting for runtime tasks.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

async fn accept(
    bound: Bound,
    service: Arc<Service>,
    permits: Arc<Semaphore>,
) -> std::io::Result<()> {
    loop {
        let permit = permits.clone().acquire_owned().await.unwrap();
        let (stream, peer) = bound.listener.accept().await?;
        if service.lan_http.is_some() && !matches!(peer.ip(), IpAddr::V4(ip) if ip.is_private()) {
            continue;
        }
        let service = service.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let handler = hyper::service::service_fn(move |request| {
                let service = service.clone();
                async move { Ok::<_, Infallible>(service.route(request).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(hyper_util::rt::TokioIo::new(stream), handler)
                .await;
        });
    }
}

type Body = BoxBody<Bytes, Infallible>;

#[derive(Clone)]
struct Service {
    controller: Weak<Controller>,
    webui: bool,
    hosts: Arc<RwLock<Vec<String>>>,
    lan_http: Option<SocketAddr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Toggle {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    name: String,
    #[serde(default, rename = "type")]
    kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParseUrisInput {
    text: String,
}

impl Service {
    async fn route(self: Arc<Self>, request: Request<Incoming>) -> Response<Body> {
        let api = request.uri().path().starts_with("/api/v1/");
        let mut response = self.respond(request).await;
        if api {
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
        } else {
            response.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                http::HeaderValue::from_static("frame-ancestors 'none'"),
            );
        }
        response
    }

    async fn respond(self: Arc<Self>, request: Request<Incoming>) -> Response<Body> {
        if let Err(response) = self.admit(request.headers()) {
            return response;
        }
        let ext_origin = extension_origin(request.headers()).map(str::to_owned);
        let path = request.uri().path().to_owned();
        let Some(api) = path.strip_prefix("/api/v1/") else {
            return if self.webui && matches!(*request.method(), Method::GET | Method::HEAD) {
                assets::serve(&path)
            } else {
                error_coded(StatusCode::NOT_FOUND, "service.notFound", "Resource not found.")
            };
        };
        if *request.method() == Method::OPTIONS
            && let Some(origin) = ext_origin.as_deref()
        {
            let private_network = request
                .headers()
                .get("access-control-request-private-network")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            return apply_extension_cors(empty(), Some(origin), true, private_network);
        }
        let response = self.route_api(api, request).await;
        apply_extension_cors(response, ext_origin.as_deref(), false, false)
    }

    async fn route_api(self: Arc<Self>, api: &str, request: Request<Incoming>) -> Response<Body> {
        let Some(controller) = self.controller.upgrade() else {
            return error_coded(StatusCode::SERVICE_UNAVAILABLE, "runtime.notRunning", "Background service is unavailable.");
        };
        let headers = request.headers();
        let authority = headers[header::HOST].to_str().unwrap();
        let lan_http = self.lan_http.is_some();
        let host = if lan_http { format!("http://{authority}") } else { authority.to_owned() };
        let access = auth::Access::from_headers(headers, lan_http);
        // Browser mutations must be same-origin or from a browser extension. Desktop auth uses explicit headers, and browsers never attach device tokens automatically.
        let native = !headers.contains_key(header::ORIGIN)
            && (matches!(access, Some(auth::Access::Device(_))) || api == "auth/device");
        let browser_auth = matches!(api, "auth/login" | "auth/logout");
        if !matches!(*request.method(), Method::GET | Method::HEAD)
            && !(native && !browser_auth)
            && !auth::same_origin(headers, authority, lan_http)
            && extension_origin(headers).is_none()
        {
            return error_coded(StatusCode::FORBIDDEN, "auth.invalidOrigin", "Request origin is not allowed.");
        }
        if api.starts_with("auth/") {
            return auth::route(controller, request, api, host, access, lan_http).await;
        }
        let Some(access) = access.filter(|access| access.valid(controller.management_auth(), &host)) else {
            return error_coded(StatusCode::UNAUTHORIZED, "auth.sessionExpired", "Management authorization has expired.");
        };
        let segments: Vec<&str> = api.split('/').collect();
        let method = request.method().clone();
        let headers = request.headers().clone();
        let body = match read_body(request).await {
            Ok(body) => body,
            Err(response) => return response,
        };
        // The session may have been revoked while reading the request body.
        if !access.valid(controller.management_auth(), &host) {
            return error_coded(StatusCode::UNAUTHORIZED, "auth.unauthorized", "Sign in required.");
        }
        drop(controller);
        match (method, segments.as_slice()) {
            (Method::POST, ["tls-capture"]) => match parse_capture(&body) {
                Ok(request) => self.call(&headers, Action::TlsCapture { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s|serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value), None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid TLS capture response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["rule-usage"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::RuleUsage { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s|serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value), None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid rule usage response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["application-usage"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::ApplicationUsage { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s|serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value), None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid application usage response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["runtime-events"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::Events { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s|serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value), None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid runtime events response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["network-diagnostics"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::NetworkDiagnostics { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s|serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value), None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid network diagnostics response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["link-checks"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::LinkCheck { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s|serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value), None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid link check response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["acme"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::Acme { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value),
                        None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid ACME status response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["rule-test"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::RuleTest { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value),
                        None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid rule test response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["history"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::History { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value),
                        None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid history response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["dns", "records"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::DnsRecords { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value) => json(&value),
                        None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid DNS records response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["dns", "quality", "reset"]) => self.call(&headers, Action::ResetDnsQuality, |_| empty()).await,
            (Method::POST, ["dns", "quality"]) => match parse(&body) {
                Ok(query) => self.call(&headers, Action::DnsQuality { query }, |reply| {
                    match reply.answer.as_deref().and_then(|value| serde_json::from_str::<serde_json::Value>(value).ok()) {
                        Some(value) => json(&value), None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid DNS quality response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::POST, ["quality", "reset"]) => {
                self.call(&headers, Action::ResetQuality, |_| empty()).await
            }
            (Method::POST, ["quality"]) => match parse(&body) {
                Ok(query) => self.call(&headers, Action::Quality { query }, |reply| {
                    match reply.answer.as_deref().and_then(|value| serde_json::from_str::<serde_json::Value>(value).ok()) {
                        Some(value) => json(&value),
                        None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid quality statistics response"),
                    }
                }).await,
                Err(response) => response,
            },
            (Method::GET, ["status"]) => {
                self.call(&headers, Action::Status, |reply| json(&reply.status))
                    .await
            }
            (Method::GET, ["memory-usage"]) => {
                self.call(&headers, Action::MemoryUsage, |reply| {
                    match reply.answer.as_deref().and_then(|answer| serde_json::from_str::<runtime::memory::Snapshot>(answer).ok()) {
                        Some(snapshot) => json(&snapshot),
                        None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid memory usage response"),
                    }
                }).await
            }
            (Method::GET, ["data-usage"]) => {
                self.call(&headers, Action::DataUsage, |reply| {
                    match reply.answer.as_deref().and_then(|answer| serde_json::from_str::<runtime::DataUsage>(answer).ok()) {
                        Some(usage) => json(&usage),
                        None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid storage usage response"),
                    }
                }).await
            }
            (Method::GET, ["connections"]) => {
                self.call(&headers, Action::Snapshot, |reply| json(&reply.snapshot))
                    .await
            }
            (Method::GET, ["connections", instance, id, "rates"]) => match id.parse() {
                Ok(id) => self.call(&headers, Action::ConnectionRates { id, instance_id: (*instance).to_owned() }, |reply| {
                    match reply.answer.as_deref().and_then(|answer| serde_json::from_str::<Option<Vec<session::RateSample>>>(answer).ok()) {
                        Some(rates) => json(&rates),
                        None => error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid connection rates response"),
                    }
                }).await,
                Err(_) => error_coded(StatusCode::NOT_FOUND, "common.connectionClosed", "Connection not found."),
            },
            (Method::DELETE, ["connections"]) => {
                self.call(&headers, Action::CloseAll, |_| empty()).await
            }
            (Method::DELETE, ["connections", id]) => match id.parse() {
                Ok(id) => self.call(&headers, Action::Close { id }, |_| empty()).await,
                Err(_) => error_coded(StatusCode::NOT_FOUND, "common.connectionClosed", "Connection not found."),
            },
            (Method::GET, ["config"]) => {
                self.call(&headers, Action::Config, |reply| match &reply.config {
                    Some(config) => with_revision(json(config), &reply.status),
                    None => error_coded(StatusCode::NOT_FOUND, "service.notConfigured", "No proxy configuration is saved yet."),
                })
                .await
            }
            (Method::POST, ["providers"]) => match parse(&body) {
                Ok(request) => self.call(&headers, Action::Providers { request }, |reply| {
                    match reply.answer.as_deref().and_then(|s|serde_json::from_str::<serde_json::Value>(s).ok()) {
                        Some(value)=>json(&value),None=>error(StatusCode::INTERNAL_SERVER_ERROR,"Invalid providers response")
                    }
                }).await,
                Err(response) => response,
            },
            (Method::PUT, ["config"]) => {
                let config = match parse(&body) {
                    Ok(config) => config,
                    Err(response) => return response,
                };
                self.write(&headers, |expected_revision| Action::Apply {
                    config,
                    expected_revision,
                })
                .await
            }
            (Method::POST, ["dns", "rules", "validate"]) => match parse::<engine::DnsRoutingRule>(&body) {
                Ok(rule) => match tokio::task::spawn_blocking(move || engine::validate_dns_rule(rule)).await {
                    Ok(Ok(())) => empty(),
                    Ok(Err(message)) => error(StatusCode::BAD_REQUEST, &message),
                    Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "DNS rule validation failed"),
                },
                Err(response) => response,
            },
            (Method::POST, ["config", "validate"]) => match parse(&body) {
                Ok(config) => {
                    self.call(&headers, Action::Validate { config }, |_| empty())
                        .await
                }
                Err(response) => response,
            },
            (Method::POST, ["config", "outbound-edit"]) => match parse(&body) {
                Ok(request) => match engine::outbound_edit::edit(request, None) {
                    Ok(result) => json(&result),
                    Err(message) => error(StatusCode::BAD_REQUEST, &message),
                },
                Err(response) => response,
            },
            (Method::POST, ["proxies", "uri", "parse"]) => match parse::<ParseUrisInput>(&body) {
                Ok(input) => json(&engine::parse_proxy_uris(&input.text)),
                Err(response) => response,
            },
            (Method::POST, ["proxies", "uri", "share"]) => match parse::<engine::ProxyNode>(&body) {
                Ok(proxy) => json(&engine::share_proxy_uri(&proxy)),
                Err(response) => response,
            },
            (Method::POST, ["proxies", "latency"]) => match parse(&body) {
                Ok(config) => self.latency(&headers, config).await,
                Err(response) => response,
            },
            (Method::POST, ["proxies", "speedtest"]) => match parse::<SpeedTestInput>(&body) {
                Ok(input) => match self
                    .measure::<engine::speedtest::Snapshot>(
                        &headers,
                        Measurement::StartSpeedtest {
                            config: input.config,
                            name: input.name,
                        },
                        StatusCode::CONFLICT,
                    )
                    .await
                {
                    Ok(snapshot) => json(&snapshot),
                    Err(response) => response,
                },
                Err(response) => response,
            },
            (Method::GET, ["proxies", "speedtest", id]) => match self
                .measure::<engine::speedtest::Snapshot>(
                    &headers,
                    Measurement::SpeedtestStatus { id: (*id).into() },
                    StatusCode::NOT_FOUND,
                )
                .await
            {
                Ok(snapshot) => json(&snapshot),
                Err(response) => response,
            },
            (Method::DELETE, ["proxies", "speedtest", id]) => match self
                .measure::<()>(
                    &headers,
                    Measurement::CancelSpeedtest { id: (*id).into() },
                    StatusCode::NOT_FOUND,
                )
                .await
            {
                Ok(()) => empty(),
                Err(response) => response,
            },
            (Method::PUT, ["proxy"]) => match parse::<Toggle>(&body) {
                Ok(Toggle { enabled: true }) => {
                    self.write(&headers, |expected_revision| Action::Enable {
                        config: None,
                        expected_revision,
                    })
                    .await
                }
                Ok(Toggle { enabled: false }) => {
                    self.write(&headers, |expected_revision| Action::Disable {
                        expected_revision,
                    })
                    .await
                }
                Err(response) => response,
            },
            (Method::POST, ["dns", "query"]) => match parse::<Query>(&body) {
                Ok(query) => {
                    let action = Action::Lookup {
                        name: query.name,
                        kind: query.kind,
                    };
                    self.call(&headers, action, |reply| {
                        json(&serde_json::json!({ "answer": reply.answer }))
                    })
                    .await
                }
                Err(response) => response,
            },
            (Method::GET, ["events"]) => self.events(access, host),
            (
                _,
                ["status"]
                | ["connections", ..]
                | ["config", ..]
                | ["proxy"]
                | ["proxies", "uri", "parse"]
                | ["proxies", "uri", "share"]
                | ["proxies", "latency"]
                | ["proxies", "speedtest", ..]
                | ["rule-test"]
                | ["dns", "query"]
                | ["events"],
            ) => error_coded(StatusCode::METHOD_NOT_ALLOWED, "service.methodNotAllowed", "Request method is not supported."),
            _ => error_coded(StatusCode::NOT_FOUND, "service.notFound", "Resource not found."),
        }
    }

    /// Validates the `Host` header to defend against DNS rebinding.
    fn admit(&self, headers: &HeaderMap) -> Result<(), Response<Body>> {
        let host = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<http::uri::Authority>().ok())
            .ok_or_else(|| error_coded(StatusCode::FORBIDDEN, "service.invalidHost", "Access host is not allowed."))?;
        if let Some(address) = self.lan_http {
            if host.host().parse::<IpAddr>().ok() == Some(address.ip())
                && host.port_u16().unwrap_or(80) == address.port()
            {
                return Ok(());
            }
            return Err(error_coded(StatusCode::FORBIDDEN, "service.invalidHost", "Access host is not allowed."));
        }
        let name = host_name(host.as_str());
        let trusted = name.parse::<IpAddr>().is_ok()
            || name.eq_ignore_ascii_case("localhost")
            || self
                .hosts
                .read()
                .unwrap()
                .iter()
                .any(|host| name.eq_ignore_ascii_case(host));
        if !trusted {
            return Err(error_coded(StatusCode::FORBIDDEN, "service.invalidHost", "Access host is not allowed."));
        }
        Ok(())
    }

    async fn measure<T: serde::de::DeserializeOwned>(
        &self,
        headers: &HeaderMap,
        request: Measurement,
        failure: StatusCode,
    ) -> Result<T, Response<Body>> {
        let reply = self.send(headers, Action::Measure { request }).await?;
        if let Some(message) = &reply.error {
            return Err(reply_error(failure, &reply, message));
        }
        runtime::measurement::decode(reply).map_err(|message| error(failure, &message))
    }

    async fn latency(&self, headers: &HeaderMap, config: engine::ProxyConfig) -> Response<Body> {
        let mut request = Measurement::StartLatency { config };
        loop {
            let snapshot: LatencySnapshot = match self
                .measure(headers, request, StatusCode::UNPROCESSABLE_ENTITY)
                .await
            {
                Ok(snapshot) => snapshot,
                Err(response) => return response,
            };
            if let Some(message) = snapshot.error {
                return error(StatusCode::UNPROCESSABLE_ENTITY, &message);
            }
            if !snapshot.running {
                return match snapshot.results {
                    Some(results) => json(&results),
                    None => error(StatusCode::INTERNAL_SERVER_ERROR, "Background service did not return test results"),
                };
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            request = Measurement::LatencyStatus { id: snapshot.id };
        }
    }

    async fn call(
        &self,
        headers: &HeaderMap,
        action: Action,
        render: impl FnOnce(&runtime::Response) -> Response<Body>,
    ) -> Response<Body> {
        let validating = matches!(action, Action::Validate { .. });
        let reply = match self.send(headers, action).await {
            Ok(reply) => reply,
            Err(response) => return response,
        };
        match &reply.error {
            None => render(&reply),
            Some(message) if reply.error_kind == Some(runtime::ErrorKind::NotFound) => {
                reply_error(StatusCode::NOT_FOUND, &reply, message)
            }
            Some(message) if validating => {
                reply_error(StatusCode::UNPROCESSABLE_ENTITY, &reply, message)
            }
            Some(message) => reply_error(StatusCode::CONFLICT, &reply, message),
        }
    }

    /// Write operations must include `If-Match` specifying the configuration revision.
    async fn write(
        &self,
        headers: &HeaderMap,
        action: impl FnOnce(u64) -> Action,
    ) -> Response<Body> {
        let Some(expected) = revision(headers) else {
            return error_coded(StatusCode::PRECONDITION_REQUIRED, "service.revisionRequired", "Request must specify configuration revision.");
        };
        let action = action(expected);
        let applying = matches!(action, Action::Apply { .. });
        let reply = match self.send(headers, action).await {
            Ok(reply) => reply,
            Err(response) => return response,
        };
        match &reply.error {
            None => with_revision(json(&reply.status), &reply.status),
            Some(message) if reply.status.revision != expected => {
                reply_error(StatusCode::PRECONDITION_FAILED, &reply, message)
            }
            Some(message) if applying => {
                reply_error(StatusCode::UNPROCESSABLE_ENTITY, &reply, message)
            }
            Some(message) => reply_error(StatusCode::CONFLICT, &reply, message),
        }
    }

    async fn send(
        &self,
        headers: &HeaderMap,
        action: Action,
    ) -> Result<runtime::Response, Response<Body>> {
        let request_id = headers
            .get("idempotency-key")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(session::instance_id);
        let controller = self
            .controller
            .upgrade()
            .ok_or_else(|| error_coded(StatusCode::SERVICE_UNAVAILABLE, "service.stopping", "Background service is stopping."))?;
        tokio::task::spawn_blocking(move || {
            controller.handle(runtime::Request {
                protocol_version: runtime::PROTOCOL_VERSION,
                request_id,
                action,
            })
        })
        .await
        .map_err(|_| error_coded(StatusCode::INTERNAL_SERVER_ERROR, "service.controlAborted", "Control request terminated unexpectedly."))
    }

    /// Sends an initial snapshot of status and connections, then streams connections every second and status on change.
    fn events(&self, access: auth::Access, host: String) -> Response<Body> {
        let (sender, receiver) = mpsc::channel(4);
        let controller = self.controller.clone();
        let subscription = Events {
            receiver,
            controller: controller.clone(),
            access: access.clone(),
            host: host.clone(),
        };
        tokio::spawn(async move {
            if sender
                .send(Bytes::from_static(b"retry: 3000\n\n"))
                .await
                .is_err()
            {
                return;
            }
            let mut previous = String::new();
            loop {
                let Some(controller) = controller.upgrade() else {
                    return;
                };
                if !access.valid(controller.management_auth(), &host) {
                    return;
                }
                let Ok((status, snapshot)) = tokio::task::spawn_blocking(move || {
                    let request = |action| runtime::Request {
                        protocol_version: runtime::PROTOCOL_VERSION,
                        request_id: session::instance_id(),
                        action,
                    };
                    let status = controller.handle(request(Action::Status)).status;
                    (
                        status,
                        controller.handle(request(Action::Snapshot)).snapshot,
                    )
                })
                .await
                else {
                    return;
                };
                let status = serde_json::to_string(&status).unwrap();
                let mut frame = String::new();
                if status != previous {
                    frame += &format!("event: status\ndata: {status}\n\n");
                    previous = status;
                }
                if let Some(snapshot) = snapshot {
                    let data = serde_json::to_string(&snapshot).unwrap();
                    frame += &format!("event: connections\ndata: {data}\n\n");
                }
                if sender.send(Bytes::from(frame)).await.is_err() {
                    return;
                }
                tokio::time::sleep(EVENT_INTERVAL).await;
            }
        });
        Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .body(BodyExt::boxed(subscription))
            .unwrap()
    }
}

struct Events {
    receiver: mpsc::Receiver<Bytes>,
    controller: Weak<Controller>,
    access: auth::Access,
    host: String,
}

impl http_body::Body for Events {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if !self.controller.upgrade().is_some_and(|controller| {
            self.access.valid(controller.management_auth(), &self.host)
        }) {
            return Poll::Ready(None);
        }
        self.receiver
            .poll_recv(cx)
            .map(|chunk| chunk.map(|chunk| Ok(Frame::data(chunk))))
    }
}

fn extension_origin(headers: &HeaderMap) -> Option<&str> {
    let origin = headers.get(header::ORIGIN)?.to_str().ok()?;
    let (scheme, authority) = origin.split_once("://")?;
    let valid_scheme = scheme.eq_ignore_ascii_case("chrome-extension")
        || scheme.eq_ignore_ascii_case("moz-extension")
        || scheme.eq_ignore_ascii_case("safari-web-extension");
    let valid_authority = !authority.is_empty()
        && authority
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    (valid_scheme && valid_authority).then_some(origin)
}

fn apply_extension_cors(
    mut response: Response<Body>,
    origin: Option<&str>,
    preflight: bool,
    private_network: bool,
) -> Response<Body> {
    let Some(origin) = origin else {
        return response;
    };
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.parse().unwrap());
    headers.append(header::VARY, header::HeaderValue::from_static("Origin"));
    if preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            header::HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            header::HeaderValue::from_static("Authorization, Content-Type, If-Match, Idempotency-Key"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            header::HeaderValue::from_static("600"),
        );
        if private_network {
            headers.insert(
                "access-control-allow-private-network",
                header::HeaderValue::from_static("true"),
            );
        }
    } else {
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            header::HeaderValue::from_static("ETag"),
        );
    }
    response
}

fn host_name(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default();
    }
    host.rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(host, |(name, _)| name)
        .trim_end_matches('.')
}

fn revision(headers: &HeaderMap) -> Option<u64> {
    let value = headers.get(header::IF_MATCH)?.to_str().ok()?.trim();
    value
        .strip_prefix("W/")
        .unwrap_or(value)
        .trim_matches('"')
        .parse()
        .ok()
}

async fn read_body(request: Request<Incoming>) -> Result<Bytes, Response<Body>> {
    Limited::new(request.into_body(), MAX_BODY)
        .collect()
        .await
        .map(|body| body.to_bytes())
        .map_err(|_| error_coded(StatusCode::PAYLOAD_TOO_LARGE, "service.payloadTooLarge", "Request payload is too large or incomplete."))
}

fn parse_capture(body: &[u8]) -> Result<serde_json::Value, Response<Body>> {
    #[cfg(feature = "mitm")]
    { let request: runtime::TlsCaptureRequest = parse(body)?; serde_json::to_value(request).map_err(|_| error_coded(StatusCode::BAD_REQUEST, "service.invalidRequest", "Invalid request payload.")) }
    #[cfg(not(feature = "mitm"))]
    { parse(body) }
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Response<Body>> {
    serde_json::from_slice(body)
        .map_err(|e| error(StatusCode::BAD_REQUEST, &format!("Invalid request payload: {e}")))
}

fn with_revision(mut response: Response<Body>, status: &RuntimeStatus) -> Response<Body> {
    response.headers_mut().insert(
        header::ETAG,
        format!("\"{}\"", status.revision).parse().unwrap(),
    );
    response
}

fn json<T: Serialize + ?Sized>(value: &T) -> Response<Body> {
    let body = serde_json::to_vec(value).unwrap();
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)).boxed())
        .unwrap()
}

fn empty() -> Response<Body> {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(Full::new(Bytes::new()).boxed())
        .unwrap()
}

fn error(status: StatusCode, message: &str) -> Response<Body> {
    let mut response = json(&serde_json::json!({ "error": message }));
    *response.status_mut() = status;
    response
}

pub(crate) fn error_coded(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let mut response = json(&serde_json::json!({ "error": message, "errorCode": code }));
    *response.status_mut() = status;
    response
}

fn reply_error(status: StatusCode, reply: &runtime::Response, message: &str) -> Response<Body> {
    let body = match &reply.error_code {
        Some(code) if !reply.error_params.is_empty() => serde_json::json!({
            "error": message,
            "errorCode": code,
            "errorParams": reply.error_params,
        }),
        Some(code) => serde_json::json!({
            "error": message,
            "errorCode": code,
        }),
        None => serde_json::json!({ "error": message }),
    };
    let mut response = json(&body);
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests;
