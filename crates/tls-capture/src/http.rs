//! HTTP exchange layer: request/response protocol handling, lifecycle, and streaming observation.
//! Rewrites and scripts should hook into the exchange pipeline rather than the certificate or traffic-interception layers.
use super::proxy::{Error, now_ms};
use super::*;
use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper::{Request as HttpRequest, Response, body::Incoming, header, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Clone, Copy)]
pub(super) struct Protocols {
    pub client_h2: bool,
    pub upstream_h2: bool,
}

pub(super) async fn serve<C, U>(
    capture: Arc<Capture>,
    client: C,
    upstream: U,
    context: ConnectionContext,
    protocols: Protocols,
) -> Result<(), Error>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, driver) = if protocols.upstream_h2 {
        let (sender, driver) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(64 * 1024)
            .handshake::<_, ObservedBody>(TokioIo::new(upstream))
            .await?;
        (
            Sender::H2(sender),
            tokio::spawn(async move {
                let _ = driver.await;
            }),
        )
    } else {
        let (sender, driver) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(64 * 1024)
            .handshake::<_, ObservedBody>(TokioIo::new(upstream))
            .await?;
        (
            Sender::H1(sender),
            tokio::spawn(async move {
                let _ = driver.with_upgrades().await;
            }),
        )
    };
    // Driver task shares the intercepted connection's lifetime so cancellation or errors always release upstream.
    struct Driver(tokio::task::JoinHandle<()>);
    impl Drop for Driver {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _driver = Driver(driver);
    let sender = Arc::new(tokio::sync::Mutex::new(sender));
    let (pending, receiver) = tokio::sync::mpsc::channel(32);
    let service = service_fn(move |request| {
        exchange(
            capture.clone(),
            sender.clone(),
            request,
            context.clone(),
            protocols,
            pending.clone(),
        )
    });
    // Parser strictly follows negotiated ALPN so auto-detection cannot confuse connection-level upgrades with stream-level upgrades.
    if protocols.client_h2 {
        let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .max_concurrent_streams(32)
            .max_header_list_size(64 * 1024);
        super::tunnel::drive(
            async {
                builder
                    .serve_connection(TokioIo::new(client), service)
                    .await
                    .map_err(Into::into)
            },
            receiver,
        )
        .await
    } else {
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .max_buf_size(64 * 1024)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(15));
        super::tunnel::drive(
            async {
                builder
                    .serve_connection(TokioIo::new(client), service)
                    .with_upgrades()
                    .await
                    .map_err(Into::into)
            },
            receiver,
        )
        .await
    }
}
enum Sender {
    H1(hyper::client::conn::http1::SendRequest<ObservedBody>),
    H2(hyper::client::conn::http2::SendRequest<ObservedBody>),
}
async fn exchange(
    capture: Arc<Capture>,
    sender: Arc<tokio::sync::Mutex<Sender>>,
    mut request: HttpRequest<Incoming>,
    context: ConnectionContext,
    protocols: Protocols,
    pending: tokio::sync::mpsc::Sender<super::tunnel::Pending>,
) -> Result<Response<ObservedBody>, Error> {
    let ConnectionContext {
        connection_id: connection,
        port,
        host,
    } = context;
    let id = format!(
        "{}-{}-{}",
        std::process::id(),
        time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
        capture.next.fetch_add(1, Ordering::Relaxed)
    );
    let path = if request.method() == hyper::Method::CONNECT {
        request
            .uri()
            .authority()
            .map(|authority| authority.as_str())
            .unwrap_or(request.uri().path())
            .to_owned()
    } else {
        request
            .uri()
            .path_and_query()
            .map(|path| path.as_str())
            .unwrap_or("/")
            .to_owned()
    };
    let record = Record {
        id: id.clone(),
        connection_id: connection,
        instance_id: capture.instance_id.clone(),
        started_at: now_ms(),
        host: host.clone(),
        port,
        method: request.method().to_string(),
        path: path.clone(),
        protocol: if protocols.client_h2 {
            "HTTP/2"
        } else {
            "HTTP/1.1"
        }
        .into(),
        status: None,
        request: Message {
            headers: headers(request.headers()),
            ..Message::default()
        },
        response: Message::default(),
        error: None,
        saved: false,
        tunnel: None,
    };
    capture.insert(record);
    // Forward CONNECT authority only to the already-resolved upstream proxy; do not redial here.
    let switch = match switching(&request) {
        Ok(kind) => kind,
        Err((status, note)) => return Ok(reject(capture, id, status, note)),
    };
    if matches!(switch, Some(Switch::WebSocket)) && protocols.upstream_h2 {
        return Ok(reject(
            capture,
            id,
            hyper::StatusCode::NOT_IMPLEMENTED,
            "WebSocket upgrade is not supported on this connection",
        ));
    }
    // Tunnels keep same-version HTTP upgrade semantics; ordinary requests still allow version translation.
    if matches!(switch, Some(Switch::Connect)) && protocols.client_h2 && !protocols.upstream_h2 {
        return Ok(reject(
            capture,
            id,
            hyper::StatusCode::NOT_IMPLEMENTED,
            "cross-version tunnel is not supported on this connection",
        ));
    }
    let downstream = switch.as_ref().map(|_| hyper::upgrade::on(&mut request));
    let proxy_authorization = if matches!(switch, Some(Switch::Connect)) {
        request.headers().get(header::PROXY_AUTHORIZATION).cloned()
    } else {
        None
    };
    strip_hop_headers(request.headers_mut());
    if matches!(switch, Some(Switch::WebSocket)) {
        websocket_headers(request.headers_mut());
    }
    if let Some(value) = proxy_authorization {
        request
            .headers_mut()
            .insert(header::PROXY_AUTHORIZATION, value);
    }
    *request.version_mut() = if protocols.upstream_h2 {
        hyper::Version::HTTP_2
    } else {
        hyper::Version::HTTP_11
    };
    if matches!(switch, Some(Switch::Connect)) {
        request.headers_mut().remove(header::CONTENT_LENGTH);
    } else if protocols.upstream_h2 {
        *request.uri_mut() = format!("https://{host}:{port}{path}").parse()?;
    } else {
        if !request.headers().contains_key(header::HOST) {
            request
                .headers_mut()
                .insert(header::HOST, format!("{host}:{port}").parse()?);
        }
        *request.uri_mut() = path.parse()?;
    }
    let (parts, body) = request.into_parts();
    let body = ObservedBody::new(body, capture.clone(), id.clone(), false);
    let mut sender = sender.lock().await;
    let ready = match &mut *sender {
        Sender::H1(sender) => sender.ready().await,
        Sender::H2(sender) => sender.ready().await,
    };
    if let Err(error) = ready {
        capture.update(&id, |r| r.error = Some(error.to_string()));
        return Err(error.into());
    }

    let response: Pin<
        Box<dyn std::future::Future<Output = Result<Response<Incoming>, hyper::Error>> + Send>,
    > = match &mut *sender {
        Sender::H1(sender) => Box::pin(sender.send_request(HttpRequest::from_parts(parts, body))),
        Sender::H2(sender) => Box::pin(sender.send_request(HttpRequest::from_parts(parts, body))),
    };
    drop(sender);
    match response.await {
        Ok(mut response) => {
            let upgraded = match switch {
                Some(Switch::WebSocket) => {
                    response.status() == hyper::StatusCode::SWITCHING_PROTOCOLS
                }
                Some(Switch::Connect) => response.status().is_success(),
                None => false,
            };
            if response.status() == hyper::StatusCode::SWITCHING_PROTOCOLS
                && !matches!(switch, Some(Switch::WebSocket))
            {
                return Ok(reject(
                    capture,
                    id,
                    hyper::StatusCode::BAD_GATEWAY,
                    "upstream returned an unexpected protocol upgrade",
                ));
            }
            if upgraded
                && (response
                    .extensions()
                    .get::<hyper::upgrade::OnUpgrade>()
                    .is_none()
                    || matches!(switch, Some(Switch::WebSocket))
                        && !is_websocket(response.headers()))
            {
                return Ok(reject(
                    capture,
                    id,
                    hyper::StatusCode::BAD_GATEWAY,
                    "upstream did not complete a valid tunnel handshake",
                ));
            }
            *response.version_mut() = if protocols.client_h2 {
                hyper::Version::HTTP_2
            } else {
                hyper::Version::HTTP_11
            };
            capture.update(&id, |record| {
                record.status = Some(response.status().as_u16());
                record.response.headers = headers(response.headers());
            });
            let observe =
                matches!(switch, Some(Switch::WebSocket)).then(|| super::tunnel::Observe {
                    deflate: negotiated_deflate(response.headers()),
                });
            let challenges = if matches!(switch, Some(Switch::Connect)) {
                response
                    .headers()
                    .get_all(header::PROXY_AUTHENTICATE)
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            strip_hop_headers(response.headers_mut());
            for challenge in challenges {
                response
                    .headers_mut()
                    .append(header::PROXY_AUTHENTICATE, challenge);
            }
            if upgraded {
                if matches!(switch, Some(Switch::WebSocket)) {
                    websocket_headers(response.headers_mut());
                }
                response.headers_mut().remove(header::CONTENT_LENGTH);
                let upstream = hyper::upgrade::on(&mut response);
                capture.update(&id, |record| {
                    record.tunnel = Some(TunnelInfo {
                        kind: if matches!(switch, Some(Switch::WebSocket)) {
                            "websocket"
                        } else {
                            "connect"
                        }
                        .into(),
                        target: if matches!(switch, Some(Switch::Connect)) {
                            Some(path.clone())
                        } else {
                            None
                        },
                        state: "opening".into(),
                        upload_bytes: 0,
                        download_bytes: 0,
                        finished_at: None,
                        messages: Default::default(),
                        message_count: 0,
                        dropped_messages: 0,
                        messages_incomplete: false,
                    })
                });
                let job = super::tunnel::Pending::new(
                    downstream.unwrap(),
                    upstream,
                    capture.clone(),
                    id.clone(),
                    observe,
                );
                if pending.send(job).await.is_err() {
                    return Ok(reject(
                        capture,
                        id,
                        hyper::StatusCode::SERVICE_UNAVAILABLE,
                        "tunnel stopped",
                    ));
                }
                let (parts, _) = response.into_parts();
                return Ok(Response::from_parts(
                    parts,
                    ObservedBody::empty(capture, id, true),
                ));
            }
            let (parts, body) = response.into_parts();
            Ok(Response::from_parts(
                parts,
                ObservedBody::new(body, capture, id, true),
            ))
        }
        Err(error) => {
            capture.update(&id, |r| r.error = Some(error.to_string()));
            Err(error.into())
        }
    }
}
#[derive(Clone, Copy)]
enum Switch {
    WebSocket,
    Connect,
}
fn switching(
    request: &HttpRequest<Incoming>,
) -> Result<Option<Switch>, (hyper::StatusCode, &'static str)> {
    use hyper::{Method, StatusCode, Version};
    if request.method() == Method::CONNECT {
        if request.extensions().get::<hyper::ext::Protocol>().is_some() {
            return Err((StatusCode::NOT_IMPLEMENTED, "HTTP/2 extended CONNECT is not supported"));
        }
        let authority = request
            .uri()
            .authority()
            .ok_or((StatusCode::BAD_REQUEST, "invalid CONNECT target"))?;
        if authority.host().is_empty()
            || authority.as_str().contains('@')
            || authority.port_u16().is_none_or(|port| port == 0)
            || request.uri().scheme().is_some()
            || request.uri().path_and_query().is_some()
            || !request.body().is_end_stream()
        {
            return Err((StatusCode::BAD_REQUEST, "invalid CONNECT target or request format"));
        }
        return Ok(Some(Switch::Connect));
    }
    if request.headers().contains_key(header::UPGRADE) {
        if request.version() != Version::HTTP_11
            || request.method() != Method::GET
            || !has_upgrade(request.headers())
        {
            return Err((StatusCode::BAD_REQUEST, "invalid protocol upgrade request"));
        }
        if !is_websocket(request.headers()) {
            return Err((StatusCode::NOT_IMPLEMENTED, "protocol upgrade is not supported"));
        }
        if !request.body().is_end_stream() {
            return Err((StatusCode::BAD_REQUEST, "WebSocket handshake must not include a request body"));
        }
        return Ok(Some(Switch::WebSocket));
    }
    Ok(None)
}
fn negotiated_deflate(headers: &hyper::HeaderMap) -> bool {
    headers
        .get_all(header::SEC_WEBSOCKET_EXTENSIONS)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|extension| {
            extension
                .split(';')
                .next()
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("permessage-deflate"))
        })
}
fn has_upgrade(headers: &hyper::HeaderMap) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}
fn is_websocket(headers: &hyper::HeaderMap) -> bool {
    has_upgrade(headers)
        && headers
            .get(header::UPGRADE)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
}
fn websocket_headers(headers: &mut hyper::HeaderMap) {
    headers.insert(
        header::CONNECTION,
        hyper::header::HeaderValue::from_static("upgrade"),
    );
    headers.insert(
        header::UPGRADE,
        hyper::header::HeaderValue::from_static("websocket"),
    );
}
fn reject(
    capture: Arc<Capture>,
    id: String,
    status: hyper::StatusCode,
    note: &str,
) -> Response<ObservedBody> {
    capture.update(&id, |record| {
        record.status = Some(status.as_u16());
        record.error = Some(note.into());
    });
    let mut response = Response::new(ObservedBody::empty(capture, id, true));
    *response.status_mut() = status;
    response
}
fn headers(headers: &hyper::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}
fn strip_hop_headers(headers: &mut hyper::HeaderMap) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_owned())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "proxy-authenticate",
        "proxy-authorization",
    ] {
        headers.remove(name);
    }
    if headers.get(header::TE).is_some_and(|v| v != "trailers") {
        headers.remove(header::TE);
    }
}
/// Observer consumes no extra data, does not buffer the full body, and preserves backpressure and frame ordering.
struct ObservedBody {
    body: Option<Incoming>,
    capture: Arc<Capture>,
    id: String,
    response: bool,
    bytes: Vec<u8>,
    total: u64,
    complete: bool,
}
impl ObservedBody {
    fn new(body: Incoming, capture: Arc<Capture>, id: String, response: bool) -> Self {
        let complete = body.is_end_stream();
        let value = Self {
            body: Some(body),
            capture,
            id,
            response,
            bytes: Vec::new(),
            total: 0,
            complete,
        };
        value.publish();
        value
    }
    fn empty(capture: Arc<Capture>, id: String, response: bool) -> Self {
        let value = Self {
            body: None,
            capture,
            id,
            response,
            bytes: Vec::new(),
            total: 0,
            complete: true,
        };
        value.publish();
        value
    }
    fn publish(&self) {
        self.capture.update(&self.id, |record| {
            let message = if self.response {
                &mut record.response
            } else {
                &mut record.request
            };
            message.body_base64 = STANDARD.encode(&self.bytes);
            message.body_bytes = self.total;
            message.truncated = self.total > self.bytes.len() as u64;
            message.complete = self.complete;
        });
    }
}
impl Drop for ObservedBody {
    fn drop(&mut self) {
        self.publish();
    }
}
impl Body for ObservedBody {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = match self.body.as_mut() {
            Some(body) => Pin::new(body).poll_frame(cx),
            None => return Poll::Ready(None),
        };
        match &frame {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.total += data.len() as u64;
                    let remaining = BODY_LIMIT.saturating_sub(self.bytes.len());
                    self.bytes
                        .extend_from_slice(&data[..remaining.min(data.len())]);
                }
                if let Some(trailers) = frame.trailers_ref() {
                    self.capture.update(&self.id, |record| {
                        let message = if self.response {
                            &mut record.response
                        } else {
                            &mut record.request
                        };
                        message.trailers = headers(trailers);
                    });
                }
                self.complete = self.body.as_ref().is_none_or(Body::is_end_stream);
                if self.complete {
                    self.publish();
                }
            }
            Poll::Ready(None) => {
                self.complete = true;
                self.publish();
            }
            Poll::Ready(Some(Err(error))) => {
                self.capture
                    .update(&self.id, |r| r.error = Some(error.to_string()));
                self.publish();
            }
            Poll::Pending => (),
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(Body::is_end_stream)
    }
    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }
}
