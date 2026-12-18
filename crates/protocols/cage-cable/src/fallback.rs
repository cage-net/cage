//! HTTP/1.1, HTTP/2, and HTTP/3 fallback reverse proxy for Stage 1 unrecognized requests.
//!
//! Stage 1 (`AuthDecision::Unrecognized`) requests are forwarded unmodified (preserving headers,
//! `Content-Length`, streaming bodies, and HTTP/1.1 keep-alive/pipelined bytes) to `fallback`, or
//! answered with the unified `404 Not Found` response (without `Alt-Svc`) when `fallback` is `None`.

use crate::server::{ConnectionAdmission, FallbackGuard};
use bytes::{Buf, Bytes};
use cage_proto::auth_header::default_http_response;
use futures_util::future::poll_fn;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body::Body;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const IDLE: Duration = Duration::from_secs(60);

struct IdleTimeoutStream<S> {
    inner: S,
    idle_timeout: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<S> IdleTimeoutStream<S> {
    fn new(inner: S, idle_timeout: Duration) -> Self {
        Self {
            inner,
            idle_timeout,
            sleep: Box::pin(tokio::time::sleep(idle_timeout)),
        }
    }

    fn reset_timer(&mut self) {
        self.sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + self.idle_timeout);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTimeoutStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.reset_timer();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => match self.sleep.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fallback connection idle timeout",
                ))),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.reset_timer();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => match self.sleep.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fallback connection idle timeout",
                ))),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "te"
    )
}

#[derive(Clone, Debug)]
struct FallbackTarget {
    connect_addr: String,
    server_name: String,
    authority: String,
    tls: bool,
    rewrite_host: bool,
}

impl FallbackTarget {
    fn parse(raw: &str) -> Option<Self> {
        let (tls, rest) = if let Some(rest) = raw.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = raw.strip_prefix("http://") {
            (false, rest)
        } else {
            let (host, port) = raw.rsplit_once(':')?;
            if host.is_empty() || !port.parse::<u16>().is_ok_and(|p| p != 0) {
                return None;
            }
            let server_name = host.trim_start_matches('[').trim_end_matches(']').to_owned();
            return Some(Self {
                connect_addr: raw.to_owned(),
                server_name,
                authority: raw.to_owned(),
                tls: false,
                rewrite_host: false,
            });
        };

        let auth = rest.strip_suffix('/').unwrap_or(rest);
        if auth.is_empty()
            || auth.contains(['/', '?', '#', '@'])
            || auth.chars().any(char::is_whitespace)
        {
            return None;
        }
        let default_port = if tls { 443 } else { 80 };
        let (server_name, connect_addr) = if let Some(after) = auth.strip_prefix('[') {
            let (host, suffix) = after.split_once(']')?;
            if host.is_empty() {
                return None;
            }
            let port = if suffix.is_empty() {
                default_port
            } else {
                suffix
                    .strip_prefix(':')?
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)?
            };
            (host.to_owned(), format!("[{host}]:{port}"))
        } else if let Some((host, port_str)) = auth.rsplit_once(':') {
            let port = port_str.parse::<u16>().ok().filter(|p| *p != 0)?;
            if host.is_empty() {
                return None;
            }
            (host.to_owned(), format!("{host}:{port}"))
        } else {
            (auth.to_owned(), format!("{auth}:{default_port}"))
        };

        Some(Self {
            connect_addr,
            server_name,
            authority: auth.to_owned(),
            tls,
            rewrite_host: true,
        })
    }
}

fn tls_connector() -> Result<&'static TlsConnector, StatusCode> {
    static CONNECTOR: OnceLock<Option<TlsConnector>> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            tls::client_config(&[b"http/1.1".to_vec()], false, false)
                .ok()
                .map(|cfg| TlsConnector::from(Arc::new(cfg)))
        })
        .as_ref()
        .ok_or(StatusCode::BAD_GATEWAY)
}

struct DriverGuard(tokio::task::JoinHandle<()>);
impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Binds the response body to the upstream connection driver's lifetime so chunked responses are not aborted early.
struct BodyWithGuard {
    inner: hyper::body::Incoming,
    _driver: DriverGuard,
    _request: Option<FallbackGuard>,
}

impl Body for BodyWithGuard {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

struct EmptyBody;
impl Body for EmptyBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

struct H2RecvBody {
    recv: h2::RecvStream,
    data_done: bool,
}

impl Body for H2RecvBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        while !self.data_done {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        let _ = self.recv.flow_control().release_capacity(chunk.len());
                    }
                    return Poll::Ready(Some(Ok(http_body::Frame::data(chunk))));
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(io::Error::other(err)))),
                Poll::Ready(None) => self.data_done = true,
            }
        }
        match self.recv.poll_trailers(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(t))) => Poll::Ready(Some(Ok(http_body::Frame::trailers(t)))),
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(io::Error::other(err)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.recv.is_end_stream()
    }
}

struct H3RecvBody<R> {
    recv: h3::server::RequestStream<R, Bytes>,
    data_done: bool,
    empty: bool,
}

impl<R> H3RecvBody<R> {
    fn new(parts: &http::request::Parts, recv: h3::server::RequestStream<R, Bytes>) -> Self {
        let zero_len = parts
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            == Some(0);
        let empty = zero_len
            || (!parts.headers.contains_key(http::header::CONTENT_LENGTH)
                && !parts.headers.contains_key(http::header::TRANSFER_ENCODING)
                && matches!(
                    parts.method,
                    Method::GET | Method::HEAD | Method::DELETE | Method::OPTIONS
                ));
        Self {
            recv,
            data_done: false,
            empty,
        }
    }
}

impl<R: h3::quic::RecvStream + Unpin> Body for H3RecvBody<R> {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        while !self.data_done {
            match self.recv.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(mut chunk))) => {
                    let mut out = Vec::with_capacity(chunk.remaining());
                    while chunk.has_remaining() {
                        let s = chunk.chunk();
                        out.extend_from_slice(s);
                        let n = s.len();
                        chunk.advance(n);
                    }
                    return Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from(out)))));
                }
                Poll::Ready(Ok(None)) => self.data_done = true,
                Poll::Ready(Err(err)) => return Poll::Ready(Some(Err(io::Error::other(err)))),
            }
        }
        match self.recv.poll_recv_trailers(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(t))) => Poll::Ready(Some(Ok(http_body::Frame::trailers(t)))),
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(io::Error::other(err)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.empty
    }
}

fn copy_filtered_headers(from: &HeaderMap, to: &mut HeaderMap, strip_host: bool) {
    for (name, value) in from {
        if is_hop_by_hop(name) || (strip_host && name == http::header::HOST) {
            continue;
        }
        to.append(name.clone(), value.clone());
    }
}

async fn send_http1<IO, B>(
    io: IO,
    req: Request<B>,
) -> Result<(Response<hyper::body::Incoming>, DriverGuard), StatusCode>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let Ok(Ok((mut sender, conn))) =
        tokio::time::timeout(crate::TIMEOUT, hyper::client::conn::http1::handshake(io)).await
    else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    let driver = DriverGuard(tokio::spawn(async move {
        let _ = conn.await;
    }));
    let Ok(Ok(res)) = tokio::time::timeout(crate::TIMEOUT, sender.send_request(req)).await else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    Ok((res, driver))
}

async fn forward_to_http1<B>(
    parts: http::request::Parts,
    body: B,
    address: &str,
) -> Result<(Response<hyper::body::Incoming>, DriverGuard), StatusCode>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let target = FallbackTarget::parse(address).ok_or(StatusCode::BAD_GATEWAY)?;
    let Ok(Ok(upstream)) =
        tokio::time::timeout(crate::TIMEOUT, TcpStream::connect(&target.connect_addr)).await
    else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    let _ = outbound::configure_tcp(&upstream);

    let path = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let uri = path
        .parse::<http::Uri>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut upstream_req = Request::new(body);
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = uri;
    *upstream_req.version_mut() = Version::HTTP_11;
    copy_filtered_headers(
        &parts.headers,
        upstream_req.headers_mut(),
        target.rewrite_host,
    );
    if target.rewrite_host {
        if let Ok(host) = HeaderValue::from_str(&target.authority) {
            upstream_req.headers_mut().insert(http::header::HOST, host);
        }
    } else if !upstream_req.headers().contains_key(http::header::HOST)
        && let Some(authority) = parts.uri.authority()
        && let Ok(host) = HeaderValue::from_str(authority.as_str())
    {
        upstream_req.headers_mut().insert(http::header::HOST, host);
    }

    if target.tls {
        let server_name =
            tls::server_name(&target.server_name).map_err(|_| StatusCode::BAD_GATEWAY)?;
        let Ok(Ok(tls_stream)) = tokio::time::timeout(
            crate::TIMEOUT,
            tls_connector()?.connect(server_name, upstream),
        )
        .await
        else {
            return Err(StatusCode::BAD_GATEWAY);
        };
        send_http1(TokioIo::new(tls_stream), upstream_req).await
    } else {
        send_http1(TokioIo::new(upstream), upstream_req).await
    }
}

fn attach_alt_svc(headers: &mut HeaderMap, alt_svc: Option<&str>) {
    if let Some(val) = alt_svc
        && !headers.contains_key(http::header::ALT_SVC)
        && let Ok(hv) = HeaderValue::from_str(val)
    {
        headers.insert(http::header::ALT_SVC, hv);
    }
}

pub async fn serve_tcp<S>(client: S, fallback: Option<&str>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_tcp_with_stats(client, fallback, None).await;
}

pub(crate) async fn serve_tcp_with_stats<S>(
    client: S,
    fallback: Option<&str>,
    admission: Option<&Arc<ConnectionAdmission>>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_tcp_with_timeouts(client, fallback, admission, crate::TIMEOUT, IDLE).await;
}

async fn serve_tcp_with_timeouts<S>(
    client: S,
    fallback: Option<&str>,
    admission: Option<&Arc<ConnectionAdmission>>,
    header_timeout: Duration,
    idle_timeout: Duration,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut client = IdleTimeoutStream::new(client, idle_timeout);
    if let Some(address) = fallback
        && let Some(target) = FallbackTarget::parse(address)
    {
        if !target.tls && !target.rewrite_host {
            let _connection = admission.map(ConnectionAdmission::fallback_tcp);
            if let Ok(Ok(mut upstream)) =
                tokio::time::timeout(crate::TIMEOUT, TcpStream::connect(&target.connect_addr)).await
            {
                let _ = outbound::configure_tcp(&upstream);
                let _ = outbound::relay::copy_bidirectional(&mut client, &mut upstream).await;
            }
            return;
        }
        // http:// or https:// URL fallback: reverse-proxy each request via hyper HTTP/1.1 server.
        let addr_owned = address.to_owned();
        let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
            let addr = addr_owned.clone();
            let request = admission.map(ConnectionAdmission::fallback);
            async move {
                let (parts, body) = req.into_parts();
                match forward_to_http1(parts, body, &addr).await {
                    Ok((res, driver)) => {
                        let (res_parts, res_body) = res.into_parts();
                        let mut out = Response::new(BodyWithGuard {
                            inner: res_body,
                            _driver: driver,
                            _request: request,
                        });
                        *out.status_mut() = res_parts.status;
                        for (k, v) in &res_parts.headers {
                            if !is_hop_by_hop(k) {
                                out.headers_mut().append(k.clone(), v.clone());
                            }
                        }
                        Ok::<_, io::Error>(out)
                    }
                    Err(status) => Err(io::Error::other(format!("fallback failed: {status}"))),
                }
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(header_timeout)
            .serve_connection(TokioIo::new(client), service)
            .await;
        return;
    }
    // When no backend is configured, serve the unified HTTP/1.1 404 response (`Connection: close`, no `Alt-Svc`).
    let service = hyper::service::service_fn(move |_req: Request<hyper::body::Incoming>| {
        let _request = admission.map(ConnectionAdmission::fallback);
        async move {
            Ok::<_, io::Error>(default_http_response(
                StatusCode::NOT_FOUND,
                Version::HTTP_11,
                true,
                EmptyBody,
            ))
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .keep_alive(false)
        .serve_connection(TokioIo::new(client), service)
        .await;
}

/// Reverse-proxies a Stage 1 unrecognized HTTP/2 request unmodified to the fallback backend,
/// or returns the unified `404 Not Found` response (without `Alt-Svc`) when `fallback` is `None`.
pub async fn serve_h2(
    request: Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    fallback: Option<String>,
    alt_svc: Option<String>,
) {
    let Some(address) = fallback else {
        let res = default_http_response(StatusCode::NOT_FOUND, Version::HTTP_2, false, ());
        let _ = response.send_response(res, true);
        return;
    };

    let (parts, recv) = request.into_parts();
    let forwarded = forward_to_http1(
        parts,
        H2RecvBody {
            recv,
            data_done: false,
        },
        &address,
    )
    .await;

    let (upstream_res, _driver) = match forwarded {
        Ok(r) => r,
        Err(status) => {
            let res = default_http_response(status, Version::HTTP_2, false, ());
            let _ = response.send_response(res, true);
            return;
        }
    };

    let (res_parts, mut body) = upstream_res.into_parts();
    let empty = body.is_end_stream();
    let mut h2_res = Response::new(());
    *h2_res.status_mut() = res_parts.status;
    *h2_res.version_mut() = Version::HTTP_2;
    copy_filtered_headers(&res_parts.headers, h2_res.headers_mut(), false);
    attach_alt_svc(h2_res.headers_mut(), alt_svc.as_deref());

    let Ok(mut send) = response.send_response(h2_res, empty) else {
        return;
    };
    if empty {
        return;
    }

    loop {
        match poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(mut data) => {
                    while !data.is_empty() {
                        let wanted = data.len().min(16 * 1024);
                        send.reserve_capacity(wanted);
                        let Some(Ok(avail)) = poll_fn(|cx| send.poll_capacity(cx)).await else {
                            return;
                        };
                        if avail == 0 {
                            continue;
                        }
                        let n = data.len().min(avail);
                        if send.send_data(data.split_to(n), false).is_err() {
                            return;
                        }
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let _ = send.send_trailers(trailers);
                        return;
                    }
                }
            },
            None => {
                let _ = send.send_data(Bytes::new(), true);
                return;
            }
            Some(Err(_)) => {
                send.send_reset(h2::Reason::INTERNAL_ERROR);
                return;
            }
        }
    }
}

/// Reverse-proxies a Stage 1 unrecognized HTTP/3 request unmodified to the fallback backend,
/// or returns the unified `404 Not Found` response when `fallback` is `None`.
pub async fn serve_h3<S>(
    request: Request<()>,
    stream: h3::server::RequestStream<S, Bytes>,
    fallback: Option<String>,
) where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin,
    S::SendStream: Send,
{
    let (mut send, mut recv) = stream.split();
    let Some(address) = fallback else {
        let res = default_http_response(StatusCode::NOT_FOUND, Version::HTTP_3, false, ());
        if send.send_response(res).await.is_ok() {
            let _ = send.finish().await;
        }
        recv.stop_sending(h3::error::Code::H3_NO_ERROR);
        return;
    };

    let (parts, _) = request.into_parts();
    let body = H3RecvBody::new(&parts, recv);
    let forwarded = forward_to_http1(parts, body, &address).await;

    let (upstream_res, _driver) = match forwarded {
        Ok(r) => r,
        Err(status) => {
            let res = default_http_response(status, Version::HTTP_3, false, ());
            if send.send_response(res).await.is_ok() {
                let _ = send.finish().await;
            }
            return;
        }
    };

    let (res_parts, mut body) = upstream_res.into_parts();
    let empty = body.is_end_stream();
    let mut h3_res = Response::new(());
    *h3_res.status_mut() = res_parts.status;
    *h3_res.version_mut() = Version::HTTP_3;
    copy_filtered_headers(&res_parts.headers, h3_res.headers_mut(), false);
    if send.send_response(h3_res).await.is_err() {
        return;
    }
    if empty {
        let _ = send.finish().await;
        return;
    }

    let mut trailers_sent = false;
    loop {
        match poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    if !data.is_empty() && send.send_data(data).await.is_err() {
                        return;
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let _ = send.send_trailers(trailers).await;
                        trailers_sent = true;
                        break;
                    }
                }
            },
            None => break,
            Some(Err(_)) => {
                send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }
    if !trailers_sent {
        let _ = send.finish().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http1_url_fallback_counts_each_request_on_a_keep_alive_connection() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = format!("http://{}", backend.local_addr().unwrap());
        let backend_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = backend.accept().await.unwrap();
                let service = hyper::service::service_fn(|_| async {
                    Ok::<_, io::Error>(Response::new(EmptyBody))
                });
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .unwrap();
            }
        });
        let admission = Arc::new(ConnectionAdmission::new(crate::server::DEFAULT_MAX_CONNECTIONS, false));
        let (client, server) = tokio::io::duplex(4096);
        let proxy = tokio::spawn({
            let admission = admission.clone();
            async move { serve_tcp_with_stats(server, Some(&target), Some(&admission)).await }
        });
        let (mut send, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        tokio::time::timeout(Duration::from_secs(5), async {
            for count in 1..=2 {
                let res = send
                    .send_request(Request::new(EmptyBody))
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                assert!(res.body().is_end_stream());
                let stats = admission.fallback_snapshot();
                assert_eq!(stats.total_fallback_requests, count);
                assert_eq!(stats.active_fallback_requests, 0);
                assert_eq!(stats.total_fallback_tcp_connections, 0);
            }
            drop(send);
            backend_task.await.unwrap();
            driver.await.unwrap().unwrap();
            proxy.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fallback_enforces_header_and_idle_timeouts_without_leaking_permits() {
        use tokio::io::AsyncWriteExt as _;

        // 1. Slowloris HTTP/1.1 header stall times out promptly under header_read_timeout.
        let (mut slow_client, slow_server) = tokio::io::duplex(4096);
        let slow_task = tokio::spawn(async move {
            serve_tcp_with_timeouts(
                slow_server,
                None,
                None,
                Duration::from_millis(50),
                Duration::from_millis(200),
            )
            .await;
        });
        slow_client.write_all(b"GET / HTTP/1.1\r\nHost: ").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), slow_task)
            .await
            .expect("slowloris header stall must time out")
            .unwrap();

        // 2. Raw TCP fallback closes after idle_timeout and releases fallback_tcp permit.
        let raw_backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw_target = raw_backend.local_addr().unwrap().to_string();
        let _hold_upstream = tokio::spawn(async move {
            let (_sock, _) = raw_backend.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let admission = Arc::new(ConnectionAdmission::new(
            std::num::NonZeroUsize::new(16).unwrap(),
            false,
        ));
        let (_idle_client, idle_server) = tokio::io::duplex(4096);
        let raw_task = tokio::spawn({
            let admission = admission.clone();
            async move {
                serve_tcp_with_timeouts(
                    idle_server,
                    Some(&raw_target),
                    Some(&admission),
                    Duration::from_millis(50),
                    Duration::from_millis(60),
                )
                .await;
            }
        });
        tokio::time::timeout(Duration::from_secs(2), raw_task)
            .await
            .expect("idle raw TCP fallback must time out")
            .unwrap();
        assert_eq!(admission.fallback_snapshot().active_fallback_tcp_connections, 0);
    }
}
