//! HTTP/1.1, HTTP/2, and HTTP/3 upstream forwarding and fallback helpers.
use bytes::{Buf, Bytes, BytesMut};
use futures_util::future::poll_fn;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body::Body;
use hyper_util::rt::TokioIo;
use std::{
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(60);

/// Buffered stream wrapper that yields pre-read prefix bytes before reading from `inner`.
pub(crate) struct PrefixedStream<S> {
    pub prefix: BytesMut,
    pub inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = buf.remaining().min(self.prefix.len());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Read an HTTP/1.x request head terminated by `\r\n\r\n`, returning `(head, leftover)`.
pub async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Vec<u8>, BytesMut)> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_len = pos + 4;
            let head = buf.split_to(head_len).to_vec();
            return Ok((head, buf));
        }
        if buf.len() >= crate::MAX_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request header too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed connection while reading HTTP request header",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "transfer-encoding"
            | "upgrade"
            | "te"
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
            let server_name = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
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

pub(crate) struct DriverGuard(tokio::task::JoinHandle<()>);
impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct BodyWithGuard {
    inner: hyper::body::Incoming,
    _driver: DriverGuard,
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

pub(crate) struct H2RecvBody {
    recv: h2::RecvStream,
    data_done: bool,
}

impl H2RecvBody {
    pub(crate) fn new(recv: h2::RecvStream) -> Self {
        Self {
            recv,
            data_done: false,
        }
    }
}

impl Body for H2RecvBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if !self.data_done {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        let _ = self.recv.flow_control().release_capacity(chunk.len());
                    }
                    return Poll::Ready(Some(Ok(http_body::Frame::data(chunk))));
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Some(Err(io::Error::other(err))));
                }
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

pub(crate) struct H3RecvBody<R> {
    recv: h3::server::RequestStream<R, Bytes>,
    data_done: bool,
    empty: bool,
}

impl<R> H3RecvBody<R> {
    pub(crate) fn new(
        parts: &http::request::Parts,
        recv: h3::server::RequestStream<R, Bytes>,
    ) -> Self {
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
        if !self.data_done {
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

pub(crate) async fn send_http1<IO, B>(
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
        tokio::time::timeout(TIMEOUT, hyper::client::conn::http1::handshake(io)).await
    else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    let driver = DriverGuard(tokio::spawn(async move {
        let _ = conn.await;
    }));
    let Ok(Ok(res)) = tokio::time::timeout(TIMEOUT, sender.send_request(req)).await else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    Ok((res, driver))
}

pub(crate) fn http1_request<B>(
    parts: http::request::Parts,
    body: B,
    rewrite_host: Option<&str>,
) -> Result<Request<B>, StatusCode> {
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
        rewrite_host.is_some(),
    );
    if let Some(authority) = rewrite_host {
        if let Ok(host) = HeaderValue::from_str(authority) {
            upstream_req.headers_mut().insert(http::header::HOST, host);
        }
    } else if !upstream_req.headers().contains_key(http::header::HOST)
        && let Some(authority) = parts.uri.authority()
        && let Ok(host) = HeaderValue::from_str(authority.as_str())
    {
        upstream_req.headers_mut().insert(http::header::HOST, host);
    }
    Ok(upstream_req)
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
        tokio::time::timeout(TIMEOUT, TcpStream::connect(&target.connect_addr)).await
    else {
        return Err(StatusCode::BAD_GATEWAY);
    };
    let _ = outbound::configure_tcp(&upstream);
    let upstream_req = http1_request(
        parts,
        body,
        target.rewrite_host.then_some(target.authority.as_str()),
    )?;
    if target.tls {
        let server_name =
            tls::server_name(&target.server_name).map_err(|_| StatusCode::BAD_GATEWAY)?;
        let Ok(Ok(tls_stream)) =
            tokio::time::timeout(TIMEOUT, tls_connector()?.connect(server_name, upstream)).await
        else {
            return Err(StatusCode::BAD_GATEWAY);
        };
        send_http1(TokioIo::new(tls_stream), upstream_req).await
    } else {
        send_http1(TokioIo::new(upstream), upstream_req).await
    }
}

/// Forward HTTP/1 requests to the fallback with proxy credentials removed from each request.
pub async fn serve_http1_fallback<S>(
    stream: S,
    head: &[u8],
    leftover: BytesMut,
    fallback: Option<&str>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut prefix = BytesMut::with_capacity(head.len() + leftover.len());
    prefix.extend_from_slice(head);
    prefix.extend_from_slice(&leftover);
    let mut client = PrefixedStream {
        prefix,
        inner: stream,
    };
    if let Some(address) = fallback
        && FallbackTarget::parse(address).is_some()
    {
        let addr_owned = address.to_owned();
        let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
            let addr = addr_owned.clone();
            async move {
                let (parts, body) = req.into_parts();
                match forward_to_http1(parts, body, &addr).await {
                    Ok((res, driver)) => {
                        let (res_parts, res_body) = res.into_parts();
                        let mut out = Response::new(BodyWithGuard {
                            inner: res_body,
                            _driver: driver,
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
            .serve_connection(TokioIo::new(client), service)
            .await;
        return;
    }
    let mut sink = [0u8; 4096];
    while let Ok(Ok(n)) = tokio::time::timeout(IDLE, client.read(&mut sink)).await
        && n > 0
    {}
}

pub(crate) async fn serve_h2(
    request: Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    fallback: Option<String>,
) {
    let Some(address) = fallback else {
        let res = Response::builder()
            .status(StatusCode::NOT_FOUND)
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        let _ = response.send_response(res, true);
        return;
    };
    let (parts, recv) = request.into_parts();
    let forwarded = forward_to_http1(parts, H2RecvBody::new(recv), &address).await;
    relay_h2(response, forwarded).await;
}

pub(crate) async fn relay_h2(
    mut response: h2::server::SendResponse<Bytes>,
    forwarded: Result<(Response<hyper::body::Incoming>, DriverGuard), StatusCode>,
) {
    let (upstream_res, _driver) = match forwarded {
        Ok(r) => r,
        Err(status) => {
            let res = Response::builder()
                .status(status)
                .version(Version::HTTP_2)
                .body(())
                .unwrap();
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

pub(crate) async fn serve_h3<S>(
    request: Request<()>,
    stream: h3::server::RequestStream<S, Bytes>,
    fallback: Option<String>,
) where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin,
    S::SendStream: Send,
{
    let (mut send, recv) = stream.split();
    let Some(address) = fallback else {
        let res = Response::builder()
            .status(StatusCode::NOT_FOUND)
            .version(Version::HTTP_3)
            .body(())
            .unwrap();
        if send.send_response(res).await.is_ok() {
            let _ = send.finish().await;
        }
        return;
    };
    let (parts, _) = request.into_parts();
    let body = H3RecvBody::new(&parts, recv);
    let forwarded = forward_to_http1(parts, body, &address).await;
    relay_h3(send, forwarded).await;
}

pub(crate) async fn relay_h3<S>(
    mut send: h3::server::RequestStream<S, Bytes>,
    forwarded: Result<(Response<hyper::body::Incoming>, DriverGuard), StatusCode>,
) where
    S: h3::quic::SendStream<Bytes>,
{
    let (upstream_res, _driver) = match forwarded {
        Ok(r) => r,
        Err(status) => {
            let res = Response::builder()
                .status(status)
                .version(Version::HTTP_3)
                .body(())
                .unwrap();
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
