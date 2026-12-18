//! V2Ray gRPC Tun: HTTP/2 bidirectional stream + gRPC message header + protobuf Hunk.
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use outbound::{BoxStream, Error, Exit};
use prost::Message;
use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex as StdMutex},
    task::{Context, Poll, Waker, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::{Mutex, Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
    time::Instant,
};

const MAX_MESSAGE: usize = 4 * 1024 * 1024;
const CHUNK: usize = 16 * 1024;
#[derive(Message)]
struct Hunk {
    #[prost(bytes = "bytes", tag = "1")]
    data: Bytes,
}
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
fn broken(error: h2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, error)
}
fn protocol(error: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("gRPC transport failed: {error}"))
}
fn content_type(headers: &http::HeaderMap) -> bool {
    headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "application/grpc" || v.starts_with("application/grpc+"))
}
fn status(headers: &http::HeaderMap) -> io::Result<()> {
    if let Some(code) = headers.get("grpc-status")
        && code != "0"
    {
        return Err(invalid(format!(
            "unexpected gRPC status: {}",
            code.to_str().unwrap_or("invalid")
        )));
    }
    Ok(())
}

struct Session {
    sender: h2::client::SendRequest<Bytes>,
    task: JoinHandle<()>,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[derive(Default)]
pub(crate) struct Pool(Mutex<HashMap<Exit, Arc<Session>>>);
impl Pool {
    pub async fn connect(
        &self,
        client: &crate::Client,
        exit: Exit,
        service: &str,
    ) -> Result<BoxStream, Error> {
        for _ in 0..2 {
            let session = {
                let mut sessions = self.0.lock().await;
                sessions.retain(|_, session| !session.task.is_finished());
                if let Some(session) = sessions.get(&exit) {
                    session.clone()
                } else {
                    let stream = client.open_network(exit).await?;
                    let (sender, connection) =
                        h2::client::handshake(stream).await.map_err(protocol)?;
                    let task = tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    let session = Arc::new(Session { sender, task });
                    // Active streams hold their own session references; bound the number of cached client exits.
                    if sessions.len() >= 16
                        && let Some(key) = sessions.keys().next().copied()
                    {
                        sessions.remove(&key);
                    }
                    sessions.insert(exit, session.clone());
                    session
                }
            };
            let host = if client.server_name.contains(':') {
                format!("[{}]", client.server_name)
            } else {
                client.server_name.clone()
            };
            let scheme = if client.connector.is_some() {
                "https"
            } else {
                "http"
            };
            let request = http::Request::builder()
                .method("POST")
                .uri(format!(
                    "{scheme}://{host}:{}/{service}/Tun",
                    client.server.port
                ))
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .body(())
                .map_err(protocol)?;
            let mut sender = match session.sender.clone().ready().await {
                Ok(sender) => sender,
                Err(_) => {
                    self.remove(exit, &session).await;
                    continue;
                }
            };
            match sender.send_request(request, false) {
                Ok((response, send)) => {
                    // Defer waiting for response headers: standard gRPC servers may read the first request message before replying.
                    return Ok(Box::new(Stream::new(
                        send,
                        Incoming::Response(response),
                        false,
                        Some(session),
                    )));
                }
                Err(_) => self.remove(exit, &session).await,
            }
        }
        Err(protocol("HTTP/2 session closed"))
    }
    async fn remove(&self, exit: Exit, session: &Arc<Session>) {
        let mut sessions = self.0.lock().await;
        if sessions
            .get(&exit)
            .is_some_and(|cached| Arc::ptr_eq(cached, session))
        {
            sessions.remove(&exit);
        }
    }
}

enum Incoming {
    Response(h2::client::ResponseFuture),
    Body(RecvStream),
}
async fn receive(
    incoming: Incoming,
    output: &mut tokio::io::WriteHalf<DuplexStream>,
) -> io::Result<()> {
    let (mut body, response) = match incoming {
        Incoming::Body(body) => (body, false),
        Incoming::Response(response) => {
            let response = response.await.map_err(broken)?;
            if response.status() != http::StatusCode::OK || !content_type(response.headers()) {
                return Err(invalid("invalid gRPC response status or content type"));
            }
            status(response.headers())?;
            (response.into_body(), true)
        }
    };
    let mut pending = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(broken)?;
        pending.extend_from_slice(&chunk);
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(broken)?;
        loop {
            if pending.len() < 5 {
                break;
            }
            if pending[0] != 0 {
                return Err(invalid("gRPC message compression is not supported"));
            }
            let length = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as usize;
            if length > MAX_MESSAGE {
                return Err(invalid("gRPC message too large"));
            }
            if pending.len() < 5 + length {
                break;
            }
            pending.advance(5);
            let message = Hunk::decode(pending.split_to(length).freeze())
                .map_err(|error| invalid(error.to_string()))?;
            output.write_all(&message.data).await?;
        }
    }
    if !pending.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "incomplete gRPC message",
        ));
    }
    if response {
        // Some lightweight proxy implementations omit trailers; when present, validate gRPC status.
        if let Some(trailers) = body.trailers().await.map_err(broken)? {
            status(&trailers)?;
        }
    }
    output.shutdown().await
}
async fn transmit(
    mut send: SendStream<Bytes>,
    mut input: tokio::io::ReadHalf<DuplexStream>,
    server: bool,
    progress: &Failure,
) -> io::Result<()> {
    let mut data = vec![0; CHUNK];
    loop {
        let count = tokio::select! {
            read = input.read(&mut data) => read?,
            reset = poll_fn(|cx| send.poll_reset(cx)) => {
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, format!("gRPC stream reset: {:?}", reset.map_err(broken)?)));
            }
        };
        if count == 0 {
            break;
        }
        let message = Hunk {
            data: Bytes::copy_from_slice(&data[..count]),
        }
        .encode_to_vec();
        let mut frame = BytesMut::with_capacity(5 + message.len());
        frame.extend_from_slice(&[0]);
        frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
        frame.extend_from_slice(&message);
        let mut frame = frame.freeze();
        while !frame.is_empty() {
            send.reserve_capacity(frame.len());
            let capacity = poll_fn(|cx| send.poll_capacity(cx))
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "gRPC stream closed"))?
                .map_err(broken)?;
            let count = capacity.min(frame.len());
            if count == 0 {
                continue;
            }
            send.send_data(frame.split_to(count), false)
                .map_err(broken)?;
        }
        let mut state = progress.lock().unwrap();
        state.sent += count as u64;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }
    if server {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        send.send_trailers(trailers).map_err(broken)?;
    } else {
        send.send_data(Bytes::new(), true).map_err(broken)?;
    }
    Ok(())
}

#[derive(Default)]
struct Progress {
    read_failure: Option<(io::ErrorKind, String)>,
    write_failure: Option<(io::ErrorKind, String)>,
    sent: u64,
    waker: Option<Waker>,
}
type Failure = Arc<StdMutex<Progress>>;
fn record_failure(progress: &Failure, error: &io::Error, reading: bool) {
    let mut state = progress.lock().unwrap();
    let failure = if reading {
        &mut state.read_failure
    } else {
        &mut state.write_failure
    };
    failure.get_or_insert_with(|| (error.kind(), error.to_string()));
    if let Some(waker) = state.waker.take() {
        waker.wake();
    }
}
struct Stream {
    pipe: DuplexStream,
    read: JoinHandle<()>,
    write: JoinHandle<io::Result<()>>,
    failure: Failure,
    _session: Option<Arc<Session>>,
    written: u64,
    shutdown_done: bool,
}
impl Stream {
    fn new(
        send: SendStream<Bytes>,
        incoming: Incoming,
        server: bool,
        session: Option<Arc<Session>>,
    ) -> Self {
        let (pipe, remote) = tokio::io::duplex(64 * 1024);
        let (input, mut output) = tokio::io::split(remote);
        let failure: Failure = Arc::new(StdMutex::new(Progress::default()));
        let read_failure = failure.clone();
        let read = tokio::spawn(async move {
            if let Err(error) = receive(incoming, &mut output).await {
                record_failure(&read_failure, &error, true);
            }
            let _ = output.shutdown().await;
        });
        let write_failure = failure.clone();
        let write = tokio::spawn(async move {
            let result = transmit(send, input, server, &write_failure).await;
            if let Err(error) = &result {
                record_failure(&write_failure, error, false);
            }
            result
        });
        Self {
            pipe,
            read,
            write,
            failure,
            _session: session,
            written: 0,
            shutdown_done: false,
        }
    }
    fn read_failure(&self) -> Option<io::Error> {
        let state = self.failure.lock().unwrap();
        state
            .read_failure
            .as_ref()
            .map(|(kind, message)| io::Error::new(*kind, message.clone()))
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.read.abort();
        self.write.abort();
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = ready!(Pin::new(&mut self.pipe).poll_read(cx, buf));
        if buf.filled().len() == before
            && let Some(error) = self.read_failure()
        {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(result)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        {
            let mut state = self.failure.lock().unwrap();
            if let Some((kind, message)) =
                state.read_failure.as_ref().or(state.write_failure.as_ref())
            {
                return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
            }
            state.waker = Some(cx.waker().clone());
        }
        let count = ready!(Pin::new(&mut self.pipe).poll_write(cx, buf))?;
        self.written += count as u64;
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.failure.lock().unwrap();
        if let Some((kind, message)) = state.read_failure.as_ref().or(state.write_failure.as_ref())
        {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if state.sent >= self.written {
            return Poll::Ready(Ok(()));
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut self.pipe).poll_shutdown(cx))?;
        let result = ready!(Pin::new(&mut self.write).poll(cx)).map_err(io::Error::other)?;
        self.shutdown_done = true;
        Poll::Ready(result)
    }
}

pub(crate) async fn accept_request(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    service: &str,
) -> io::Result<Option<BoxStream>> {
    let path = format!("/{service}/Tun");
    if request.method() != http::Method::POST
        || request.uri().path() != path
        || !content_type(request.headers())
    {
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .header("grpc-status", "12")
            .body(())
            .unwrap();
        let _ = respond.send_response(response, true);
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            let mut body = request.into_body();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(broken)?;
                body.flow_control()
                    .release_capacity(chunk.len())
                    .map_err(broken)?;
            }
            Ok::<_, io::Error>(())
        })
        .await;
        return Ok(None);
    }
    let response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let send = respond.send_response(response, false).map_err(broken)?;
    Ok(Some(Box::new(Stream::new(
        send,
        Incoming::Body(request.into_body()),
        true,
        None,
    ))))
}

pub(crate) async fn serve(
    stream: BoxStream,
    service: String,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    server_name: Option<String>,
    ech_accepted: bool,
    accepted: mpsc::Sender<crate::server::Accepted>,
    slots: Arc<Semaphore>,
) -> io::Result<()> {
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(128);
    let mut connection = tokio::time::timeout(
        Duration::from_secs(10),
        builder.handshake::<_, Bytes>(stream),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
    .map_err(broken)?;
    let path = format!("/{service}/Tun");
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = accepted.closed() => return Ok(()),
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            next = connection.accept(), if tasks.len() < 128 => {
                let Some(next) = next else { return Ok(()) };
                let (request, mut respond) = next.map_err(broken)?;
                if request.method() != http::Method::POST || request.uri().path() != path || !content_type(request.headers()) {
                    let response = http::Response::builder().status(200).header("content-type", "application/grpc").header("grpc-status", "12").body(()).unwrap();
                    let _ = respond.send_response(response, true);
                    tasks.spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(10), async {
                            let mut body = request.into_body();
                            while let Some(chunk) = body.data().await {
                                let chunk = chunk.map_err(broken)?;
                                body.flow_control().release_capacity(chunk.len()).map_err(broken)?;
                            }
                            Ok::<_, io::Error>(())
                        }).await;
                    });
                    continue;
                }
                let deadline = Instant::now() + Duration::from_secs(10);
                let (accepted, slots, server_name) = (accepted.clone(), slots.clone(), server_name.clone());
                tasks.spawn(async move {
                    let _ = tokio::time::timeout_at(deadline, async {
                        let permit = slots.acquire_owned().await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                        let response = http::Response::builder().status(200).header("content-type", "application/grpc").body(()).unwrap();
                        let send = respond.send_response(response, false).map_err(broken)?;
                        let stream = Box::new(Stream::new(send, Incoming::Body(request.into_body()), true, None));
                        accepted.send(crate::server::Accepted { stream, peer, local, deadline, vision: None, server_name, ech_accepted, _handshake_permit: permit }).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                        Ok::<_, io::Error>(())
                    }).await;
                });
            }
        }
    }
}
