use super::{Authentication, Client, connect_request, protocol, response_auth, response_error};
use crate::server::udp::{DgramRoutes, H3DgramContext, spawn_dgram_reader};
use bytes::{Buf, Bytes};
use h3::{ConnectionState as _, error::Code, ext::Protocol};
use http::{HeaderMap, HeaderValue, StatusCode};
use outbound::{BoxStream, Error, Exit};
use std::{
    borrow::Cow,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::{Mutex, oneshot},
    task::{JoinHandle, JoinSet},
};

type RequestStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

pub(super) struct Session {
    _endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    requests: Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
    driver: JoinHandle<()>,
    closing: Arc<AtomicBool>,
    routes: DgramRoutes,
    connect_udp: bool,
    datagrams: bool,
}

impl Session {
    pub(super) async fn connect(
        client: &Client,
        exit: Exit,
        quic: &transport::quic::Client,
    ) -> Result<Self, Error> {
        let (_address, endpoint, connection) = quic
            .connect(
                &client.server,
                &client.server_name,
                client.dialer.as_deref(),
                super::CONNECT_TIMEOUT,
                exit,
            )
            .await
            .map_err(|error| match error.kind() {
                io::ErrorKind::Unsupported => Error::Unsupported,
                io::ErrorKind::InvalidData => protocol(error),
                _ => Error::Connect(error),
            })?;
        let datagrams = connection.max_datagram_size().is_some();
        let (mut driver, requests) = h3::client::builder()
            .max_field_section_size(crate::MAX_HEADER as u64)
            .enable_datagram(datagrams)
            .build(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(protocol)?;
        let routes = DgramRoutes::default();
        let read_routes = routes.clone();
        let read_connection = connection.clone();
        let closing = Arc::new(AtomicBool::new(false));
        let mark_closing = closing.clone();
        let (settings_tx, settings_rx) = oneshot::channel();
        let driver = tokio::spawn(async move {
            let mut datagram_tasks = JoinSet::new();
            spawn_dgram_reader(&mut datagram_tasks, read_connection, read_routes);
            let mut settings_tx = Some(settings_tx);
            let _ = poll_fn(|cx| {
                let state = driver.poll_close(cx);
                if driver.is_closing() {
                    mark_closing.store(true, Ordering::Relaxed);
                }
                if let Cow::Borrowed(settings) = driver.settings()
                    && let Some(sender) = settings_tx.take()
                {
                    let _ = sender.send((
                        settings.enable_extended_connect(),
                        settings.enable_datagram(),
                    ));
                }
                state
            })
            .await;
        });
        let mut session = Self {
            _endpoint: endpoint,
            connection,
            requests: Mutex::new(requests),
            driver,
            closing,
            routes,
            connect_udp: false,
            datagrams: false,
        };
        let (connect_udp, peer_datagrams) = settings_rx.await.map_err(protocol)?;
        session.connect_udp = connect_udp;
        session.datagrams = datagrams && peer_datagrams;
        Ok(session)
    }

    pub(super) fn closed(&self) -> bool {
        self.closing.load(Ordering::Relaxed)
            || self.driver.is_finished()
            || self.connection.close_reason().is_some()
    }

    pub(super) fn supports_udp(&self) -> bool {
        self.connect_udp
    }

    pub(super) async fn wait_closed(&self) {
        self.connection.closed().await;
    }

    pub(super) fn datagram_context(&self, stream: &RequestStream) -> Option<H3DgramContext> {
        self.datagrams.then(|| H3DgramContext {
            connection: self.connection.clone(),
            qsid: stream.id().into_inner() / 4,
            routes: self.routes.clone(),
        })
    }

    async fn request(
        &self,
        uri: &str,
        auth: Option<HeaderValue>,
        udp: bool,
    ) -> Result<(Opening, StatusCode, HeaderMap), Error> {
        let mut request = connect_request(uri, auth)?;
        if udp {
            request.extensions_mut().insert(Protocol::CONNECT_UDP);
            request
                .headers_mut()
                .insert("capsule-protocol", HeaderValue::from_static("?1"));
        }
        let stream = self
            .requests
            .lock()
            .await
            .send_request(request)
            .await
            .map_err(protocol)?;
        let mut open = Opening(Some(stream));
        for _ in 0..8 {
            let response = open
                .0
                .as_mut()
                .unwrap()
                .recv_response()
                .await
                .map_err(protocol)?;
            let (parts, _) = response.into_parts();
            if !parts.status.is_informational() || parts.status == StatusCode::SWITCHING_PROTOCOLS {
                return Ok((open, parts.status, parts.headers));
            }
        }
        Err(Error::Protocol("too many interim HTTP proxy responses".into()))
    }

    pub(super) async fn open(
        &self,
        uri: &str,
        digest_uri: &str,
        auth: &Authentication,
        exit: Exit,
        udp: bool,
    ) -> Result<(RequestStream, HeaderMap), Error> {
        let mut value = auth.header(exit, digest_uri)?;
        for attempt in 0..2 {
            let (mut stream, status, headers) = self.request(uri, value, udp).await?;
            if status.is_success() {
                return Ok((stream.0.take().unwrap(), headers));
            }
            if attempt == 0 {
                value = Some(response_auth(auth, exit, digest_uri, status, &headers)?);
            } else {
                auth.rejected(exit, status);
                return Err(response_error(status));
            }
        }
        unreachable!("both request attempts returned a result")
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
        self.driver.abort();
    }
}

struct Opening(Option<RequestStream>);

impl Drop for Opening {
    fn drop(&mut self) {
        if let Some(stream) = self.0.as_mut() {
            stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
    }
}

pub(super) async fn connect(
    session: Arc<Session>,
    auth: &Authentication,
    authority: &str,
    exit: Exit,
) -> Result<BoxStream, Error> {
    let (stream, _) = session
        .open(authority, authority, auth, exit, false)
        .await?;
    let (mut send, mut recv) = stream.split();
    let (application, wire) = tokio::io::duplex(32 * 1024);
    let failure = Arc::new(StdMutex::new(None));
    let report_failure = failure.clone();
    let (finished_upload, uploading) = oneshot::channel();
    let driver = tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(wire);
        let mut finished_upload = Some(finished_upload);
        let relay = tokio::try_join!(
            async {
                let mut buffer = [0; 16 * 1024];
                loop {
                    let count = read.read(&mut buffer).await?;
                    if count == 0 {
                        send.finish().await.map_err(io::Error::other)?;
                        let _ = finished_upload.take().unwrap().send(());
                        return Ok(());
                    }
                    send.send_data(Bytes::copy_from_slice(&buffer[..count]))
                        .await
                        .map_err(io::Error::other)?;
                }
            },
            async {
                while let Some(mut data) = recv.recv_data().await.map_err(io::Error::other)? {
                    while data.has_remaining() {
                        let bytes = data.chunk();
                        write.write_all(bytes).await?;
                        let len = bytes.len();
                        data.advance(len);
                    }
                }
                write.shutdown().await
            },
        );
        if let Err(error) = relay {
            *report_failure.lock().unwrap() = Some(error);
            send.stop_stream(Code::H3_REQUEST_CANCELLED);
            recv.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
    });
    Ok(Box::new(Tunnel {
        application,
        failure,
        uploading: Some(uploading),
        driver,
        _session: session,
    }))
}

struct Tunnel {
    application: DuplexStream,
    failure: Arc<StdMutex<Option<io::Error>>>,
    uploading: Option<oneshot::Receiver<()>>,
    driver: JoinHandle<()>,
    _session: Arc<Session>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = output.filled().len();
        ready!(Pin::new(&mut self.application).poll_read(cx, output))?;
        if before == output.filled().len()
            && let Some(error) = self.failure.lock().unwrap().take()
        {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.application).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.application).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.application).poll_shutdown(cx))?;
        if let Some(uploading) = self.uploading.as_mut() {
            let completed = ready!(Pin::new(uploading).poll(cx));
            self.uploading = None;
            if completed.is_err() {
                return Poll::Ready(Err(self
                    .failure
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(|| io::ErrorKind::BrokenPipe.into())));
            }
        }
        Poll::Ready(Ok(()))
    }
}
