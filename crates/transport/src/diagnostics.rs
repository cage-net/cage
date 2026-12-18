//! Optional logging of the first ClientHello for each incoming TLS or QUIC connection.

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use inspect::ja4::{Capture, TcpFingerprint};
use outbound::BoxStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Capture TCP ClientHello bytes as they are read by the existing TLS handshake.
pub fn observe_tcp<S>(stream: S, peer: SocketAddr) -> ObservedTcp<S> {
    ObservedTcp {
        stream,
        capture: enabled().then(|| Box::new(TcpCapture::new(peer))),
    }
}

pub(crate) fn observe_stream(stream: BoxStream, peer: SocketAddr) -> BoxStream {
    if !enabled() {
        return stream;
    }
    Box::new(ObservedTcp {
        stream,
        capture: Some(Box::new(TcpCapture::new(peer))),
    })
}

/// Reuse the ordered QUIC handshake bytes from Quinn.
pub fn observe_quic(config: &mut quinn_proto::ServerConfig) {
    if enabled() {
        config.observe_client_hello(|peer, hello| {
            if let Some(fingerprint) = inspect::ja4::quic(hello) {
                report(peer, &fingerprint);
            }
        });
    }
}

fn enabled() -> bool {
    tracing::enabled!(target: "cage::tls_fingerprint", tracing::Level::DEBUG)
}

fn report(peer: SocketAddr, fingerprint: &str) {
    tracing::debug!(target: "cage::tls_fingerprint", %peer, ja4 = fingerprint, "received client TLS handshake");
}

pub struct ObservedTcp<S> {
    stream: S,
    capture: Option<Box<TcpCapture>>,
}

#[cfg(target_os = "linux")]
impl<S> ObservedTcp<S> {
    pub(crate) fn inner(&self) -> &S {
        &self.stream
    }
}

struct TcpCapture {
    peer: SocketAddr,
    parser: TcpFingerprint,
}

impl TcpCapture {
    fn new(peer: SocketAddr) -> Self {
        Self {
            peer,
            parser: TcpFingerprint::default(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObservedTcp<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buffer.filled().len();
        std::task::ready!(Pin::new(&mut self.stream).poll_read(cx, buffer))?;
        if let Some(capture) = &mut self.capture
            && let Capture::Done(fingerprint) = capture.parser.push(&buffer.filled()[start..])
        {
            if let Some(fingerprint) = fingerprint {
                report(capture.peer, &fingerprint);
            }
            self.capture = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedTcp<S> {
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bytes)
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
