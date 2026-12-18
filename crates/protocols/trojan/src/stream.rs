use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Coalesces the request header with the initial payload write; also flushes the header on early read, flush, or half-close.
pub(crate) struct TrojanStream<S> {
    inner: S,
    header: Vec<u8>,
    pending: Vec<u8>,
    offset: usize,
    payload: Option<usize>,
}
impl<S> TrojanStream<S> {
    pub(crate) fn new(inner: S, header: Vec<u8>) -> Self {
        Self {
            inner,
            header,
            pending: Vec::new(),
            offset: 0,
            payload: None,
        }
    }
}
impl<S: AsyncWrite + Unpin> TrojanStream<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.pending.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += n;
        }
        self.pending.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
    fn send_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.header.is_empty() {
            self.pending = std::mem::take(&mut self.header);
        }
        self.drain(cx)
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TrojanStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(this.send_header(cx))?;
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TrojanStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.header.is_empty() {
            this.pending = std::mem::take(&mut this.header);
            // Cap the initial buffered chunk; send any remaining payload on subsequent writes.
            let n = buf.len().min(16 * 1024);
            this.pending.extend_from_slice(&buf[..n]);
            this.payload = Some(n);
        }
        ready!(this.drain(cx))?;
        if let Some(n) = this.payload.take() {
            return Poll::Ready(Ok(n));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.send_header(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.send_header(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
