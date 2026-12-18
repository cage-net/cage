//! TLS record boundaries keep raw Vision bytes out of rustls when a peer switches to direct copy.
use outbound::BoxStream;
use std::{
    io::{self, Read},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{client, rustls, server};

#[derive(Clone, Default)]
pub struct Control {
    read: Arc<AtomicBool>,
    write: Arc<AtomicBool>,
    /// Stop rustls at every record boundary so it never buffers raw bytes after a peer switch.
    gated: Arc<AtomicBool>,
}
impl Control {
    pub fn direct_read(&self) {
        self.read.store(true, Ordering::Relaxed);
    }
    pub fn direct_write(&self) {
        self.write.store(true, Ordering::Relaxed);
    }
    /// Servers learn the flow only from the VLESS header, after the TLS handshake.
    pub fn gate_records(&self) {
        self.gated.store(true, Ordering::Relaxed);
    }
    /// Both directions bypass the outer TLS.
    pub fn is_direct(&self) -> bool {
        self.read.load(Ordering::Relaxed) && self.write.load(Ordering::Relaxed)
    }
}

pub(crate) struct Records {
    inner: BoxStream,
    header: [u8; 5],
    filled: usize,
    remaining: usize,
    limited: bool,
    blocked: bool,
}
impl Records {
    pub(crate) fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            header: [0; 5],
            filled: 0,
            remaining: 0,
            limited: false,
            blocked: false,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn inner(&self) -> &BoxStream { &self.inner }

    #[cfg(target_os = "linux")]
    pub(crate) fn into_inner(self) -> BoxStream { self.inner }

    /// Follow record framing across arbitrary reads, so gating can start mid-connection.
    fn track(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.filled < 5 {
                let n = (5 - self.filled).min(data.len());
                self.header[self.filled..self.filled + n].copy_from_slice(&data[..n]);
                self.filled += n;
                data = &data[n..];
                if self.filled == 5 {
                    self.remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                }
            } else {
                let n = self.remaining.min(data.len());
                self.remaining -= n;
                data = &data[n..];
            }
            if self.filled == 5 && self.remaining == 0 {
                self.filled = 0;
            }
        }
    }
}
impl AsyncRead for Records {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.blocked {
            return Poll::Pending;
        }
        if !this.limited {
            let start = buf.filled().len();
            ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
            this.track(&buf.filled()[start..]);
            return Poll::Ready(Ok(()));
        }
        let limit = if this.filled < 5 {
            5 - this.filled
        } else {
            this.remaining
        };
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(limit.min(buf.remaining())));
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        this.track(part.filled());
        buf.advance(n);
        if n > 0 && this.filled == 0 {
            this.blocked = true;
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Records {
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Client and server TLS streams expose the same buffered plaintext and raw socket.
pub(crate) trait Session: AsyncBufRead + AsyncWrite + Unpin + Send {
    fn records(&mut self) -> &mut Records;
    fn records_ref(&self) -> &Records;
    fn plaintext(&mut self) -> rustls::Reader<'_>;
}
impl Session for client::TlsStream<Records> {
    fn records(&mut self) -> &mut Records {
        self.get_mut().0
    }
    fn records_ref(&self) -> &Records {
        self.get_ref().0
    }
    fn plaintext(&mut self) -> rustls::Reader<'_> {
        self.get_mut().1.reader()
    }
}
impl Session for server::TlsStream<Records> {
    fn records(&mut self) -> &mut Records {
        self.get_mut().0
    }
    fn records_ref(&self) -> &Records {
        self.get_ref().0
    }
    fn plaintext(&mut self) -> rustls::Reader<'_> {
        self.get_mut().1.reader()
    }
}

pub(crate) struct Stream<T> {
    tls: T,
    control: Control,
}
impl<T: Session> Stream<T> {
    pub(crate) fn new(tls: T) -> (Self, Control) {
        let control = Control::default();
        (
            Self {
                tls,
                control: control.clone(),
            },
            control,
        )
    }

    pub(crate) fn tls_ref(&self) -> &T {
        &self.tls
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn into_tls(self) -> T { self.tls }
}
impl<T: Session> AsyncRead for Stream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let gated = this.control.gated.load(Ordering::Relaxed);
        if !gated && !this.control.read.load(Ordering::Relaxed) {
            // Before Vision is negotiated, ordinary TLS can fill the relay buffer
            // across records. Records still tracks boundaries if gating starts later.
            return Pin::new(&mut this.tls).poll_read(cx, buf);
        }
        this.tls.records().limited |= gated;
        // Drain already decrypted bytes before touching the socket, including after a switch.
        match this.tls.plaintext().read(buf.initialize_unfilled()) {
            Ok(n) if n > 0 => {
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            Ok(_) if !this.control.read.load(Ordering::Relaxed) => return Poll::Ready(Ok(())),
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Poll::Ready(Err(e)),
            _ => {}
        }
        if this.control.read.load(Ordering::Relaxed) {
            return Pin::new(&mut this.tls.records().inner).poll_read(cx, buf);
        }
        this.tls.records().blocked = false;
        // poll_fill_buf does not prefetch a second record after returning plaintext.
        let data = match Pin::new(&mut this.tls).poll_fill_buf(cx) {
            Poll::Pending => {
                // The record gate may have stopped rustls on a session ticket/KeyUpdate.
                if this.tls.records_ref().blocked {
                    cx.waker().wake_by_ref();
                }
                return Poll::Pending;
            }
            Poll::Ready(result) => result?,
        };
        let n = data.len().min(buf.remaining());
        buf.put_slice(&data[..n]);
        Pin::new(&mut this.tls).consume(n);
        Poll::Ready(Ok(()))
    }
}
impl<T: Session> AsyncWrite for Stream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.control.write.load(Ordering::Relaxed) {
            Pin::new(&mut this.tls.records().inner).poll_write(cx, buf)
        } else {
            Pin::new(&mut this.tls).poll_write(cx, buf)
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.control.write.load(Ordering::Relaxed) {
            Pin::new(&mut this.tls.records().inner).poll_flush(cx)
        } else {
            Pin::new(&mut this.tls).poll_flush(cx)
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Once either direction bypasses TLS, an outer close_notify would corrupt inner TLS.
        if this.control.read.load(Ordering::Relaxed) || this.control.write.load(Ordering::Relaxed) {
            ready!(Pin::new(&mut this.tls).poll_flush(cx))?;
            Pin::new(&mut this.tls.records().inner).poll_shutdown(cx)
        } else {
            Pin::new(&mut this.tls).poll_shutdown(cx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    /// Gating that starts after ungated reads must still stop exactly at the next record end.
    #[tokio::test]
    async fn gating_mid_stream_stops_at_the_next_record_boundary() {
        let (mut peer, local) = duplex(1024);
        let mut records = Records::new(Box::new(local));
        let first = record(23, &[1; 7]);
        let second = record(23, &[2; 9]);
        peer.write_all(&[first.as_slice(), &second, b"raw"].concat())
            .await
            .unwrap();
        // Ungated: one read may cover the first record and part of the next header.
        let mut head = vec![0; first.len() + 3];
        records.read_exact(&mut head).await.unwrap();
        assert_eq!(head[..first.len()], first);
        records.limited = true;
        let mut rest = Vec::new();
        let mut chunk = [0; 64];
        while !records.blocked {
            let n = records.read(&mut chunk).await.unwrap();
            rest.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(rest, second[3..]);
        // The raw tail stays in the socket for the direct reader.
        records.blocked = false;
        records.limited = false;
        let n = records.read(&mut chunk).await.unwrap();
        assert_eq!(&chunk[..n], b"raw");
    }
}
