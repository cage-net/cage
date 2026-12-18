use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

enum Response {
    /// Reading version and addons length.
    Head {
        buffer: [u8; 2],
        filled: usize,
    },
    /// Skipping addons payload.
    Addons {
        remaining: usize,
    },
    Done,
}

/// Handles the VLESS request and response headers on an underlying stream: the request header is sent with the first write, and the response header is consumed on the first read.
pub struct VlessStream<S> {
    inner: S,
    request: Vec<u8>,
    response: Response,
}

impl<S> VlessStream<S> {
    pub fn new(inner: S, request: Vec<u8>) -> Self {
        Self {
            inner,
            request,
            response: Response::Head {
                buffer: [0; 2],
                filled: 0,
            },
        }
    }
}

impl<S: AsyncWrite + Unpin> VlessStream<S> {
    /// Flush remaining request header bytes, coalescing initial payload via vectored write when supported. Returns only accepted payload bytes.
    fn poll_request(&mut self, cx: &mut Context<'_>, payload: &[u8]) -> Poll<io::Result<usize>> {
        while !self.request.is_empty() {
            let header_len = self.request.len();
            let mut inner = Pin::new(&mut self.inner);
            let written = if !payload.is_empty() && inner.is_write_vectored() {
                let bufs = [io::IoSlice::new(&self.request), io::IoSlice::new(payload)];
                ready!(inner.as_mut().poll_write_vectored(cx, &bufs))?
            } else {
                ready!(inner.as_mut().poll_write(cx, &self.request))?
            };
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            if written >= header_len {
                self.request = Vec::new();
                return Poll::Ready(Ok(written - header_len));
            }
            self.request.drain(..written);
        }
        Poll::Ready(Ok(0))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_request(cx, &[]))?;
        loop {
            match &mut this.response {
                Response::Done => return Pin::new(&mut this.inner).poll_read(cx, buf),
                Response::Head { buffer, filled } => {
                    let mut head = ReadBuf::new(&mut buffer[*filled..]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut head))?;
                    let count = head.filled().len();
                    if count == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "incomplete VLESS response",
                        )));
                    }
                    *filled += count;
                    if *filled == 2 {
                        if buffer[0] != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid VLESS response version",
                            )));
                        }
                        this.response = match buffer[1] {
                            0 => Response::Done,
                            length => Response::Addons {
                                remaining: usize::from(length),
                            },
                        };
                    }
                }
                Response::Addons { remaining } => {
                    let mut scratch = [0u8; 255];
                    let mut skip = ReadBuf::new(&mut scratch[..*remaining]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut skip))?;
                    let count = skip.filled().len();
                    if count == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "incomplete VLESS response",
                        )));
                    }
                    *remaining -= count;
                    if *remaining == 0 {
                        this.response = Response::Done;
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.request.is_empty() {
            let sent = ready!(this.poll_request(cx, buf))?;
            if sent > 0 {
                return Poll::Ready(Ok(sent));
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_request(cx, &[]))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_request(cx, &[]))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn merges_request_with_first_write_and_strips_response_header() {
        // Tiny buffer forces writes and reads to suspend multiple times.
        let (client, mut server) = duplex(3);
        let mut stream = VlessStream::new(client, b"HEADER".to_vec());
        let peer = tokio::spawn(async move {
            let mut received = vec![0u8; 6 + 5];
            server.read_exact(&mut received).await.unwrap();
            // Response: version 0, 3 bytes of addons, followed by payload.
            server
                .write_all(&[0, 3, 9, 9, 9, b'h', b'i'])
                .await
                .unwrap();
            received
        });
        stream.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hi");
        assert_eq!(peer.await.unwrap(), b"HEADERhello");
    }

    #[tokio::test]
    async fn cancelled_first_write_preserves_only_unsent_header_bytes() {
        let (client, mut peer) = duplex(3);
        let mut stream = VlessStream::new(client, b"HELLO".to_vec());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut stream).poll_write(&mut cx, b"old").is_pending());

        let mut head = [0; 3];
        peer.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HEL");
        assert_eq!(stream.write(b"new").await.unwrap(), 1);
        peer.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"LOn");
        stream.write_all(b"ew").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"ew");
    }

    #[tokio::test]
    async fn sends_request_before_reading_when_the_application_speaks_second() {
        let (client, mut server) = duplex(64);
        let mut stream = VlessStream::new(client, b"REQ".to_vec());
        let peer = tokio::spawn(async move {
            let mut request = [0u8; 3];
            server.read_exact(&mut request).await.unwrap();
            server.write_all(&[0, 0, b'x']).await.unwrap();
            request
        });
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"x");
        assert_eq!(&peer.await.unwrap(), b"REQ");
    }

    #[tokio::test]
    async fn passes_data_through_after_the_first_write() {
        let (client, mut server) = duplex(64);
        let mut stream = VlessStream::new(client, b"R".to_vec());
        stream.write_all(b"a").await.unwrap();
        stream.write_all(b"b").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"Rab");
    }

    #[tokio::test]
    async fn rejects_bad_or_truncated_responses() {
        for reply in [&[1u8, 0][..], &[0u8][..], &[0u8, 4, 1][..]] {
            let (client, mut server) = duplex(64);
            let mut stream = VlessStream::new(client, b"R".to_vec());
            server.write_all(reply).await.unwrap();
            // Close only the server write half so the client can still send its request header.
            server.shutdown().await.unwrap();
            let mut byte = [0u8; 1];
            let error = stream.read(&mut byte).await.unwrap_err();
            assert!(
                matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                ),
                "{reply:?}"
            );
        }
    }
}
