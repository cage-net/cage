use super::{Authentication, Client, connect_request, protocol, response_auth, response_error};
use bytes::{Buf, Bytes};
use http::{Request, Response};
use outbound::{BoxStream, Error, Exit};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::JoinHandle,
};
use transport::TlsClient;

pub(super) struct Session {
    requests: h2::client::SendRequest<Bytes>,
    driver: JoinHandle<()>,
    closing: AtomicBool,
}

impl Session {
    pub(super) async fn connect(
        client: &Client,
        exit: Exit,
        tls: &TlsClient,
    ) -> Result<Self, Error> {
        let stream = client.open_tcp(exit, Some(tls)).await?;
        let (requests, connection) = h2::client::Builder::new()
            .initial_window_size(6 * 1024 * 1024)
            .initial_connection_window_size(15 * 1024 * 1024)
            .handshake(stream)
            .await
            .map_err(protocol)?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            requests,
            driver,
            closing: AtomicBool::new(false),
        })
    }

    pub(super) fn closed(&self) -> bool {
        self.closing.load(Ordering::Relaxed) || self.driver.is_finished()
    }

    async fn request(
        &self,
        request: Request<()>,
    ) -> Result<(h2::SendStream<Bytes>, Response<h2::RecvStream>), Error> {
        let mut requests = self.requests.clone().ready().await.map_err(|error| {
            self.closing.store(true, Ordering::Relaxed);
            protocol(error)
        })?;
        let (response, send) = requests.send_request(request, false).map_err(protocol)?;
        Ok((send, response.await.map_err(protocol)?))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

pub(super) async fn connect(
    session: Arc<Session>,
    auth: &Authentication,
    authority: &str,
    exit: Exit,
) -> Result<BoxStream, Error> {
    let mut value = auth.header(exit, authority)?;
    for attempt in 0..2 {
        let (mut send, response) = session.request(connect_request(authority, value)?).await?;
        let status = response.status();
        if status.is_success() {
            return Ok(Box::new(Tunnel {
                send,
                recv: response.into_body(),
                pending: Bytes::new(),
                sent_eof: false,
                recv_eof: false,
                _session: session,
            }));
        }
        send.send_reset(h2::Reason::CANCEL);
        if attempt == 0 {
            value = Some(response_auth(
                auth,
                exit,
                authority,
                status,
                response.headers(),
            )?);
        } else {
            auth.rejected(exit, status);
            return Err(response_error(status));
        }
    }
    unreachable!("both request attempts returned a result")
}

struct Tunnel {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    pending: Bytes,
    sent_eof: bool,
    recv_eof: bool,
    _session: Arc<Session>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if !self.sent_eof || !self.recv_eof {
            self.send.send_reset(h2::Reason::CANCEL);
        }
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 || self.recv_eof {
            return Poll::Ready(Ok(()));
        }
        while self.pending.is_empty() {
            let Some(data) = ready!(self.recv.poll_data(cx)) else {
                self.recv_eof = true;
                return Poll::Ready(Ok(()));
            };
            self.pending = data.map_err(io::Error::other)?;
        }
        let count = output.remaining().min(self.pending.len());
        self.recv
            .flow_control()
            .release_capacity(count)
            .map_err(io::Error::other)?;
        output.put_slice(&self.pending[..count]);
        self.pending.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.sent_eof {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let count = data.len().min(16 * 1024);
        self.send.reserve_capacity(count);
        let capacity = loop {
            let capacity = self.send.capacity();
            if capacity != 0 {
                break capacity;
            }
            ready!(self.send.poll_capacity(cx))
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?;
        };
        let count = count.min(capacity);
        self.send
            .send_data(Bytes::copy_from_slice(&data[..count]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_eof {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.sent_eof = true;
        }
        Poll::Ready(Ok(()))
    }
}
