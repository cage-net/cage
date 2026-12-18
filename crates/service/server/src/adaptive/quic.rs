//! QUIC stream buffering and handoff helpers for Adaptive, covering only TUIC and HTTP/3 paths.
use super::TIMEOUT;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::future::poll_fn;
use outbound::BoxStream;
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_BUFFERED_BI: usize = 16;
const MAX_PRE_AUTH_EARLY_BYTES: usize = 64 * 1024;

pub struct ReplayRecv {
    pub prefix: Option<Bytes>,
    pub inner: h3_quinn::RecvStream,
}

impl ::h3::quic::RecvStream for ReplayRecv {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, ::h3::quic::StreamErrorIncoming>> {
        if let Some(prefix) = self.prefix.take()
            && !prefix.is_empty()
        {
            return Poll::Ready(Ok(Some(prefix)));
        }
        self.inner.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code);
    }

    fn recv_id(&self) -> ::h3::quic::StreamId {
        self.inner.recv_id()
    }
}

pub struct ReplayBidi {
    pub send: h3_quinn::SendStream<Bytes>,
    pub recv: ReplayRecv,
}

impl ReplayBidi {
    pub fn into_box_stream(self) -> BoxStream {
        Box::new(tokio::io::join(
            ReplayRead {
                recv: self.recv,
                current: Bytes::new(),
            },
            ReplayWrite {
                send: self.send,
                finished: false,
            },
        ))
    }
}

struct ReplayRead {
    recv: ReplayRecv,
    current: Bytes,
}

impl AsyncRead for ReplayRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.current.is_empty() {
            match ready!(::h3::quic::RecvStream::poll_data(&mut self.recv, cx)) {
                Ok(Some(chunk)) => {
                    if !chunk.is_empty() {
                        self.current = chunk;
                    }
                }
                Ok(None) => return Poll::Ready(Ok(())),
                Err(error) => return Poll::Ready(Err(io::Error::other(error))),
            }
        }
        let copy_len = buf.remaining().min(self.current.len());
        buf.put_slice(&self.current[..copy_len]);
        self.current.advance(copy_len);
        Poll::Ready(Ok(()))
    }
}

impl Drop for ReplayRead {
    fn drop(&mut self) {
        ::h3::quic::RecvStream::stop_sending(&mut self.recv, 0);
    }
}

struct ReplayWrite {
    send: h3_quinn::SendStream<Bytes>,
    finished: bool,
}

impl AsyncWrite for ReplayWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut cursor = std::io::Cursor::new(buf);
        ::h3::quic::SendStreamUnframed::poll_send(&mut self.send, cx, &mut cursor)
            .map_err(io::Error::other)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = ::h3::quic::SendStream::poll_finish(&mut self.send, cx).map_err(io::Error::other);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.finished = true;
        }
        res
    }
}

impl Drop for ReplayWrite {
    fn drop(&mut self) {
        if !self.finished {
            ::h3::quic::SendStream::reset(&mut self.send, 0);
        }
    }
}

impl ::h3::quic::BidiStream<Bytes> for ReplayBidi {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type RecvStream = ReplayRecv;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl ::h3::quic::RecvStream for ReplayBidi {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, ::h3::quic::StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> ::h3::quic::StreamId {
        self.recv.recv_id()
    }
}

impl ::h3::quic::SendStream<Bytes> for ReplayBidi {
    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), ::h3::quic::StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn poll_finish(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), ::h3::quic::StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_data<D: Into<::h3::quic::WriteBuf<Bytes>>>(
        &mut self,
        data: D,
    ) -> Result<(), ::h3::quic::StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> ::h3::quic::StreamId {
        self.send.send_id()
    }
}

impl ::h3::quic::SendStreamUnframed<Bytes> for ReplayBidi {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, ::h3::quic::StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

pub struct ReplayOpenStreams {
    inner: h3_quinn::OpenStreams,
}

impl ::h3::quic::OpenStreams<Bytes> for ReplayOpenStreams {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = ReplayBidi;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ::h3::quic::StreamErrorIncoming>> {
        let bi = ready!(
            <h3_quinn::OpenStreams as ::h3::quic::OpenStreams<Bytes>>::poll_open_bidi(
                &mut self.inner,
                cx,
            )
        )?;
        let (send, recv) =
            <h3_quinn::BidiStream<Bytes> as ::h3::quic::BidiStream<Bytes>>::split(bi);
        Poll::Ready(Ok(ReplayBidi {
            send,
            recv: ReplayRecv {
                prefix: None,
                inner: recv,
            },
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, ::h3::quic::StreamErrorIncoming>> {
        <h3_quinn::OpenStreams as ::h3::quic::OpenStreams<Bytes>>::poll_open_send(
            &mut self.inner,
            cx,
        )
    }

    fn close(&mut self, code: ::h3::error::Code, reason: &[u8]) {
        <h3_quinn::OpenStreams as ::h3::quic::OpenStreams<Bytes>>::close(
            &mut self.inner,
            code,
            reason,
        );
    }
}

pub struct ReplayH3Conn {
    pub buffered_uni: VecDeque<ReplayRecv>,
    pub buffered_bi: VecDeque<ReplayBidi>,
    pub inner: h3_quinn::Connection,
}

impl ::h3::quic::OpenStreams<Bytes> for ReplayH3Conn {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = ReplayBidi;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ::h3::quic::StreamErrorIncoming>> {
        let bi = ready!(
            <h3_quinn::Connection as ::h3::quic::OpenStreams<Bytes>>::poll_open_bidi(
                &mut self.inner,
                cx,
            )
        )?;
        let (send, recv) =
            <h3_quinn::BidiStream<Bytes> as ::h3::quic::BidiStream<Bytes>>::split(bi);
        Poll::Ready(Ok(ReplayBidi {
            send,
            recv: ReplayRecv {
                prefix: None,
                inner: recv,
            },
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, ::h3::quic::StreamErrorIncoming>> {
        <h3_quinn::Connection as ::h3::quic::OpenStreams<Bytes>>::poll_open_send(
            &mut self.inner,
            cx,
        )
    }

    fn close(&mut self, code: ::h3::error::Code, reason: &[u8]) {
        <h3_quinn::Connection as ::h3::quic::OpenStreams<Bytes>>::close(
            &mut self.inner,
            code,
            reason,
        );
    }
}

impl ::h3::quic::Connection<Bytes> for ReplayH3Conn {
    type RecvStream = ReplayRecv;
    type OpenStreams = ReplayOpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ::h3::quic::ConnectionErrorIncoming>> {
        if let Some(uni) = self.buffered_uni.pop_front() {
            return Poll::Ready(Ok(uni));
        }
        let recv = ready!(
            <h3_quinn::Connection as ::h3::quic::Connection<Bytes>>::poll_accept_recv(
                &mut self.inner,
                cx,
            )
        )?;
        Poll::Ready(Ok(ReplayRecv {
            prefix: None,
            inner: recv,
        }))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ::h3::quic::ConnectionErrorIncoming>> {
        if let Some(bi) = self.buffered_bi.pop_front() {
            return Poll::Ready(Ok(bi));
        }
        let bi = ready!(
            <h3_quinn::Connection as ::h3::quic::Connection<Bytes>>::poll_accept_bidi(
                &mut self.inner,
                cx,
            )
        )?;
        let (send, recv) =
            <h3_quinn::BidiStream<Bytes> as ::h3::quic::BidiStream<Bytes>>::split(bi);
        Poll::Ready(Ok(ReplayBidi {
            send,
            recv: ReplayRecv {
                prefix: None,
                inner: recv,
            },
        }))
    }

    fn opener(&self) -> Self::OpenStreams {
        ReplayOpenStreams {
            inner: <h3_quinn::Connection as ::h3::quic::Connection<Bytes>>::opener(&self.inner),
        }
    }
}

enum AcceptedQuicStream {
    Uni(Result<h3_quinn::RecvStream, ::h3::quic::ConnectionErrorIncoming>),
    Bi(Result<h3_quinn::BidiStream<Bytes>, ::h3::quic::ConnectionErrorIncoming>),
}

pub enum ClassifiedQuic {
    Tuic {
        uuid: [u8; 16],
        buffered_bi: VecDeque<ReplayBidi>,
    },
    Http3 {
        inner: h3_quinn::Connection,
        buffered_uni: VecDeque<ReplayRecv>,
        buffered_bi: VecDeque<ReplayBidi>,
    },
    AuthFailed,
}

async fn read_prefix_chunk(recv: &mut h3_quinn::RecvStream) -> io::Result<Option<Bytes>> {
    poll_fn(|cx| ::h3::quic::RecvStream::poll_data(recv, cx))
        .await
        .map_err(io::Error::other)
}

pub async fn await_handshake(
    connection: &quinn::Connection,
    handshake_done: &mut Option<quinn::ZeroRttAccepted>,
) -> io::Result<()> {
    await_handshake_at(
        connection,
        handshake_done,
        tokio::time::Instant::now() + TIMEOUT,
    )
    .await
}

async fn await_handshake_at(
    connection: &quinn::Connection,
    handshake_done: &mut Option<quinn::ZeroRttAccepted>,
    deadline: tokio::time::Instant,
) -> io::Result<()> {
    if let Some(done) = handshake_done.take() {
        tokio::time::timeout_at(deadline, done)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
    }
    if connection.close_reason().is_some() {
        return Err(io::ErrorKind::ConnectionReset.into());
    }
    Ok(())
}

pub async fn classify_quic<F>(
    connection: &quinn::Connection,
    handshake_done: &mut Option<quinn::ZeroRttAccepted>,
    tuic_auth: Option<F>,
) -> io::Result<ClassifiedQuic>
where
    F: Fn(&quinn::Connection, &[u8; 50]) -> Option<[u8; 16]>,
{
    let mut h3_conn = h3_quinn::Connection::new(connection.clone());
    let mut buffered_uni = VecDeque::new();
    let mut buffered_bi = VecDeque::new();
    let mut buffered_bi_bytes = 0usize;
    let mut rejected_pre_auth = 0usize;
    let deadline = tokio::time::Instant::now() + TIMEOUT;

    loop {
        let accepted_stream =
            tokio::time::timeout_at(
                deadline,
                poll_fn(|cx| {
                    if let Poll::Ready(res) = <h3_quinn::Connection as ::h3::quic::Connection<
                        Bytes,
                    >>::poll_accept_recv(
                        &mut h3_conn, cx
                    ) {
                        return Poll::Ready(AcceptedQuicStream::Uni(res));
                    }
                    if let Poll::Ready(res) = <h3_quinn::Connection as ::h3::quic::Connection<
                        Bytes,
                    >>::poll_accept_bidi(
                        &mut h3_conn, cx
                    ) {
                        return Poll::Ready(AcceptedQuicStream::Bi(res));
                    }
                    Poll::Pending
                }),
            )
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;

        match accepted_stream {
            AcceptedQuicStream::Uni(Ok(mut recv)) => {
                let mut buf = BytesMut::new();
                loop {
                    let chunk = tokio::time::timeout_at(deadline, read_prefix_chunk(&mut recv))
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                    match chunk {
                        Some(bytes) => {
                            buf.extend_from_slice(&bytes);
                            if buf.is_empty() {
                                continue;
                            }
                            let tuic_candidate = tuic_auth.is_some()
                                && buf[0] == 0x05
                                && (buf.len() < 2 || buf[1] == 0x00);

                            if !tuic_candidate {
                                buffered_uni.push_back(ReplayRecv {
                                    prefix: Some(buf.freeze()),
                                    inner: recv,
                                });
                                return Ok(ClassifiedQuic::Http3 {
                                    inner: h3_conn,
                                    buffered_uni,
                                    buffered_bi,
                                });
                            }

                            if tuic_candidate && buf.len() >= 50 {
                                await_handshake_at(connection, handshake_done, deadline).await?;
                                let pkt: &[u8; 50] = buf[..50].try_into().unwrap();
                                if let Some(uuid) =
                                    tuic_auth.as_ref().and_then(|f| f(connection, pkt))
                                {
                                    return Ok(ClassifiedQuic::Tuic { uuid, buffered_bi });
                                }
                                buffered_uni.push_back(ReplayRecv {
                                    prefix: Some(buf.freeze()),
                                    inner: recv,
                                });
                                return Ok(ClassifiedQuic::Http3 {
                                    inner: h3_conn,
                                    buffered_uni,
                                    buffered_bi,
                                });
                            }
                        }
                        None => {
                            buffered_uni.push_back(ReplayRecv {
                                prefix: (!buf.is_empty()).then(|| buf.freeze()),
                                inner: recv,
                            });
                            return Ok(ClassifiedQuic::Http3 {
                                inner: h3_conn,
                                buffered_uni,
                                buffered_bi,
                            });
                        }
                    }
                }
            }
            AcceptedQuicStream::Bi(Ok(bi)) => {
                let (mut send, mut recv) =
                    <h3_quinn::BidiStream<Bytes> as ::h3::quic::BidiStream<Bytes>>::split(bi);
                let mut buf = BytesMut::new();
                let mut looks_proxy = true;
                loop {
                    let chunk = tokio::time::timeout_at(deadline, read_prefix_chunk(&mut recv))
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                    match chunk {
                        Some(bytes) => {
                            buf.extend_from_slice(&bytes);
                            if buf.is_empty() {
                                continue;
                            }
                            let tuic_bi = tuic_auth.is_some()
                                && buf[0] == 0x05
                                && (buf.len() < 2 || buf[1] == 0x01);
                            if !tuic_bi {
                                looks_proxy = false;
                                break;
                            }
                            if tuic_bi && buf.len() >= 2 {
                                break;
                            }
                        }
                        None => {
                            looks_proxy = false;
                            break;
                        }
                    }
                }
                if looks_proxy
                    && (buffered_bi.len() >= MAX_BUFFERED_BI
                        || buffered_bi_bytes + buf.len() > MAX_PRE_AUTH_EARLY_BYTES)
                {
                    ::h3::quic::SendStream::reset(&mut send, 1);
                    ::h3::quic::RecvStream::stop_sending(&mut recv, 1);
                    rejected_pre_auth += 1;
                    if rejected_pre_auth > MAX_BUFFERED_BI {
                        return Ok(ClassifiedQuic::AuthFailed);
                    }
                    continue;
                }
                buffered_bi_bytes += buf.len();
                buffered_bi.push_back(ReplayBidi {
                    send,
                    recv: ReplayRecv {
                        prefix: (!buf.is_empty()).then(|| buf.freeze()),
                        inner: recv,
                    },
                });
                if !looks_proxy {
                    return Ok(ClassifiedQuic::Http3 {
                        inner: h3_conn,
                        buffered_uni,
                        buffered_bi,
                    });
                }
            }
            AcceptedQuicStream::Uni(Err(err)) | AcceptedQuicStream::Bi(Err(err)) => {
                return Err(io::Error::other(err));
            }
        }
    }
}
