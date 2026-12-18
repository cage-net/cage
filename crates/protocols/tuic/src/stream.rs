use crate::Live;
use quinn::{RecvStream, SendStream, StoppedError, StreamId, VarInt};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Tracks active count on the connection for heartbeat and idle reclamation.
pub(crate) struct ActiveGuard(Arc<Live>, Option<outbound::quality::PathReporter>);

impl ActiveGuard {
    pub(crate) fn new(live: Arc<Live>) -> Self {
        live.active.fetch_add(1, Ordering::Relaxed);
        live.exit_active.fetch_add(1, Ordering::Relaxed);
        Self(live, outbound::quality::current_reporter())
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if let Some(reporter) = &self.1 {
            self.0.quality_probe.sample(&self.0.connection, reporter);
        }
        self.0.exit_active.fetch_sub(1, Ordering::Relaxed);
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1
            && self.0.retired.load(Ordering::Acquire)
        {
            self.0.connection.close(0u32.into(), b"retired");
        }
    }
}

type Stopped = Pin<Box<dyn Future<Output = Result<Option<VarInt>, StoppedError>> + Send + Sync>>;

/// Monitors peer STOP_SENDING while writes are pending.
/// When connection-level flow control credit is exhausted, Quinn returns Pending without checking
/// whether the stream has been stopped, so the writer sees no error and never resets the stream;
/// the peer must receive a reset to learn the final size and release its consumed connection credit,
/// otherwise accumulated leaks stall that direction of the entire connection.
#[derive(Default)]
pub(crate) struct StopWatch(Option<(StreamId, Option<Stopped>)>);

impl StopWatch {
    /// Called when a write is pending. Returns an error if the peer has stopped receiving so the caller tears down the relay and resets the stream on Drop.
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, send: &SendStream) -> Poll<io::Error> {
        if self.0.as_ref().is_none_or(|(id, _)| *id != send.id()) {
            self.0 = Some((send.id(), Some(Box::pin(send.stopped()))));
        }
        let Some((_, Some(stopped))) = self.0.as_mut() else {
            return Poll::Pending;
        };
        let result = std::task::ready!(stopped.as_mut().poll(cx));
        self.0.as_mut().unwrap().1 = None;
        match result {
            Ok(Some(_)) => Poll::Ready(io::Error::new(io::ErrorKind::BrokenPipe, "peer stopped receiving")),
            // Stream already finished or connection closed; reported by the write itself.
            _ => Poll::Pending,
        }
    }
}

/// A TUIC TCP relay; buffers limited early data during the handshake so it can be replayed if rejected.
pub struct TuicStream {
    streams: Option<(SendStream, RecvStream)>,
    early: Option<Vec<u8>>,
    settling: Option<Settling>,
    failed: Option<String>,
    send_finished: bool,
    write_blocked: bool,
    stop: StopWatch,
    live: Arc<Live>,
    _active: ActiveGuard,
}

type Settling =
    Pin<Box<dyn std::future::Future<Output = io::Result<(SendStream, RecvStream)>> + Send>>;
const MAX_EARLY_DATA: usize = 64 * 1024;

impl TuicStream {
    pub(crate) fn new(
        send: SendStream,
        recv: RecvStream,
        live: Arc<Live>,
        command: Vec<u8>,
        info: outbound::ConnectionInfo,
    ) -> Self {
        let early = recv.is_0rtt().then_some(command);
        if early.is_some() {
            info.mark_early_data_sent();
        }
        Self {
            streams: Some((send, recv)),
            early,
            settling: None,
            failed: None,
            send_finished: false,
            write_blocked: false,
            stop: StopWatch::default(),
            _active: ActiveGuard::new(live.clone()),
            live,
        }
    }

    fn set_write_blocked(&mut self, blocked: bool) {
        if blocked == self.write_blocked {
            return;
        }
        self.write_blocked = blocked;
        if blocked {
            self.live.blocked_writers.fetch_add(1, Ordering::Relaxed);
        } else {
            self.live.blocked_writers.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn settle(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = &self.failed {
            return Poll::Ready(Err(io::Error::other(error.clone())));
        }
        if let Some(data) = self.early.take() {
            let streams = self.streams.take().unwrap();
            let live = self.live.clone();
            self.settling = Some(Box::pin(async move {
                if live.wait_ready().await? {
                    Ok(streams)
                } else {
                    // The entire early stream was rejected. Replay the command header and accepted application data on a new stream.
                    drop(streams);
                    let (mut send, recv) = live.connection.open_bi().await?;
                    send.write_all(&data).await?;
                    Ok((send, recv))
                }
            }));
        }
        if let Some(settling) = self.settling.as_mut() {
            let result = std::task::ready!(settling.as_mut().poll(cx));
            self.settling = None;
            match result {
                Ok(streams) => self.streams = Some(streams),
                Err(error) => {
                    self.failed = Some(error.to_string());
                    return Poll::Ready(Err(error));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(self.settle(cx))?;
        let before = buf.filled().len();
        let result = Pin::new(&mut self.streams.as_mut().unwrap().1).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            tracing::trace!(
                connection_id = self.live.connection.stable_id(),
                bytes = buf.filled().len() - before,
                "TUIC TCP recv"
            );
        }
        result
    }
}

impl AsyncWrite for TuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let resolved = self.live.ready.borrow().is_some();
        if self.failed.is_some()
            || self.settling.is_some()
            || (self.early.is_some() && resolved)
            || self
                .early
                .as_ref()
                .is_some_and(|data| data.len() >= MAX_EARLY_DATA)
        {
            std::task::ready!(self.settle(cx))?;
        }
        let limit = self
            .early
            .as_ref()
            .map_or(buf.len(), |data| buf.len().min(MAX_EARLY_DATA - data.len()));
        let result = AsyncWrite::poll_write(
            Pin::new(&mut self.streams.as_mut().unwrap().0),
            cx,
            &buf[..limit],
        );
        if result.is_pending() {
            let this = &mut *self;
            if let Poll::Ready(error) = this.stop.poll(cx, &this.streams.as_ref().unwrap().0) {
                self.set_write_blocked(false);
                return Poll::Ready(Err(error));
            }
        }
        self.set_write_blocked(result.is_pending());
        match result {
            Poll::Ready(Ok(written)) => {
                tracing::trace!(
                    connection_id = self.live.connection.stable_id(),
                    bytes = written,
                    "TUIC TCP send"
                );
                if let Some(data) = self.early.as_mut() {
                    data.extend_from_slice(&buf[..written]);
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(_)) if self.early.is_some() => {
                std::task::ready!(self.settle(cx))?;
                AsyncWrite::poll_write(Pin::new(&mut self.streams.as_mut().unwrap().0), cx, buf)
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.settle(cx))?;
        AsyncWrite::poll_flush(Pin::new(&mut self.streams.as_mut().unwrap().0), cx)
    }

    /// Settles the handshake before shutting down the send side, replaying if necessary; the receive side is unaffected.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.settle(cx))?;
        let result = AsyncWrite::poll_shutdown(Pin::new(&mut self.streams.as_mut().unwrap().0), cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.send_finished = true;
            self.set_write_blocked(false);
        }
        result
    }
}

impl Drop for TuicStream {
    fn drop(&mut self) {
        self.set_write_blocked(false);
        if !self.send_finished
            && let Some((send, _)) = self.streams.as_mut()
        {
            // Stop queued uploads when TCP is cancelled; Quinn's default Drop keeps flushing buffered data.
            let _ = send.reset(0u32.into());
        }
    }
}
