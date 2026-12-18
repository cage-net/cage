//! A response driver owns the read half until OPEN is authenticated and
//! confirmed. The application owns the write half with a cumulative early
//! budget; on confirmation the original stream is reunited without losing
//! partial records or queued frames.
use super::super::carrier::{ConfirmedOpen, OpenError, SentOpen};
use super::super::{
    early::{MAX_UNITS, Records},
    flow::TxEnd,
    wire::*,
};
use super::{CarrierSource, FlowOwnership, ManagedFlow, PooledOpening};
use outbound::{BoxStream, Connected, ConnectionInfo, FlowCompletion};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf},
    sync::oneshot,
    task::JoinHandle,
};

type Confirmation = Result<(ReadHalf<BoxStream>, ConfirmedOpen, bool), OpenError>;
type Notify = Arc<Mutex<Option<oneshot::Sender<io::Result<()>>>>>;

#[derive(Default)]
struct OpenWakers(Mutex<[Option<std::task::Waker>; 2]>);
impl OpenWakers {
    fn register(&self, read: bool, waker: &std::task::Waker) {
        self.0.lock().unwrap()[usize::from(!read)] = Some(waker.clone());
    }
    fn wake_all(&self) {
        let wakers = std::mem::take(&mut *self.0.lock().unwrap());
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }
}

fn copy_error(error: &io::Error) -> io::Error {
    cage_proto::status::PeerFailure::copy_error(error)
}
fn notify(slot: &Notify, result: io::Result<()>) -> bool {
    if let Some(tx) = slot.lock().unwrap().take() {
        let _ = tx.send(result);
        true
    } else {
        false
    }
}

struct Opening {
    upload: Arc<Mutex<Upload>>,
    result: oneshot::Receiver<Confirmation>,
    task: JoinHandle<()>,
    notify: Notify,
    owner: Option<FlowOwnership>,
}
struct Upload {
    writer: Option<WriteHalf<BoxStream>>,
    records: Option<Records>,
    can_switch: bool,
    paused: bool,
    units: usize,
    remaining: usize,
    accepted: usize,
    pending: Vec<u8>,
    offset: usize,
    end: TxEnd,
    mode: Mode,
    padding: PaddingTx,
}
impl Drop for Opening {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Upload {
    fn writer(&mut self) -> &mut WriteHalf<BoxStream> {
        self.writer.as_mut().expect("opening writer")
    }
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.pending.len() {
            let n = ready!(
                Pin::new(self.writer.as_mut().unwrap())
                    .poll_write(cx, &self.pending[self.offset..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += n;
        }
        self.pending.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }

    // Drain only already accepted bytes. Hand the record key to Flow if
    // the first regular write (or protected FIN) is still outstanding.
    fn confirmed(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        self.paused = true;
        match self.end {
            TxEnd::Closed | TxEnd::Fin => return Ok(false),
            // The original shutdown future may have been canceled on confirmation.
            TxEnd::RawClosing | TxEnd::FinWriting => return Ok(true),
            TxEnd::Open => {}
        }
        match self.flush_pending(cx) {
            Poll::Pending => Ok(true),
            Poll::Ready(result) => result.map(|_| false),
        }
    }

    fn queue_aead_end(&mut self) -> io::Result<()> {
        if let Some(mut records) = self.records.take() {
            records.seal(&[], &mut self.pending)?;
        }
        Ok(())
    }

    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(self.writer()).poll_flush(cx)
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if self.paused {
            return Poll::Pending;
        }
        if self.end != TxEnd::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.drain(cx))?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if (!self.can_switch && self.records.as_ref().is_some_and(Records::full))
            || self.units >= MAX_UNITS
        {
            ready!(Pin::new(self.writer()).poll_flush(cx))?;
            return Poll::Pending;
        }
        let limit = if self.records.is_some() && !self.can_switch {
            self.remaining.min(MAX_INIT_DATA_LEN)
        } else {
            self.remaining
        };
        // Association hands the writer exactly one encoded datagram. Never
        // split it across records or across the confirmation boundary.
        let needed = match self.mode {
            Mode::Tcp => 1,
            Mode::TcpChunked => 5,
            Mode::UdpFixed | Mode::UdpMulti => bytes.len(),
        };
        if limit < needed {
            ready!(Pin::new(self.writer()).poll_flush(cx))?;
            return Poll::Pending;
        }
        if self.can_switch {
            self.queue_aead_end()?;
        }
        let start = self.pending.len();
        let n = if self.mode == Mode::TcpChunked {
            self.padding
                .frame(bytes, limit, 64 * 1024, &mut self.pending)
        } else {
            let n = bytes.len().min(limit);
            self.pending.extend_from_slice(&bytes[..n]);
            n
        };
        self.units += usize::from(self.mode != Mode::Tcp);
        self.accepted += n;
        self.remaining -= self.pending.len() - start;
        if let Some(records) = &mut self.records {
            let plain = std::mem::take(&mut self.pending);
            records.seal(&plain, &mut self.pending)?;
        }
        if let Poll::Ready(Err(error)) = self.drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.paused {
            return Poll::Pending;
        }
        self.flush_pending(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.paused {
            return Poll::Pending;
        }
        ready!(self.drain(cx))?;
        if self.mode != Mode::TcpChunked {
            self.records = None;
            if self.end == TxEnd::Closed {
                return Poll::Ready(Ok(()));
            }
            self.end = TxEnd::RawClosing;
            ready!(Pin::new(self.writer()).poll_shutdown(cx))?;
            self.end = TxEnd::Closed;
            return Poll::Ready(Ok(()));
        }
        match self.end {
            TxEnd::Open => {
                if let Some(mut records) = self.records.take() {
                    records.seal_fin(&mut self.pending)?;
                } else {
                    self.pending = control(FIN, 0, &[]);
                }
                self.end = TxEnd::FinWriting;
            }
            TxEnd::FinWriting => {}
            TxEnd::Fin => return Poll::Ready(Ok(())),
            _ => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
        ready!(self.drain(cx))?;
        ready!(Pin::new(self.writer()).poll_flush(cx))?;
        self.end = TxEnd::Fin;
        Poll::Ready(Ok(()))
    }
}

enum Stage {
    Opening(Opening),
    Ready(ManagedFlow),
    Failed(io::Error),
}
pub(super) struct PendingFlow {
    stage: Stage,
    receipt: Arc<FlowCompletion>,
    trace: Option<outbound::timing::Trace>,
    quality_reporter: Option<outbound::quality::PathReporter>,
    ktls_pipe_size: Option<usize>,
    tcp_not_sent_lowat: Option<u32>,
    wakers: Arc<OpenWakers>,
}
pub(super) fn start(opening: PooledOpening) -> Connected<BoxStream> {
    let PooledOpening { sent, owner } = opening;
    let SentOpen {
        stream,
        head,
        records,
    } = sent;
    let source = owner.source;
    let ktls_pipe_size = owner.ktls_pipe_size;
    let tcp_not_sent_lowat = owner.tcp_not_sent_lowat;
    let consumed = head.consumed;
    let remaining = EARLY_BUDGET - head.early_used;
    let mode = head.open.mode;
    let padding = head.padding;
    let (mut reader, writer) = tokio::io::split(stream);
    let upload = Arc::new(Mutex::new(Upload {
        writer: Some(writer),
        records,
        can_switch: false,
        paused: false,
        units: head.early_units,
        remaining,
        accepted: consumed,
        pending: Vec::new(),
        offset: 0,
        end: TxEnd::Open,
        mode,
        padding,
    }));
    let driver_upload = upload.clone();
    let (result_tx, result) = oneshot::channel();
    let (confirm_tx, confirm_rx) = oneshot::channel();
    let confirm = Arc::new(Mutex::new(Some(confirm_tx)));
    let task_notify = confirm.clone();
    let trace = outbound::timing::current();
    let driver_trace = trace.clone();
    let tracker = outbound::submission::Tracker::inherited();
    let wakers = Arc::new(OpenWakers::default());
    let driver_wakers = wakers.clone();
    let task = tokio::spawn(async move {
        let confirm = head.confirm(&mut reader, |draining| {
            let mut upload = driver_upload.lock().unwrap();
            upload.can_switch = !draining;
            upload.paused = draining;
            drop(upload);
            driver_wakers.wake_all();
        });
        let result = if let Some(trace) = &driver_trace {
            trace.scope(tracker.scope(confirm)).await
        } else {
            tracker.scope(confirm).await
        };
        let result = match result {
            Ok(confirmed) => {
                std::future::poll_fn(|cx| Poll::Ready(driver_upload.lock().unwrap().confirmed(cx)))
                    .await
                    .map(|flush| (confirmed, flush))
                    .map_err(|error| OpenError {
                        submission: super::super::carrier::Submission::Confirmed,
                        error,
                        remote_reported: false,
                    })
            }
            Err(error) => Err(error),
        };
        match result {
            Ok((confirmed, flush)) => {
                // Send the ownership of the receive half first. A canceled
                // application cannot leave the transport alive in this task.
                if result_tx.send(Ok((reader, confirmed, flush))).is_ok() {
                    notify(&task_notify, Ok(()));
                }
            }
            Err(error) => {
                if !error.remote_reported
                    && let Some(trace) = &driver_trace
                {
                    trace.link_lost(&error.error);
                }
                notify(&task_notify, Err(copy_error(&error.error)));
                let _ = result_tx.send(Err(error));
            }
        }
        // A oneshot remembers only its last poller's waker. That operation
        // may have been canceled while the other direction is backpressured.
        driver_wakers.wake_all();
    });
    let receipt = Arc::new(FlowCompletion::default());
    let info = ConnectionInfo::new(source != CarrierSource::Cold, Default::default())
        .with_initial_upload_consumed(consumed != 0)
        .with_relay_buffer_size(crate::RELAY_BUFFER)
        .with_flow_completion(receipt.clone())
        .with_remote_confirm(confirm_rx);
    Connected {
        info,
        io: Box::new(PendingFlow {
            receipt,
            trace,
            quality_reporter: outbound::quality::current_reporter(),
            ktls_pipe_size,
            tcp_not_sent_lowat,
            wakers,
            stage: Stage::Opening(Opening {
                upload,
                result,
                task,
                notify: confirm,
                owner: Some(owner),
            }),
        }),
    }
}

impl PendingFlow {
    fn error(&mut self, error: io::Error) -> io::Error {
        if let Stage::Opening(opening) = &self.stage {
            if notify(&opening.notify, Err(copy_error(&error)))
                && let Some(trace) = &self.trace
            {
                trace.link_lost(&error);
            }
        }
        self.wake_both();
        self.stage = Stage::Failed(copy_error(&error));
        error
    }
    fn wake_both(&mut self) {
        self.wakers.wake_all();
    }
    fn poll_confirmation(&mut self, cx: &mut Context<'_>, read: bool) -> Poll<io::Result<()>> {
        if matches!(self.stage, Stage::Opening(_)) {
            self.wakers.register(read, cx.waker());
        }
        let Stage::Opening(opening) = &mut self.stage else {
            return match &self.stage {
                Stage::Ready(_) => Poll::Ready(Ok(())),
                Stage::Failed(error) => Poll::Ready(Err(copy_error(error))),
                _ => unreachable!(),
            };
        };
        let result = ready!(Pin::new(&mut opening.result).poll(cx));
        match result {
            Ok(Ok((reader, confirmed, flush))) => {
                let mut upload = opening.upload.lock().unwrap();
                let stream = reader.unsplit(upload.writer.take().unwrap());
                let mut opened = confirmed.into_flow(stream, upload.records.take());
                opened.flow.resume_early_upload(
                    upload.accepted,
                    std::mem::take(&mut upload.pending),
                    upload.offset,
                    upload.end,
                    upload.padding,
                );
                opened.flow.flush_early = flush;
                drop(upload);
                let pooled = opening.owner.take().expect("opening owner").attach(opened);
                self.stage = Stage::Ready(ManagedFlow {
                    trace: self.trace.clone(),
                    quality_reporter: self.quality_reporter.clone(),
                    trailer_reported: false,
                    ktls_pipe_size: self.ktls_pipe_size,
                    tcp_not_sent_lowat: self.tcp_not_sent_lowat,
                    opened: Some(pooled),
                    receipt: self.receipt.clone(),
                });
                self.wake_both();
                Poll::Ready(Ok(()))
            }
            Ok(Err(error)) => {
                // The driver has already recorded valid remote refusals and
                // sent the confirmation result. Do not recategorize them.
                let error = error.error;
                self.stage = Stage::Failed(copy_error(&error));
                self.wake_both();
                Poll::Ready(Err(error))
            }
            Err(_) => Poll::Ready(Err(self.error(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Wire response driver canceled",
            )))),
        }
    }
    #[cfg(target_os = "linux")]
    pub(super) fn offload_state(&self) -> Option<(usize, bool, Option<u32>)> {
        let pipe = self.ktls_pipe_size?;
        Some((
            pipe,
            match &self.stage {
                Stage::Ready(managed) => managed
                    .opened
                    .as_ref()
                    .is_some_and(|opened| opened.opened.flow.ready_raw()),
                _ => false,
            },
            self.tcp_not_sent_lowat,
        ))
    }
    #[cfg(target_os = "linux")]
    pub(super) fn take_raw(self) -> io::Result<BoxStream> {
        let Stage::Ready(mut managed) = self.stage else {
            return Err(invalid("Wire pending raw boundary"));
        };
        managed
            .opened
            .take()
            .ok_or_else(|| invalid("Wire pending raw ownership"))?
            .opened
            .flow
            .into_raw()
            .map_err(|_| invalid("Wire pending raw state"))
    }
}
impl AsyncRead for PendingFlow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Stage::Opening(opening) = &mut self.stage {
            let flush_res = {
                let mut upload = opening.upload.lock().unwrap();
                if !upload.pending.is_empty() && !upload.paused {
                    Some(upload.flush_pending(cx))
                } else {
                    None
                }
            };
            if let Some(Poll::Ready(Err(error))) = flush_res {
                return Poll::Ready(Err(self.error(error)));
            }
        }
        ready!(self.poll_confirmation(cx, true))?;
        let Stage::Ready(managed) = &mut self.stage else {
            unreachable!()
        };
        Pin::new(managed).poll_read(cx, buf)
    }
}
impl AsyncWrite for PendingFlow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(result) = self.poll_confirmation(cx, false) {
            result?;
            let Stage::Ready(managed) = &mut self.stage else {
                unreachable!()
            };
            return Pin::new(managed).poll_write(cx, buf);
        }
        let Stage::Opening(opening) = &mut self.stage else {
            unreachable!()
        };
        let result = opening.upload.lock().unwrap().poll_write(cx, buf);
        match result {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.error(error))),
            result => result,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(result) = self.poll_confirmation(cx, false) {
            result?;
            let Stage::Ready(managed) = &mut self.stage else {
                unreachable!()
            };
            return Pin::new(managed).poll_flush(cx);
        }
        let Stage::Opening(opening) = &mut self.stage else {
            unreachable!()
        };
        let result = opening.upload.lock().unwrap().poll_flush(cx);
        match result {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.error(error))),
            result => result,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(result) = self.poll_confirmation(cx, false) {
            result?;
            let Stage::Ready(managed) = &mut self.stage else {
                unreachable!()
            };
            return Pin::new(managed).poll_shutdown(cx);
        }
        let Stage::Opening(opening) = &mut self.stage else {
            unreachable!()
        };
        let result = opening.upload.lock().unwrap().poll_shutdown(cx);
        match result {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.error(error))),
            result => result,
        }
    }
}
