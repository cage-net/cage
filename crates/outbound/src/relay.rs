//! Bidirectional stream relay and activity tracking, supporting half-close idle timeouts and in-kernel relay progress monitoring.

use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::{Instant, Sleep},
};

/// Default buffer size for bidirectional userspace relay, matching legacy behavior.
pub const DEFAULT_BUFFER: usize = 32 * 1024;

static BUFFER_BYTES: AtomicU64 = AtomicU64::new(0);

pub fn buffer_bytes() -> u64 {
    BUFFER_BYTES.load(Ordering::Relaxed)
}

/// Capacity of fixed relay buffers. Updated only on allocation and drop, not per read/write.
pub struct BufferMemory(u64);

impl BufferMemory {
    pub fn new(capacity: usize) -> Self {
        let bytes = capacity as u64;
        BUFFER_BYTES.fetch_add(bytes, Ordering::Relaxed);
        Self(bytes)
    }
}

impl Drop for BufferMemory {
    fn drop(&mut self) {
        BUFFER_BYTES.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// Idle reclamation timeout when one direction has closed and the remaining direction makes no progress.
pub const HALF_CLOSE_IDLE: Duration = Duration::from_secs(60);

/// Timestamp of the most recent stream or datagram activity, used for idle reclamation and over-limit eviction.
pub struct Activity {
    since: Instant,
    elapsed_ms: AtomicU64,
}

impl Default for Activity {
    fn default() -> Self {
        Self::new()
    }
}

impl Activity {
    pub fn new() -> Self {
        Self {
            since: Instant::now(),
            elapsed_ms: AtomicU64::new(0),
        }
    }

    pub fn touch(&self) {
        let elapsed = self.since.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        self.elapsed_ms.store(elapsed, Ordering::Relaxed);
    }

    pub fn last(&self) -> Instant {
        self.since + Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
    }

    pub async fn wait_idle(&self, idle: Duration) {
        loop {
            let last = self.last();
            tokio::time::sleep_until(last + idle).await;
            if self.last() <= last {
                return;
            }
        }
    }
}

/// Tracks bytes relayed in one direction and last activity time, waking half-close waiters on progress.
#[derive(Default)]
pub struct Progress {
    bytes: AtomicU64,
    activity: Activity,
    notify: Notify,
}

impl Progress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, bytes: usize) {
        if bytes > 0 {
            self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
            self.activity.touch();
            self.notify.notify_waiters();
        }
    }

    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    pub fn last(&self) -> Instant {
        self.activity.last()
    }
}

/// Wraps an `AsyncRead` to record payload bytes actually read into [`Progress`].
pub struct ProgressReader<'a, R> {
    inner: R,
    progress: &'a Progress,
}

impl<'a, R> ProgressReader<'a, R> {
    pub fn new(inner: R, progress: &'a Progress) -> Self {
        Self { inner, progress }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ProgressReader<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.progress.record(buf.filled().len() - before);
        }
        result
    }
}

/// Waits for the remaining direction to finish after the peer half-closes; terminates and returns bytes relayed if no progress occurs for `idle`.
pub async fn finish_half_closed<F>(
    fut: F,
    progress: &Progress,
    idle: Duration,
) -> io::Result<u64>
where
    F: Future<Output = io::Result<u64>>,
{
    tokio::pin!(fut);
    let baseline = Instant::now();
    let sleep = tokio::time::sleep(idle);
    tokio::pin!(sleep);
    loop {
        let notified = progress.notify.notified();
        tokio::pin!(notified);
        // Register the notification before computing the deadline so progress signals are not missed before resetting the timer.
        notified.as_mut().enable();
        let deadline = progress.last().max(baseline) + idle;
        if Instant::now() >= deadline {
            return Ok(progress.bytes());
        }
        sleep.as_mut().reset(deadline);
        tokio::select! {
            biased;
            result = &mut fut => return result,
            _ = &mut notified => continue,
            _ = &mut sleep => {
                if progress.last().max(baseline) + idle <= Instant::now() {
                    return Ok(progress.bytes());
                }
            }
        }
    }
}

/// Relays two streams bidirectionally using the default buffer size and half-close idle timeout.
pub async fn copy_bidirectional<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_bidirectional_with_timeout(a, b, DEFAULT_BUFFER, DEFAULT_BUFFER, HALF_CLOSE_IDLE).await
}

/// Relays two streams bidirectionally, preserving full-duplex idle and normal half-close semantics while reclaiming the relay if no data progresses for `half_close_idle` after EOF in either direction.
pub async fn copy_bidirectional_with_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    a_to_b_buf: usize,
    b_to_a_buf: usize,
    half_close_idle: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    match copy_bidirectional_until(a, b, a_to_b_buf, b_to_a_buf, half_close_idle, |_, _| false).await? {
        RelayOutcome::Complete(counts) | RelayOutcome::HalfCloseTimeout(counts) => Ok(counts),
        RelayOutcome::Paused => unreachable!("this relay does not request a pause"),
    }
}

pub enum RelayOutcome {
    Complete((u64, u64)),
    /// One direction ended, but the other did not finish before its idle deadline.
    HalfCloseTimeout((u64, u64)),
    /// All bytes already read have been written and flushed. Both directions are still open.
    Paused,
}

pub async fn copy_bidirectional_until<A, B>(
    a: &mut A,
    b: &mut B,
    a_to_b_buf: usize,
    b_to_a_buf: usize,
    half_close_idle: Duration,
    should_pause: impl Fn(&A, &B) -> bool,
) -> io::Result<RelayOutcome>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut a_to_b = TransferState::new(a_to_b_buf);
    let mut b_to_a = TransferState::new(b_to_a_buf);
    let mut deadline: Option<Instant> = None;
    let mut sleep: Option<Pin<Box<Sleep>>> = None;

    poll_fn(|cx| {
        let both_open = !a_to_b.is_half_closed() && !b_to_a.is_half_closed();
        let pause = both_open && should_pause(a, b);
        let (ab_res, ab_progress) = a_to_b.poll_transfer(cx, a, b, pause);
        if let Poll::Ready(Err(err)) = ab_res {
            return Poll::Ready(Err(err));
        }
        let (ba_res, ba_progress) = b_to_a.poll_transfer(cx, b, a, pause);
        if let Poll::Ready(Err(err)) = ba_res {
            return Poll::Ready(Err(err));
        }
        if a_to_b.is_done() && b_to_a.is_done() {
            return Poll::Ready(Ok(RelayOutcome::Complete((a_to_b.transferred(), b_to_a.transferred()))));
        }

        if a_to_b.is_half_closed() || b_to_a.is_half_closed() {
            if half_close_idle.is_zero() && deadline.is_none() {
                return Poll::Ready(Ok(RelayOutcome::HalfCloseTimeout((a_to_b.transferred(), b_to_a.transferred()))));
            }
            if deadline.is_none() || ab_progress || ba_progress {
                let next = Instant::now() + half_close_idle;
                deadline = Some(next);
                match &mut sleep {
                    Some(timer) => timer.as_mut().reset(next),
                    None => sleep = Some(Box::pin(tokio::time::sleep_until(next))),
                }
            }
            if let Some(timer) = &mut sleep
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(Ok(RelayOutcome::HalfCloseTimeout((a_to_b.transferred(), b_to_a.transferred()))));
            }
        } else if pause {
            if a_to_b.is_drained() && b_to_a.is_drained() {
                return Poll::Ready(Ok(RelayOutcome::Paused));
            }
        } else if both_open && should_pause(a, b) {
            // A read or write above crossed a transport boundary without needing another wake.
            cx.waker().wake_by_ref();
        }

        Poll::Pending
    })
    .await
}

const LARGE_BUFFER: usize = 64 * 1024;
const LARGE_BUFFER_POOL_CAPACITY: usize = 16;
static LARGE_BUFFER_POOL: std::sync::Mutex<Vec<CopyAllocation>> = std::sync::Mutex::new(Vec::new());

struct CopyAllocation {
    bytes: Box<[u8]>,
    _memory: BufferMemory,
}

impl CopyAllocation {
    fn take(size: usize) -> Self {
        if size == LARGE_BUFFER
            && let Some(buffer) = LARGE_BUFFER_POOL.lock().unwrap().pop()
        {
            return buffer;
        }
        let bytes = vec![0; size.max(1)].into_boxed_slice();
        let memory = BufferMemory::new(bytes.len());
        Self { bytes, _memory: memory }
    }
}

struct CopyBuffer {
    read_done: bool,
    need_flush: bool,
    pos: usize,
    cap: usize,
    amt: u64,
    buf: CopyAllocation,
}

impl Drop for CopyBuffer {
    fn drop(&mut self) {
        if self.buf.bytes.len() == LARGE_BUFFER {
            let mut pool = LARGE_BUFFER_POOL.lock().unwrap();
            if pool.len() < LARGE_BUFFER_POOL_CAPACITY {
                let allocation = std::mem::replace(&mut self.buf, CopyAllocation {
                    bytes: Box::default(),
                    _memory: BufferMemory(0),
                });
                pool.push(allocation);
            }
        }
    }
}

impl CopyBuffer {
    fn new(size: usize) -> Self {
        Self {
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
            buf: CopyAllocation::take(size),
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        pause: bool,
    ) -> (Poll<io::Result<u64>>, bool)
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        let mut made_progress = false;
        loop {
            if self.pos == self.cap && !self.read_done {
                let mut read_buf = ReadBuf::new(&mut self.buf.bytes);
                let read = if pause { Poll::Pending } else { Pin::new(&mut *reader).poll_read(cx, &mut read_buf) };
                match read {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.pos = 0;
                            self.cap = n;
                            made_progress = true;
                        }
                    }
                    Poll::Ready(Err(err)) => return (Poll::Ready(Err(err)), made_progress),
                    Poll::Pending => {
                        if self.need_flush {
                            match Pin::new(&mut *writer).poll_flush(cx) {
                                Poll::Ready(Ok(())) => self.need_flush = false,
                                Poll::Ready(Err(err)) => {
                                    return (Poll::Ready(Err(err)), made_progress);
                                }
                                Poll::Pending => {}
                            }
                        }
                        return (Poll::Pending, made_progress);
                    }
                }
            }

            while self.pos < self.cap {
                let slice = &self.buf.bytes[self.pos..self.cap];
                match Pin::new(&mut *writer).poll_write(cx, slice) {
                    Poll::Ready(Ok(0)) => {
                        return (
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "write zero byte into writer",
                            ))),
                            made_progress,
                        );
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.amt += n as u64;
                        self.need_flush = true;
                        made_progress = true;
                    }
                    Poll::Ready(Err(err)) => return (Poll::Ready(Err(err)), made_progress),
                    Poll::Pending => {
                        if self.need_flush {
                            match Pin::new(&mut *writer).poll_flush(cx) {
                                Poll::Ready(Ok(())) => {
                                    self.need_flush = false;
                                    continue;
                                }
                                Poll::Ready(Err(err)) => {
                                    return (Poll::Ready(Err(err)), made_progress);
                                }
                                Poll::Pending => {}
                            }
                        }
                        return (Poll::Pending, made_progress);
                    }
                }
            }

            if self.pos == self.cap && self.read_done {
                if self.need_flush {
                    match Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(err)) => return (Poll::Ready(Err(err)), made_progress),
                        Poll::Pending => return (Poll::Pending, made_progress),
                    }
                }
                return (Poll::Ready(Ok(self.amt)), made_progress);
            }
        }
    }
}

enum TransferState {
    Running(CopyBuffer),
    ShuttingDown(u64),
    Done(u64),
}

impl TransferState {
    fn new(size: usize) -> Self {
        Self::Running(CopyBuffer::new(size))
    }

    fn is_done(&self) -> bool {
        matches!(self, Self::Done(_))
    }

    fn is_half_closed(&self) -> bool {
        match self {
            Self::Running(buf) => buf.read_done,
            Self::ShuttingDown(_) | Self::Done(_) => true,
        }
    }

    fn transferred(&self) -> u64 {
        match self {
            Self::Running(buf) => buf.amt,
            Self::ShuttingDown(total) | Self::Done(total) => *total,
        }
    }

    fn is_drained(&self) -> bool {
        matches!(self, Self::Running(buf) if buf.pos == buf.cap && !buf.need_flush)
    }

    fn poll_transfer<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        pause: bool,
    ) -> (Poll<io::Result<()>>, bool)
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        let mut progress = false;
        loop {
            match self {
                Self::Running(buf) => match buf.poll_copy(cx, reader, writer, pause) {
                    (Poll::Ready(Ok(total)), p) => {
                        progress |= p;
                        *self = Self::ShuttingDown(total);
                    }
                    (Poll::Ready(Err(err)), p) => return (Poll::Ready(Err(err)), progress | p),
                    (Poll::Pending, p) => return (Poll::Pending, progress | p),
                },
                Self::ShuttingDown(total) => match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        *self = Self::Done(*total);
                        return (Poll::Ready(Ok(())), progress);
                    }
                    Poll::Ready(Err(err)) => return (Poll::Ready(Err(err)), progress),
                    Poll::Pending => return (Poll::Pending, progress),
                },
                Self::Done(_) => return (Poll::Ready(Ok(())), progress),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test(start_paused = true)]
    async fn stalled_half_close_terminates_without_killing_active_or_duplex_idle_flows() {
        // A full-duplex connection without half-close must stay alive even when idle longer than the half-close timeout.
        let (mut client, mut c_side) = duplex(1024);
        let (mut u_side, mut upstream) = duplex(1024);
        let idle = Duration::from_secs(5);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_timeout(&mut c_side, &mut u_side, 1024, 1024, idle).await
        });

        tokio::time::advance(Duration::from_secs(12)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished(), "should not terminate due to idle while both ends remain open");

        // Client half-closes its write side; as long as the server keeps sending at intervals, the timer resets and data continues to be delivered.
        client.write_all(b"req").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = [0u8; 3];
        upstream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"req");

        let mut eof_probe = [0u8; 1];
        assert_eq!(upstream.read(&mut eof_probe).await.unwrap(), 0);

        for chunk in [&b"p1"[..], &b"p2"[..]] {
            tokio::time::advance(Duration::from_secs(3)).await;
            tokio::task::yield_now().await;
            upstream.write_all(chunk).await.unwrap();
            let mut back = [0u8; 2];
            client.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, chunk);
        }

        // Server stays silent without writing or closing after client half-close; relay should terminate after the half-close idle timeout.
        tokio::time::advance(Duration::from_secs(6)).await;
        let (up, down) = relay.await.unwrap().unwrap();
        assert_eq!((up, down), (3, 4));
    }
}
