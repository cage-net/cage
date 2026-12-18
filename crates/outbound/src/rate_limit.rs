//! Shared payload rate limiting: TCP and UDP draw from the same per-direction budget; usable per outbound or per user with in-place rate updates.
pub use config_model::RateLimit;

use crate::{
    BoxStream, Connected, Connecting, ConnectingWithInfo, Datagrams, Exit, Io, Outbound, Target,
    UdpConnecting,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

const CHUNK: usize = 16 * 1024;

type Limit = Option<Arc<Bucket>>;

struct Credit {
    tokens: f64,
    updated: Instant,
    rate: u64,
}

/// Accumulates at most 20 ms of credit, capped at one read/write chunk; does not reserve quota per connection.
struct Bucket {
    rate: std::sync::atomic::AtomicU64,
    credit: Mutex<Credit>,
}

impl Bucket {
    fn new(rate: u64) -> Limit {
        let capacity = (rate as f64 * 0.02).clamp(1.0, CHUNK as f64);
        Some(Arc::new(Self {
            rate: std::sync::atomic::AtomicU64::new(rate),
            credit: Mutex::new(Credit {
                tokens: capacity,
                rate,
                updated: Instant::now(),
            }),
        }))
    }

    fn take(&self, wanted: usize) -> Result<usize, Duration> {
        let rate = self.rate.load(std::sync::atomic::Ordering::Relaxed);
        if rate == 0 {
            return Ok(wanted);
        }
        let capacity = (rate as f64 * 0.02).clamp(1.0, CHUNK as f64);
        let mut credit = self.credit.lock().unwrap();
        let now = Instant::now();
        if credit.rate != rate {
            credit.tokens = credit.tokens.min(capacity);
            credit.updated = now;
            credit.rate = rate;
        }
        credit.tokens = (credit.tokens
            + now.duration_since(credit.updated).as_secs_f64() * rate as f64)
            .min(capacity);
        credit.updated = now;
        let count = wanted.min(CHUNK).min(credit.tokens as usize);
        if count == 0 && wanted != 0 {
            return Err(Duration::from_secs_f64(
                ((1.0 - credit.tokens) / rate as f64).max(0.001),
            ));
        }
        credit.tokens -= count as f64;
        Ok(count)
    }

    fn refund(&self, count: usize) {
        let rate = self.rate.load(std::sync::atomic::Ordering::Relaxed);
        let capacity = (rate as f64 * 0.02).clamp(1.0, CHUNK as f64);
        if count != 0 && rate != 0 {
            let mut credit = self.credit.lock().unwrap();
            credit.tokens = (credit.tokens + count as f64).min(capacity);
        }
    }
}

pub struct Limited {
    inner: Arc<dyn Outbound>,
    limiter: Arc<RateLimiter>,
}
#[derive(Clone)]
pub struct RateLimiter {
    upload: Limit,
    download: Limit,
}
impl RateLimiter {
    pub fn new(limit: RateLimit) -> Self {
        Self {
            upload: Bucket::new(limit.upload),
            download: Bucket::new(limit.download),
        }
    }
    pub fn update(&self, limit: RateLimit) {
        self.upload
            .as_ref()
            .unwrap()
            .rate
            .store(limit.upload, std::sync::atomic::Ordering::Relaxed);
        self.download
            .as_ref()
            .unwrap()
            .rate
            .store(limit.download, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn stream(&self, inner: BoxStream) -> BoxStream {
        Box::new(LimitedStream {
            inner,
            upload: Direction::new(self.upload.clone()),
            download: Direction::new(self.download.clone()),
        })
    }

    pub fn datagrams(&self, inner: Box<dyn Datagrams>) -> Box<dyn Datagrams> {
        Box::new(LimitedDatagrams {
            inner,
            upload: self.upload.clone(),
            download: self.download.clone(),
            pending: tokio::sync::Mutex::new(None),
        })
    }
}

impl Limited {
    pub fn with_limiter(inner: Arc<dyn Outbound>, limiter: Arc<RateLimiter>) -> Self {
        Self { inner, limiter }
    }
    pub fn new(inner: Arc<dyn Outbound>, limit: RateLimit) -> Self {
        Self {
            inner,
            limiter: Arc::new(RateLimiter::new(limit)),
        }
    }
    fn stream(&self, inner: BoxStream) -> BoxStream {
        self.limiter.stream(inner)
    }
    fn datagrams(&self, inner: Box<dyn Datagrams>) -> Box<dyn Datagrams> {
        self.limiter.datagrams(inner)
    }
}

impl Outbound for Limited {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move { Ok(self.connect_tcp_with_info(target, exit).await?.io) })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            let Connected { io, info } = self.inner.connect_tcp_with_info(target, exit).await?;
            Ok(Connected {
                io: self.stream(io),
                info,
            })
        })
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial_upload: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            let Connected { io, info } = self
                .inner
                .connect_tcp_with_initial(target, exit, initial_upload)
                .await?;
            Ok(Connected {
                io: self.stream(io),
                info,
            })
        })
    }

    fn connect_udp_target<'a>(
        &'a self, target: &'a Target, exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let Connected { io, info } = self.inner.connect_udp_target(target, exit).await?;
            Ok(Connected { io: self.datagrams(io), info })
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { Ok(self.udp_session_with_info(exit).await?.io) })
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let Connected { io, info } = self.inner.udp_session_with_info(exit).await?;
            Ok(Connected {
                io: self.datagrams(io),
                info,
            })
        })
    }
}

struct Direction {
    bucket: Limit,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl Direction {
    fn new(bucket: Limit) -> Self {
        Self {
            bucket,
            sleep: None,
        }
    }

    fn poll_take(&mut self, cx: &mut Context<'_>, wanted: usize) -> Poll<usize> {
        let Some(bucket) = &self.bucket else {
            return Poll::Ready(wanted);
        };
        if wanted == 0 {
            return Poll::Ready(0);
        }
        if let Some(sleep) = &mut self.sleep {
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
        match bucket.take(wanted) {
            Ok(count) => Poll::Ready(count),
            Err(wait) => {
                let deadline = Instant::now() + wait;
                let sleep = self
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
                sleep.as_mut().reset(deadline);
                let _ = sleep.as_mut().poll(cx);
                Poll::Pending
            }
        }
    }

    fn refund(&self, count: usize) {
        if let Some(bucket) = &self.bucket {
            bucket.refund(count);
        }
    }
}

struct LimitedStream {
    inner: BoxStream,
    upload: Direction,
    download: Direction,
}

#[cfg(target_os = "linux")]
pub fn relay_inner(stream: &dyn crate::Stream) -> &dyn crate::Stream {
    match (stream as &dyn std::any::Any).downcast_ref::<LimitedStream>() {
        Some(limited) => relay_inner(&*limited.inner),
        None => stream,
    }
}

#[cfg(target_os = "linux")]
pub fn relay_inner_mut(stream: &mut BoxStream) -> &mut BoxStream {
    if (&**stream as &dyn std::any::Any).is::<LimitedStream>() {
        let limited = (&mut **stream as &mut dyn std::any::Any).downcast_mut::<LimitedStream>().unwrap();
        return relay_inner_mut(&mut limited.inner);
    }
    stream
}

/// Per-direction access to the same token buckets used by the userspace stream.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub struct RelayRate(Vec<Direction>);

#[cfg(target_os = "linux")]
impl RelayRate {
    pub fn for_stream(mut stream: &dyn crate::Stream) -> (Self, Self) {
        let (mut read, mut write) = (Vec::new(), Vec::new());
        while let Some(limited) = (stream as &dyn std::any::Any).downcast_ref::<LimitedStream>() {
            read.push(Direction::new(limited.download.bucket.clone()));
            write.push(Direction::new(limited.upload.bucket.clone()));
            stream = &*limited.inner;
        }
        (Self(read), Self(write))
    }

    pub fn poll<T>(
        &mut self,
        cx: &mut Context<'_>,
        len: usize,
        operation: impl FnOnce(&mut Context<'_>, usize) -> Poll<io::Result<T>>,
        transferred: impl Fn(&T) -> usize,
    ) -> Poll<io::Result<T>> {
        fn apply<T>(
            directions: &mut [Direction], cx: &mut Context<'_>, len: usize,
            operation: impl FnOnce(&mut Context<'_>, usize) -> Poll<io::Result<T>>,
            transferred: &impl Fn(&T) -> usize,
        ) -> Poll<io::Result<T>> {
            let Some((direction, rest)) = directions.split_first_mut() else {
                return operation(cx, len);
            };
            let granted = std::task::ready!(direction.poll_take(cx, len));
            let result = apply(rest, cx, granted, operation, transferred);
            let used = match &result {
                Poll::Ready(Ok(value)) => transferred(value),
                _ => 0,
            };
            direction.refund(granted - used);
            result
        }
        apply(&mut self.0, cx, len, operation, &transferred)
    }
}

impl AsyncRead for LimitedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.download.bucket.is_none() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let count = std::task::ready!(this.download.poll_take(cx, buf.remaining()));
        let mut limited = ReadBuf::new(buf.initialize_unfilled_to(count));
        let result = Pin::new(&mut this.inner).poll_read(cx, &mut limited);
        let read = limited.filled().len();
        this.download.refund(count - read);
        buf.advance(read);
        result
    }
}

impl AsyncWrite for LimitedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let count = std::task::ready!(this.upload.poll_take(cx, buf.len()));
        let result = Pin::new(&mut this.inner).poll_write(cx, &buf[..count]);
        let written = match &result {
            Poll::Ready(Ok(count)) => *count,
            _ => 0,
        };
        this.upload.refund(count - written);
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct PendingDatagram {
    target: Target,
    payload: Vec<u8>,
    paid: usize,
}

struct LimitedDatagrams {
    inner: Box<dyn Datagrams>,
    upload: Limit,
    download: Limit,
    // Retain the received datagram and already-paid credit so cancelling the wait neither drops packets nor double-charges.
    pending: tokio::sync::Mutex<Option<PendingDatagram>>,
}

async fn charge(bucket: &Bucket, size: usize, paid: &mut usize) {
    while *paid < size {
        match bucket.take(size - *paid) {
            Ok(count) => *paid += count,
            Err(wait) => tokio::time::sleep(wait).await,
        }
    }
}

/// Refunds charged credit if cancelled before calling the inner session; a single refund never exceeds bucket capacity.
struct Debit<'a> {
    bucket: &'a Bucket,
    paid: usize,
}
impl Drop for Debit<'_> {
    fn drop(&mut self) {
        self.bucket.refund(self.paid);
    }
}

impl Datagrams for LimitedDatagrams {
    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        self.inner.shutdown_send()
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if let Some(bucket) = &self.upload {
                let mut debit = Debit { bucket, paid: 0 };
                charge(bucket, payload.len(), &mut debit.paid).await;
                debit.paid = 0;
            }
            self.inner.send_to(target, payload).await
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let Some(bucket) = &self.download else {
                return self.inner.recv_from().await;
            };
            let mut pending = self.pending.lock().await;
            if pending.is_none() {
                let (target, payload) = self.inner.recv_from().await?;
                *pending = Some(PendingDatagram {
                    target,
                    payload,
                    paid: 0,
                });
            }
            let packet = pending.as_mut().unwrap();
            charge(bucket, packet.payload.len(), &mut packet.paid).await;
            let packet = pending.take().unwrap();
            Ok((packet.target, packet.payload))
        })
    }

    fn mtu(&self) -> Option<usize> {
        self.inner.mtu()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Echo;
    struct EchoDatagrams {
        sender: tokio::sync::mpsc::UnboundedSender<(Target, Vec<u8>)>,
        receiver: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Target, Vec<u8>)>>,
    }

    impl Outbound for Echo {
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> Connecting<'a> {
            Box::pin(async {
                let (client, server) = tokio::io::duplex(65536);
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(server);
                    tokio::io::copy(&mut read, &mut write).await.unwrap();
                    write.shutdown().await.unwrap();
                });
                Ok(Box::new(client) as BoxStream)
            })
        }
        fn connect_tcp_with_info<'a>(
            &'a self,
            target: &'a Target,
            exit: Exit,
        ) -> ConnectingWithInfo<'a, BoxStream> {
            Box::pin(async move {
                Ok(Connected {
                    io: self.connect_tcp(target, exit).await?,
                    info: crate::ConnectionInfo::new(true, Arc::default()),
                })
            })
        }
        fn udp_session<'a>(&'a self, _: Exit) -> UdpConnecting<'a> {
            Box::pin(async {
                let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
                Ok(Box::new(EchoDatagrams {
                    sender,
                    receiver: tokio::sync::Mutex::new(receiver),
                }) as Box<dyn Datagrams>)
            })
        }
    }
    impl Datagrams for EchoDatagrams {
        fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
            Box::pin(async move {
                self.sender
                    .send((target.clone(), payload.to_vec()))
                    .unwrap();
                Ok(())
            })
        }
        fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
            Box::pin(async move { Ok(self.receiver.lock().await.recv().await.unwrap()) })
        }
        fn mtu(&self) -> Option<usize> {
            Some(1280)
        }
    }
    fn target() -> Target {
        Target {
            host: "test.invalid".into(),
            port: 80,
        }
    }
    fn limited(upload: u64, download: u64) -> Limited {
        Limited::new(Arc::new(Echo), RateLimit { upload, download })
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn kernel_relay_keeps_live_directional_limits() {
        async fn grant(rate: &mut RelayRate) -> usize {
            std::future::poll_fn(|cx| {
                rate.poll(cx, 1024, |_, allowed| Poll::Ready(Ok(allowed)), |n| *n)
            }).await.unwrap()
        }
        let limiter = RateLimiter::new(RateLimit::default());
        let stream = limiter.stream(Box::new(tokio::io::empty()));
        let (mut download, mut upload) = RelayRate::for_stream(&*stream);
        assert_eq!(grant(&mut upload).await, 1024);
        limiter.update(RateLimit { upload: 1000, download: 0 });
        assert_eq!(grant(&mut download).await, 1024);
        assert!(grant(&mut upload).await <= 20);
        limiter.update(RateLimit::default());
        assert_eq!(grant(&mut upload).await, 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_connections_and_udp_share_one_upload_budget() {
        let node = limited(10000, 0);
        let target = target();
        let mut a = node.connect_tcp(&target, Exit::default()).await.unwrap();
        let mut b = node.connect_tcp(&target, Exit::default()).await.unwrap();
        let udp = node.udp_session(Exit::default()).await.unwrap();
        let data = vec![7; 2000];
        let start = Instant::now();
        let (a_result, b_result, udp_result) = tokio::join!(
            a.write_all(&data),
            b.write_all(&data),
            udp.send_to(&target, &data)
        );
        a_result.unwrap();
        b_result.unwrap();
        udp_result.unwrap();
        assert!(
            start.elapsed() >= Duration::from_millis(580),
            "{:?}",
            start.elapsed()
        );
        assert!(start.elapsed() < Duration::from_millis(650));
        let mut reply = vec![0; data.len()];
        a.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, data);
        b.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, data);
        assert_eq!(udp.recv_from().await.unwrap(), (target, data));
    }

    #[tokio::test(start_paused = true)]
    async fn download_is_shared_but_directions_and_nodes_are_independent() {
        let node = limited(0, 10000);
        let other = limited(0, 10000);
        let target = target();
        let Connected { mut io, info } = node
            .connect_tcp_with_info(&target, Exit::default())
            .await
            .unwrap();
        assert!(info.reused());
        let udp = node.udp_session(Exit::default()).await.unwrap();
        assert_eq!(udp.mtu(), Some(1280));
        let data = vec![3; 2000];
        let start = Instant::now();
        io.write_all(&data).await.unwrap();
        udp.send_to(&target, &data).await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        let mut reply = vec![0; data.len()];
        let (read, packet) = tokio::join!(io.read_exact(&mut reply), udp.recv_from());
        read.unwrap();
        assert_eq!(reply, data);
        assert_eq!(packet.unwrap().1, data);
        assert!(start.elapsed() >= Duration::from_millis(380));
        assert!(start.elapsed() < Duration::from_millis(450));
        // The other node consumed no credit and did not accumulate beyond bucket capacity while idle.
        assert_eq!(
            other
                .limiter
                .download
                .as_ref()
                .unwrap()
                .take(CHUNK)
                .unwrap(),
            200
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_udp_receive_keeps_packet_and_paid_credit() {
        let node = limited(0, 100);
        let target = target();
        let udp = node.udp_session(Exit::default()).await.unwrap();
        let data = vec![9; 100];
        udp.send_to(&target, &data).await.unwrap();
        let start = Instant::now();
        for _ in 0..3 {
            assert!(
                tokio::time::timeout(Duration::from_millis(100), udp.recv_from())
                    .await
                    .is_err()
            );
        }
        assert_eq!(udp.recv_from().await.unwrap(), (target, data));
        assert!(start.elapsed() >= Duration::from_millis(980));
        assert!(start.elapsed() < Duration::from_millis(1050));
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_udp_send_refunds_credit_without_sending() {
        let node = limited(100, 0);
        let target = target();
        let udp = node.udp_session(Exit::default()).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), udp.send_to(&target, &[0; 100]))
                .await
                .is_err()
        );
        udp.send_to(&target, b"ok").await.unwrap();
        assert_eq!(udp.recv_from().await.unwrap().1, b"ok");
    }

    #[tokio::test(start_paused = true)]
    async fn partial_and_pending_tcp_io_refund_unused_credit() {
        let (inner, mut peer) = tokio::io::duplex(4);
        let node = limited(1000, 1000);
        let mut stream = node.stream(Box::new(inner));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &[1; 8]),
            Poll::Ready(Ok(4))
        ));
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, &[1; 8])
                .is_pending()
        );
        assert_eq!(node.limiter.upload.as_ref().unwrap().take(100).unwrap(), 16);
        let mut bytes = [0; 8];
        let mut read = ReadBuf::new(&mut bytes);
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut read)
                .is_pending()
        );
        assert_eq!(
            node.limiter.download.as_ref().unwrap().take(100).unwrap(),
            20
        );
        peer.read_exact(&mut bytes[..4]).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn limited_stream_preserves_half_close_and_payload() {
        let node = limited(10000, 20000);
        let mut stream = node.connect_tcp(&target(), Exit::default()).await.unwrap();
        let payload = vec![37; 4000];
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    }
}
