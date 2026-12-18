//! Upgraded byte streams are forwarded verbatim and counted; WebSocket messages are parsed out-of-band after writes. Tasks are owned by the originating HTTP connection.
use super::{
    Capture,
    proxy::{Error, now_ms},
    websocket::{self, Parser},
};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
    task::JoinSet,
};

#[derive(Default)]
struct Counters {
    upload: AtomicU64,
    download: AtomicU64,
    messages: Mutex<websocket::Pending>,
}
struct Recording {
    capture: Arc<Capture>,
    id: String,
    counters: Arc<Counters>,
    finished: bool,
}
impl Recording {
    fn publish(&self, state: Option<&str>, error: Option<String>) {
        self.capture.update(&self.id, |record| {
            if let Some(tunnel) = record.tunnel.as_mut() {
                tunnel.upload_bytes = self.counters.upload.load(Ordering::Relaxed);
                tunnel.download_bytes = self.counters.download.load(Ordering::Relaxed);
                self.counters.messages.lock().unwrap().publish(tunnel);
                if let Some(state) = state {
                    tunnel.state = state.into();
                    if state != "active" {
                        tunnel.finished_at = Some(now_ms());
                    }
                }
            }
            if error.is_some() {
                record.error = error;
            }
        });
    }
}
impl Drop for Recording {
    fn drop(&mut self) {
        if !self.finished {
            self.publish(Some("interrupted"), Some("tunnel interrupted".into()));
        }
    }
}
pub(super) struct Pending {
    client: Option<OnUpgrade>,
    upstream: Option<OnUpgrade>,
    recording: Recording,
    observe: Option<Observe>,
}
/// Message parsing parameters for WebSocket tunnels; CONNECT tunnels are not parsed.
pub(super) struct Observe {
    pub deflate: bool,
}
impl Pending {
    pub fn new(
        client: OnUpgrade,
        upstream: OnUpgrade,
        capture: Arc<Capture>,
        id: String,
        observe: Option<Observe>,
    ) -> Self {
        Self {
            client: Some(client),
            upstream: Some(upstream),
            recording: Recording {
                capture,
                id,
                counters: Arc::default(),
                finished: false,
            },
            observe,
        }
    }
    async fn run(mut self) {
        let result = self.transfer().await;
        self.recording.publish(
            Some(if result.is_ok() { "closed" } else { "failed" }),
            result.err().map(|error| error.to_string()),
        );
        self.recording.finished = true;
    }
    async fn transfer(&mut self) -> Result<(), Error> {
        let client = self.client.take().unwrap();
        let upstream = self.upstream.take().unwrap();
        let (client, upstream) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::try_join!(client, upstream)
        })
        .await??;
        self.recording.publish(Some("active"), None);
        let counters = self.recording.counters.clone();
        let parser = |upload| {
            self.observe
                .as_ref()
                .map(|observe| Parser::new(upload, observe.deflate))
        };
        let mut client = Counted {
            io: TokioIo::new(client),
            counters: counters.clone(),
            upload: false,
            parser: parser(false),
        };
        let mut upstream = Counted {
            io: TokioIo::new(upstream),
            counters,
            upload: true,
            parser: parser(true),
        };
        let relay = tokio::io::copy_bidirectional_with_sizes(
            &mut client,
            &mut upstream,
            32 * 1024,
            32 * 1024,
        );
        tokio::pin!(relay);
        let mut progress = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                result=&mut relay=>return result.map(|_|()).map_err(Into::into),
                _=progress.tick()=>self.recording.publish(None,None),
            }
        }
    }
}
/// Runs the originating HTTP driver concurrently with upgraded tunnels; HTTP/1 waits for tunnel completion after handoff, while HTTP/2 keeps serving other streams.
/// Dropping JoinSet cancels all child tasks so connection cancellation and scope updates leave no orphaned tasks.
pub(super) async fn drive(
    connection: impl Future<Output = Result<(), Error>>,
    mut pending: mpsc::Receiver<Pending>,
) -> Result<(), Error> {
    let mut tasks = JoinSet::new();
    let mut connection = Box::pin(connection);
    let result = loop {
        tokio::select! {
            result=&mut connection=>break result,
            Some(job)=pending.recv()=>{tasks.spawn(job.run());},
            _=tasks.join_next(), if !tasks.is_empty()=>(),
        }
    };
    // Drop the finished HTTP driver's upgrade sender so pending tunnels do not wait on a stale upgrade notification.
    drop(connection);
    while let Ok(job) = pending.try_recv() {
        tasks.spawn(job.run());
    }
    while tasks.join_next().await.is_some() {}
    result
}
struct Counted<T> {
    io: T,
    counters: Arc<Counters>,
    upload: bool,
    parser: Option<Parser>,
}
impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let result = Pin::new(&mut this.io).poll_write(cx, bytes);
        if let Poll::Ready(Ok(count)) = result {
            if let Some(parser) = this.parser.as_mut() {
                parser.feed(&bytes[..count], &this.counters.messages);
            }
            (if this.upload {
                &this.counters.upload
            } else {
                &this.counters.download
            })
            .fetch_add(count as u64, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
