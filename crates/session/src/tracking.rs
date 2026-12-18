use crate::{Active, Connection, SessionManager};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Ensures the connection record is finalized on task exit, cancellation, or failure so no stale active entry leaks.
pub struct SessionGuard<'a> {
    manager: &'a SessionManager,
    pub connection: Arc<Connection<Active>>,
    closed: bool,
}

impl<'a> SessionGuard<'a> {
    pub fn new(manager: &'a SessionManager, connection: Arc<Connection<Active>>) -> Self {
        Self {
            manager,
            connection,
            closed: false,
        }
    }

    pub fn finish(mut self, reason: &str) {
        self.closed = true;
        self.manager.close_active(self.connection.id, reason);
    }

    pub fn cancel(mut self) {
        self.closed = true;
        self.manager.close_cancelled(self.connection.id);
    }

    pub fn fail(mut self, reason: &str, error: impl Into<String>) {
        self.closed = true;
        self.manager.fail_active(self.connection.id, reason, error);
    }
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        if !self.closed {
            self.manager.close_abandoned(self.connection.id);
        }
    }
}

/// Wraps the application-side byte stream to count application payload only, avoiding double-counting upstream or IP packets.
pub struct TrackedStream<'a, S> {
    inner: S,
    session: Arc<Connection>,
    manager: &'a SessionManager,
}

impl<'a, S> TrackedStream<'a, S> {
    pub fn new(inner: S, session: Arc<Connection>, manager: &'a SessionManager) -> Self {
        Self {
            inner,
            session,
            manager,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.session
                .record_upload(&buf.filled()[before..], self.manager);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(bytes)) = result {
            self.session.record_download(bytes, self.manager);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConnectionMeta;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counts_application_payload_and_closes_on_task_drop() {
        let manager = SessionManager::default();
        let active = manager.create_active(
            flow::Transport::Tcp,
            ConnectionMeta::default(),
            "DIRECT",
            false,
        );
        let guard = SessionGuard::new(&manager, active.clone());
        let (app, mut client) = tokio::io::duplex(32);
        let mut tracked = TrackedStream::new(app, active.clone(), &manager);
        client.write_all(b"request").await.unwrap();
        let mut buffer = [0; 7];
        tracked.read_exact(&mut buffer).await.unwrap();
        tracked.write_all(b"reply").await.unwrap();
        let mut buffer = [0; 5];
        client.read_exact(&mut buffer).await.unwrap();
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.stats.total_upload_bytes, 7);
        assert_eq!(snapshot.stats.total_download_bytes, 5);
        assert!(snapshot.active[0].capabilities.can_close);
        assert!(manager.abort(active.id));
        assert!(active.is_cancelled());
        active.cancelled().await;
        drop(guard);
        let snapshot = manager.snapshot();
        assert!(snapshot.active.is_empty());
        assert_eq!(snapshot.closed.len(), 1);
        assert!(!snapshot.closed[0].capabilities.can_close);
        assert_eq!(snapshot.closed[0].upload_bytes, 7);
        assert_eq!(snapshot.closed[0].download_bytes, 5);
    }

    #[test]
    fn bypass_decision_does_not_claim_connection_lifetime_or_traffic() {
        let manager = SessionManager::default();
        manager.record_bypassed(flow::Transport::Tcp, ConnectionMeta::default());
        let snapshot = manager.snapshot();
        let decision = &snapshot.closed[0];
        assert_eq!(decision.status, "observed");
        assert!(decision.end_time.is_none());
        assert!(!decision.capabilities.can_close);
        assert!(!decision.capabilities.traffic);
        assert!(!decision.capabilities.lifecycle);
    }
}
