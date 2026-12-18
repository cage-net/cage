//! Assigns client endpoints to driver threads round-robin; an endpoint's driver, timers, and native UDP socket share the same runtime.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime};
use tokio::{runtime::Handle, sync::oneshot};

static POOL: Mutex<Weak<Pool>> = Mutex::new(Weak::new());

#[derive(Debug)]
struct Worker {
    handle: Handle,
    // Shut down the thread after the last endpoint drops; do not join, because the final reference may be dropped on the driver thread itself.
    _stop: oneshot::Sender<()>,
}

impl Worker {
    fn new(index: usize) -> io::Result<Self> {
        let (ready, receive) = std::sync::mpsc::sync_channel(1);
        let (stop, stopped) = oneshot::channel();
        std::thread::Builder::new()
            .name(format!("quic-driver-{index}"))
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        return;
                    }
                };
                if ready.send(Ok(runtime.handle().clone())).is_ok() {
                    runtime.block_on(async {
                        let _ = stopped.await;
                    });
                }
            })?;
        let handle = receive.recv().map_err(io::Error::other)??;
        Ok(Self {
            handle,
            _stop: stop,
        })
    }
}

#[derive(Debug)]
struct Pool {
    workers: Vec<Worker>,
    next: AtomicUsize,
}

impl Pool {
    fn new(threads: usize) -> io::Result<Self> {
        let workers = (0..threads).map(Worker::new).collect::<io::Result<_>>()?;
        Ok(Self {
            workers,
            next: AtomicUsize::new(0),
        })
    }

    fn assign(self: &Arc<Self>) -> Arc<ClientRuntime> {
        let index = self.next.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        Arc::new(ClientRuntime {
            pool: self.clone(),
            index,
        })
    }
}

/// Allocated once per endpoint. The pool is process-wide and released once all endpoints drop, independent of the caller runtime's lifetime.
#[derive(Debug)]
pub struct ClientRuntime {
    pool: Arc<Pool>,
    index: usize,
}

impl ClientRuntime {
    pub fn acquire() -> io::Result<Arc<Self>> {
        let mut shared = POOL
            .lock()
            .map_err(|_| io::Error::other("QUIC driver thread pool unavailable"))?;
        let pool = match shared.upgrade() {
            Some(pool) => pool,
            None => {
                let threads = std::thread::available_parallelism().map_or(1, usize::from);
                let pool = Arc::new(Pool::new(threads)?);
                *shared = Arc::downgrade(&pool);
                pool
            }
        };
        Ok(pool.assign())
    }

    fn handle(&self) -> &Handle {
        &self.pool.workers[self.index].handle
    }

    /// Native sockets must be registered on the driver runtime; otherwise packet receives still wake across the shared thread pool.
    pub fn wrap_socket(
        &self,
        socket: std::net::UdpSocket,
        dscp: Option<u8>,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let _guard = self.handle().enter();
        super::wrap_socket(socket, dscp)
    }
}

impl Runtime for ClientRuntime {
    fn new_timer(&self, time: Instant) -> Pin<Box<dyn AsyncTimer>> {
        let _guard = self.handle().enter();
        TokioRuntime.new_timer(time)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.handle().spawn(future);
    }

    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        self.wrap_socket(socket, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::IoSliceMut, task::Poll, time::Duration};

    async fn thread(runtime: Arc<ClientRuntime>) -> std::thread::ThreadId {
        let (send, recv) = oneshot::channel();
        runtime.clone().spawn(Box::pin(async move {
            let id = std::thread::current().id();
            let mut timer = runtime.new_timer(Instant::now() + Duration::from_millis(5));
            std::future::poll_fn(|cx| timer.as_mut().poll(cx)).await;
            assert_eq!(id, std::thread::current().id());
            let (child_send, child_recv) = oneshot::channel();
            runtime.spawn(Box::pin(async move {
                child_send.send(std::thread::current().id()).unwrap();
            }));
            assert_eq!(id, child_recv.await.unwrap());
            send.send(id).unwrap();
        }));
        tokio::time::timeout(Duration::from_secs(3), recv)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn endpoint_drivers_stay_together_and_endpoints_round_robin() {
        let pool = Arc::new(Pool::new(2).unwrap());
        let first = pool.assign();
        let second = pool.assign();
        let third = pool.assign();
        let caller = std::thread::current().id();
        let a = thread(first.clone()).await;
        let b = thread(second).await;
        assert_ne!(a, caller);
        assert_ne!(a, b);
        assert_eq!(a, thread(third).await);
        assert_eq!(a, thread(first).await);
    }

    #[test]
    fn socket_and_timer_survive_caller_runtime_shutdown() {
        let pool = Arc::new(Pool::new(1).unwrap());
        let runtime = pool.assign();
        let caller = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let socket = caller.block_on(async {
            runtime
                .wrap_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap(), Some(46))
                .unwrap()
        });
        drop(caller);
        let destination = socket.local_addr().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        runtime.clone().spawn(Box::pin(async move {
            let mut timer = runtime.new_timer(Instant::now() + Duration::from_secs(2));
            let mut bytes = [0; 128];
            let mut buffers = [IoSliceMut::new(&mut bytes)];
            let mut meta = [quinn::udp::RecvMeta::default()];
            let result = std::future::poll_fn(|cx| {
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                }
                socket.poll_recv(cx, &mut buffers, &mut meta)
            })
            .await;
            send.send(result.map(|_| bytes[..meta[0].len].to_vec()))
                .unwrap();
        }));
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .send_to(b"driver", destination)
            .unwrap();
        assert_eq!(
            recv.recv_timeout(Duration::from_secs(3)).unwrap().unwrap(),
            b"driver"
        );
    }

    #[tokio::test]
    async fn pool_is_shared_until_last_endpoint_releases_it() {
        let first = ClientRuntime::acquire().unwrap();
        let second = ClientRuntime::acquire().unwrap();
        assert!(Arc::ptr_eq(&first.pool, &second.pool));
        let weak = Arc::downgrade(&first.pool);
        drop(first);
        assert!(weak.upgrade().is_some());
        drop(second);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn last_endpoint_shutdown_stops_worker_tasks() {
        struct Stopped(std::sync::mpsc::Sender<()>);
        impl Drop for Stopped {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        let pool = Arc::new(Pool::new(1).unwrap());
        let runtime = pool.assign();
        let (started, ready) = std::sync::mpsc::channel();
        let (stopped, done) = std::sync::mpsc::channel();
        runtime.spawn(Box::pin(async move {
            let _stopped = Stopped(stopped);
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        }));
        ready.recv_timeout(Duration::from_secs(3)).unwrap();
        drop(pool);
        drop(runtime);
        done.recv_timeout(Duration::from_secs(3)).unwrap();
    }
}
