//! AnyTLS over TCP and TLS, with session reuse and UDP-over-TCP.
mod padding;
pub mod server;
mod session;
mod udp;
pub mod uri;

use outbound::{
    BoxStream, Connected, Connecting, ConnectingWithInfo, ConnectionInfo, Error, Exit, Outbound,
    Target, UdpConnecting,
};
use session::{OpenResult, Padding, Session};
use sha2::{Digest, Sha256};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::oneshot,
};
pub use transport::Tls;

#[derive(Debug, Clone)]
pub struct Config {
    pub server: Target,
    pub password: String,
    pub tls: Tls,
}

pub struct AnyTls {
    transport: transport::Client,
    password: [u8; 32],
    padding: Padding,
    pool: Arc<Pool>,
    multiplex: Option<session::mux::Pool>,
}

#[derive(Default)]
struct Pool {
    sequence: AtomicU64,
    idle: Mutex<Vec<Idle>>,
}

struct Idle {
    exit: Exit,
    sequence: u64,
    checkout: oneshot::Sender<oneshot::Sender<Session>>,
}

impl Pool {
    async fn take(&self, exit: Exit) -> Option<Session> {
        loop {
            let candidate = {
                let mut idle = self.idle.lock().unwrap();
                idle.retain(|entry| !entry.checkout.is_closed());
                let (index, _) = idle
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| entry.exit == exit)
                    .max_by_key(|(_, entry)| entry.sequence)?;
                idle.swap_remove(index)
            };
            let (sender, receiver) = oneshot::channel();
            if candidate.checkout.send(sender).is_ok() {
                if let Ok(session) = receiver.await {
                    return Some(session);
                }
            }
        }
    }

    fn recycle(&self, exit: Exit, mut session: Session) {
        let (checkout, request) = oneshot::channel();
        let mut idle = self.idle.lock().unwrap();
        idle.retain(|entry| !entry.checkout.is_closed());
        if idle.len() >= 32 {
            let (oldest, _) = idle
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.sequence)
                .unwrap();
            idle.swap_remove(oldest);
        }
        idle.push(Idle {
            exit,
            sequence: session.sequence,
            checkout,
        });
        tokio::spawn(async move {
            tokio::select! {
                response = request => {
                    if let Ok(response) = response {
                        let _ = response.send(session);
                    }
                }
                _ = session.idle() => {}
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            }
        });
    }
}

struct Stream {
    pipe: DuplexStream,
    error: Arc<Mutex<Option<io::Error>>>,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.pipe).poll_read(cx, buf))?;
        if buf.filled().len() == before {
            if let Some(error) = self.error.lock().unwrap().as_ref() {
                return Poll::Ready(Err(io::Error::new(error.kind(), error.to_string())));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

impl AnyTls {
    pub fn with_dialer(config: Config, dialer: Option<Arc<dyn Outbound>>) -> Result<Self, String> {
        Self::with_node_resolver(config, dialer, None)
    }

    pub fn with_node_resolver(
        config: Config,
        dialer: Option<Arc<dyn Outbound>>,
        node_resolver: Option<transport::NodeResolver>,
    ) -> Result<Self, String> {
        if config.password.is_empty() {
            return Err("Password cannot be empty".into());
        }
        Ok(Self {
            transport: transport::Client::with_node_resolver(
                config.server,
                Some(config.tls),
                transport::Transport::Tcp,
                dialer,
                node_resolver,
            )?,
            password: Sha256::digest(config.password.as_bytes()).into(),
            padding: Arc::default(),
            pool: Arc::default(),
            multiplex: None,
        })
    }

    /// Opt in to bounded concurrent TCP streams. UDP keeps its own sessions.
    pub fn with_max_streams(mut self, limit: usize) -> Result<Self, String> {
        self.multiplex = match limit {
            1 => None,
            2..=16 => Some(session::mux::Pool::new(limit)),
            _ => return Err("AnyTLS maxStreams must be between 1 and 16".into()),
        };
        Ok(self)
    }

    async fn open(
        &self,
        address: &[u8],
        first_payload: &[u8],
        exit: Exit,
    ) -> Result<Connected<BoxStream>, Error> {
        let mut cached = self.pool.take(exit).await;
        let (mut session, reused) = loop {
            let reused = cached.is_some();
            let mut session = match cached.take() {
                Some(session) => session,
                None => {
                    let wire = self.transport.connect(exit).await?;
                    let sequence = self.pool.sequence.fetch_add(1, Ordering::Relaxed);
                    Session::new(wire, self.password, self.padding.clone(), sequence)
                        .await
                        .map_err(Error::Connect)?
                }
            };
            match session.open(address, first_payload).await {
                Ok(OpenResult::Ready) => break (session, reused),
                Ok(OpenResult::Refused(reason)) => {
                    self.pool.recycle(exit, session);
                    return Err(Error::Protocol(reason));
                }
                Err(_) if reused => continue,
                Err(error) => return Err(Error::Connect(error)),
            }
        };
        let (pipe, mut relay) = tokio::io::duplex(32 * 1024);
        let error = Arc::new(Mutex::new(None));
        let terminal_error = error.clone();
        let pool = Arc::downgrade(&self.pool);
        tokio::spawn(async move {
            let (recycle, result) = session.relay(&mut relay).await;
            *terminal_error.lock().unwrap() = result.err();
            if recycle {
                if let Some(pool) = pool.upgrade() {
                    pool.recycle(exit, session);
                }
            }
        });
        Ok(Connected {
            io: Box::new(Stream { pipe, error }),
            info: ConnectionInfo::new(reused, Arc::default()),
        })
    }
}

impl Outbound for AnyTls {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move { Ok(self.connect_tcp_with_info(target, exit).await?.io) })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            if target.port == 0 {
                return Err(Error::InvalidTarget);
            }
            let address = socks5::encode_address(&target.host, target.port)
                .map_err(|_| Error::InvalidTarget)?;
            if let Some(pool) = &self.multiplex {
                return pool.open(self, &address, exit).await;
            }
            self.open(&address, &[], exit).await
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { Ok(self.udp_session_with_info(exit).await?.io) })
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn outbound::Datagrams>> {
        Box::pin(async move {
            let address =
                socks5::encode_address(udp::SERVICE, 0).expect("valid UoT service address");
            // UoT v2 association mode carries a destination on every datagram.
            let request = [0, 1, 0, 0, 0, 0, 0, 0];
            let Connected { io, info } = self.open(&address, &request, exit).await?;
            Ok(Connected {
                io: Box::new(udp::Udp::new(io)) as Box<dyn outbound::Datagrams>,
                info,
            })
        })
    }
}
