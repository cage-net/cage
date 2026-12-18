use crate::{
    Service,
    records::{Source, Via},
};
use outbound::{Exit, Target};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinSet,
};

/// Binds all UDP/TCP addresses before serving so a bind failure never leaves partial listeners.
pub struct Listeners {
    sockets: Vec<(UdpSocket, TcpListener)>,
}
impl Listeners {
    pub async fn serve_dynamic(
        self,
        current: Arc<dyn Fn() -> Option<Arc<Service>> + Send + Sync>,
        exit: Exit,
    ) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        for (udp, tcp) in self.sockets {
            let udp = Arc::new(udp);
            let provider = current.clone();
            outbound::tcp_tuning::spawn(&mut tasks, async move {
                let mut queries = JoinSet::new();
                let mut buffer = vec![0; 65536];
                loop {
                    tokio::select! {
                        _ = queries.join_next(), if !queries.is_empty() => {},
                        request = udp.recv_from(&mut buffer) => {
                            let (length, source) = request?;
                            let Some(service) = provider() else { continue; };
                            if queries.len() >= service.config().max_inflight { continue; }
                            let wire = buffer[..length].to_vec();
                            let socket = udp.clone();
                            queries.spawn(async move {
                                let context = crate::QueryContext { transport: flow::Transport::Udp, exit };
                                let via = Via { source: Source::Listener, encrypted: None, origin: None, client: Some(source.to_string()), server: None };
                                if let Ok(reply) = service.exchange_via(context, &wire, via).await {
                                    crate::Hints::global().ingest(&reply);
                                    let _ = socket.send_to(&reply, source).await;
                                }
                            });
                        }
                    }
                }
                #[allow(unreachable_code)] Ok::<(), io::Error>(())
            });
            let provider = current.clone();
            outbound::tcp_tuning::spawn(&mut tasks, async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = connections.join_next(), if !connections.is_empty() => {},
                        accepted = tcp.accept(), if connections.len() < provider().map_or(0, |service| service.config().max_inflight) => {
                            let (stream, peer) = accepted?;
                            let _ = outbound::tcp_tuning::apply_current(&stream);
                            let via = Via { source: Source::Listener, encrypted: None, origin: None, client: Some(peer.to_string()), server: None };
                            if let Some(service) = provider() { connections.spawn(async move { let _ = service.serve_tcp(stream, exit, via).await; }); }
                        }
                    }
                }
                #[allow(unreachable_code)] Ok::<(), io::Error>(())
            });
        }
        match tasks.join_next().await {
            Some(result) => result.map_err(io::Error::other)?,
            None => Ok(()),
        }
    }
    pub fn bind(service: &Service) -> io::Result<Self> {
        Self::bind_addresses(service.config().plain_listeners())
    }
    pub fn bind_addresses(addresses: impl IntoIterator<Item = SocketAddr>) -> io::Result<Self> {
        let mut sockets = Vec::new();
        for address in addresses {
            let udp = std::net::UdpSocket::bind(address)?;
            let tcp = std::net::TcpListener::bind(address)?;
            udp.set_nonblocking(true)?;
            tcp.set_nonblocking(true)?;
            sockets.push((UdpSocket::from_std(udp)?, TcpListener::from_std(tcp)?));
        }
        Ok(Self { sockets })
    }
    pub fn addresses(&self) -> io::Result<Vec<SocketAddr>> {
        self.sockets.iter().map(|(s, _)| s.local_addr()).collect()
    }
    pub async fn serve(self, service: Arc<Service>, exit: Exit) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        for (udp, tcp) in self.sockets {
            let service = service.clone();
            let outbound = service.outbound();
            let datagrams = outbound
                .udp_session(exit)
                .await
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            tasks.spawn(async move {
                let mut buffer = vec![0; 65536];
                loop {
                    tokio::select! {
                        request = udp.recv_from(&mut buffer) => {
                            let (length, source) = request?;
                            datagrams.send_to(&Target { host: source.ip().to_string(), port: source.port() }, &buffer[..length]).await?;
                        }
                        reply = datagrams.recv_from() => {
                            let (target, wire) = reply?;
                            let address = SocketAddr::new(target.host.parse().map_err(io::Error::other)?, target.port);
                            crate::Hints::global().ingest(&wire);
                            udp.send_to(&wire, address).await?;
                        }
                    }
                }
                #[allow(unreachable_code)]
                Ok::<(), io::Error>(())
            });
            tasks.spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = tcp.accept(), if connections.len() < service.config().max_inflight => {
                            let (stream, peer) = accepted?;
                            let _ = outbound::tcp_tuning::apply_override(&stream, exit.tcp_not_sent_lowat);
                            let service = service.clone();
                            let via = Via { source: Source::Listener, encrypted: None, origin: None, client: Some(peer.to_string()), server: None };
                            connections.spawn(async move { let _ = service.serve_tcp(stream, exit, via).await; });
                        }
                        _ = connections.join_next(), if !connections.is_empty() => {}
                    }
                }
                #[allow(unreachable_code)]
                Ok::<(), io::Error>(())
            });
        }
        match tasks.join_next().await {
            Some(result) => result.map_err(io::Error::other)?,
            None => Ok(()),
        }
    }
}

/// Cancels the listener task (including child tasks and sockets) when dropped.
pub struct Running {
    task: tokio::task::JoinHandle<io::Result<()>>,
}
impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Running {
    pub fn start_dynamic(
        initial: Option<Arc<Service>>,
        current: Arc<dyn Fn() -> Option<Arc<Service>> + Send + Sync>,
        exit: Exit,
    ) -> io::Result<Option<Self>> {
        Self::start_dynamic_with_tcp_tuning(initial, current, exit, Arc::new(move || exit.tcp_not_sent_lowat))
    }
    pub fn start_dynamic_with_tcp_tuning(
        initial: Option<Arc<Service>>,
        current: Arc<dyn Fn() -> Option<Arc<Service>> + Send + Sync>,
        exit: Exit,
        tuning: outbound::tcp_tuning::Provider,
    ) -> io::Result<Option<Self>> {
        let Some(service) = initial.filter(|service| service.config().plain_listeners().next().is_some()) else {
            return Ok(None);
        };
        let listeners = Listeners::bind(&service)?;
        Ok(Some(Self {
            task: tokio::spawn(outbound::tcp_tuning::scope(tuning, listeners.serve_dynamic(current, exit))),
        }))
    }
    pub fn start(service: Arc<Service>, exit: Exit) -> io::Result<Option<Self>> {
        if service.config().plain_listeners().next().is_none() {
            return Ok(None);
        }
        let listeners = Listeners::bind(&service)?;
        Ok(Some(Self {
            task: tokio::spawn(async move {
                let result = listeners.serve(service, exit).await;
                if let Err(error) = &result {
                    tracing::warn!("DNS listener terminated: {error}");
                }
                result
            }),
        }))
    }
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}
