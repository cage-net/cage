//! Transactional replacement of standalone TCP listeners. The controller owns
//! persistence. Only its commit signal may retire an accept loop.
use super::*;
use std::{collections::HashSet, net::TcpListener as Socket, sync::mpsc};
use tokio::{sync::oneshot, task::JoinSet};

pub(super) type Retire = oneshot::Receiver<oneshot::Sender<()>>;

pub(super) async fn retire(signal: &mut Option<Retire>) -> Option<oneshot::Sender<()>> {
    match signal {
        Some(rx) => rx.await.ok(),
        None => std::future::pending().await,
    }
}

// Multiplexing protocols own live sessions inside their accept loops. They
// cannot use this retirement path until they expose independent draining.
pub(super) fn supported(inbound: &InboundConfig, targets: &HashSet<String>) -> bool {
    matches!(
        inbound.kind,
        InboundKind::Mixed | InboundKind::Socks5 | InboundKind::Vless | InboundKind::Trojan
    ) && inbound.network != engine::Network::Grpc
        && !targets.contains(&inbound.name.to_lowercase())
        && !inbound
            .tls
            .as_ref()
            .is_some_and(|tls| tls.cert.acme.is_some())
}

struct Active {
    config: InboundConfig,
    socket: Socket,
    stop: oneshot::Sender<oneshot::Sender<()>>,
}

fn clone_for_accept(socket: &Socket) -> io::Result<Socket> {
    // Windows can return a blocking socket from try_clone even when the
    // original is nonblocking. Tokio polls accept again before yielding.
    let listener = socket.try_clone()?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

struct Plan {
    keep: HashSet<SocketAddr>,
    start: Vec<(InboundConfig, Socket, Listener)>,
}

pub(super) struct Service {
    changes: tokio::sync::mpsc::UnboundedReceiver<Change>,
    live: LiveEngine,
    active: HashMap<SocketAddr, Active>,
    tasks: JoinSet<io::Result<()>>,
    flows: Arc<flow_admission::FlowAdmission>,
    fixed: Arc<Vec<SocketAddr>>,
    targets: HashSet<String>,
    resolvers: certificates::Resolvers,
    transmit: outbound::QuicTransmit,
}

impl Service {
    async fn prepare(&self, inbounds: &[InboundConfig]) -> Result<Plan, String> {
        let mut plan = Plan {
            keep: HashSet::new(),
            start: Vec::new(),
        };
        for inbound in inbounds.iter().filter(|i| supported(i, &self.targets)) {
            for &address in &inbound.listen {
                let config = inbound.at(address);
                let socket = match self.active.get(&address) {
                    Some(old) if serde_json::json!(old.config) == serde_json::json!(config) => {
                        plan.keep.insert(address);
                        continue;
                    }
                    Some(old) => old.socket.try_clone(),
                    None => Socket::bind(address),
                }
                .map_err(|error| {
                    format!(
                        "Failed to bind {address}: inbound '{}': {error}",
                        config.name
                    )
                })?;
                let tcp = clone_for_accept(&socket)
                    .and_then(TcpListener::from_std)
                    .map_err(|e| e.to_string())?;
                let listener = if config.kind == InboundKind::Mixed {
                    Listener::Mixed(tcp)
                } else {
                    let resolver = config
                        .tls
                        .as_ref()
                        .and_then(|tls| tls.cert_ref.as_ref())
                        .and_then(|_| certificates::for_inbound(&self.resolvers, &config))
                        .cloned();
                    Listener::Protocol(
                        protocol_listener::bind_prebound(
                            &config,
                            self.transmit,
                            resolver,
                            None,
                            None,
                            Some(tcp),
                        )
                        .await?,
                    )
                };
                plan.start.push((config, socket, listener));
            }
        }
        Ok(plan)
    }

    async fn commit(&mut self, plan: Plan) -> io::Result<()> {
        let mut addresses = self.fixed.as_ref().clone();
        addresses.extend(plan.keep.iter().copied());
        addresses.extend(plan.start.iter().map(|(config, ..)| config.address()));
        let addresses = Arc::new(addresses);
        self.live.set_listener_addresses(addresses.clone());
        let mut retired = Vec::new();
        for (address, old) in std::mem::take(&mut self.active) {
            if plan.keep.contains(&address) {
                self.active.insert(address, old);
            } else {
                let (ack, done) = oneshot::channel();
                old.stop
                    .send(ack)
                    .map_err(|_| io::Error::other("Inbound stopped unexpectedly"))?;
                retired.push(done);
            }
        }
        for done in retired {
            done.await.map_err(io::Error::other)?;
        }
        for (config, socket, listener) in plan.start {
            let (stop, signal) = oneshot::channel();
            let address = config.address();
            tracing::info!(inbound = %config.name, %address, "Inbound listener started");
            self.active.insert(
                address,
                Active {
                    config: config.clone(),
                    socket,
                    stop,
                },
            );
            match listener {
                Listener::Mixed(tcp) => self.tasks.spawn(serve_mixed(
                    tcp,
                    config,
                    self.live.clone(),
                    addresses.clone(),
                    Some(signal),
                )),
                Listener::Protocol(listener) => self.tasks.spawn(serve_protocol_until(
                    listener,
                    config,
                    self.live.clone(),
                    addresses.clone(),
                    None,
                    self.flows.clone(),
                    Some(signal),
                )),
                #[cfg(target_os = "linux")]
                Listener::Transparent(_) => unreachable!(),
            };
        }
        Ok(())
    }
}

struct Change {
    inbounds: Vec<InboundConfig>,
    prepared: mpsc::SyncSender<Result<Plan, String>>,
    commit: oneshot::Receiver<(Plan, mpsc::SyncSender<()>)>,
}

pub(super) async fn start(
    config: &ProxyConfig,
    live: LiveEngine,
    targets: HashSet<String>,
    fixed: Arc<Vec<SocketAddr>>,
    flows: Arc<flow_admission::FlowAdmission>,
    resolvers: certificates::Resolvers,
) -> Result<Service, String> {
    let (send, changes) = tokio::sync::mpsc::unbounded_channel();
    let mut service = Service {
        changes,
        live: live.clone(),
        active: HashMap::new(),
        tasks: JoinSet::new(),
        flows,
        fixed,
        targets: targets.clone(),
        resolvers,
        transmit: config.tweak.quic_transmit(),
    };
    let initial = service.prepare(&config.inbounds).await?;
    service.commit(initial).await.map_err(|e| e.to_string())?;
    let fixed_config = move |inbounds: &[InboundConfig]| {
        serde_json::json!(
            inbounds
                .iter()
                .filter(|i| !supported(i, &targets))
                .collect::<Vec<_>>()
        )
    };
    let fixed = fixed_config(&config.inbounds);
    live.set_inbound_reload(Arc::new(move |next| {
        let mut inbounds = next.inbounds.clone();
        certificates::apply_service_ids(&next.certs, &mut inbounds);
        if fixed_config(&inbounds) != fixed {
            return Err(
                "Listen address or capture scope changes require turning off the proxy first."
                    .into(),
            );
        }
        let (prepared, result) = mpsc::sync_channel(1);
        let (commit, decision) = oneshot::channel();
        send.send(Change {
            inbounds,
            prepared,
            commit: decision,
        })
        .map_err(|_| "Inbound service stopped")?;
        // The controller owns the prepared sockets so that a failed save releases them synchronously.
        let plan = result
            .recv_timeout(Duration::from_secs(15))
            .map_err(|e| e.to_string())??;
        Ok(Box::new(move || {
            let (ack, done) = mpsc::sync_channel(1);
            commit
                .send((plan, ack))
                .map_err(|_| "Inbound service stopped")?;
            done.recv().map_err(|e| e.to_string())
        }))
    }));
    Ok(service)
}

impl Service {
    pub(super) async fn run(&mut self) -> io::Result<()> {
        loop {
            tokio::select! {
                Some(result) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    result.map_err(io::Error::other)??;
                }
                Some(change) = self.changes.recv() => {
                    let plan = self.prepare(&change.inbounds).await;
                    if change.prepared.send(plan).is_ok()
                        && let Ok((plan, ack)) = change.commit.await {
                        self.flows.update_users(&change.inbounds);
                        self.commit(plan).await?;
                        let _ = ack.send(());
                    }
                }
            }
        }
    }

    pub(super) async fn shutdown(mut self) {
        self.active.clear();
        self.tasks.shutdown().await;
    }
}

#[cfg(test)]
#[test]
fn cloned_listener_does_not_wait_for_another_connection() {
    let socket = Socket::bind("127.0.0.1:0").unwrap();
    let listener = clone_for_accept(&socket).unwrap();
    let address = listener.local_addr().unwrap();
    let (send, recv) = mpsc::channel();
    // Unblock a regressed listener so the test fails instead of hanging.
    let guard = std::thread::spawn(move || {
        if recv
            .recv_timeout(std::time::Duration::from_secs(2))
            .is_err()
        {
            let _ = std::net::TcpStream::connect(address);
        }
    });
    let result = listener.accept();
    let _ = send.send(());
    guard.join().unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
}
