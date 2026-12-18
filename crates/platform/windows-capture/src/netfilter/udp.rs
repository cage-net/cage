//! Each captured UDP flow owns its inspection, connection and relay tasks.
use super::*;

const FLOW_QUEUE: usize = 64;
const INSPECTION_TIMEOUT: Duration = Duration::from_millis(200);
type Key = (u64, SocketAddr);
type Failure = (&'static str, String);

struct Worker {
    sender: mpsc::Sender<Packet>,
    endpoint: Arc<UdpEndpoint>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct Workers(HashMap<Key, Worker>);
impl Workers {
    fn prune(&mut self) {
        self.0.retain(|_, worker| {
            worker.endpoint.alive.load(Ordering::Acquire) && !worker.task.is_finished()
        });
    }

    fn push(
        &mut self,
        key: Key,
        packet: Packet,
        spawn: impl FnOnce(Packet, mpsc::Receiver<Packet>) -> tokio::task::JoinHandle<()>,
    ) {
        if !packet.endpoint.alive.load(Ordering::Acquire) {
            return;
        }
        if self.0.get(&key).is_some_and(|worker| {
            worker.task.is_finished() || !Arc::ptr_eq(&worker.endpoint, &packet.endpoint)
        }) {
            self.0.remove(&key);
        }
        if let Some(worker) = self.0.get(&key) {
            // Congestion is local to this flow; never block the dispatcher.
            let _ = worker.sender.try_send(packet);
            return;
        }
        if self.0.len() >= MAX_SESSIONS {
            return;
        }
        let (sender, receiver) = mpsc::channel(FLOW_QUEUE);
        let endpoint = packet.endpoint.clone();
        let task = spawn(packet, receiver);
        self.0.insert(
            key,
            Worker {
                sender,
                endpoint,
                task,
            },
        );
    }
}

pub(super) async fn proxy(
    state: Arc<Context>,
    mut packets: mpsc::Receiver<Packet>,
) -> Result<(), String> {
    let mut workers = Workers::default();
    let mut cleanup = tokio::time::interval(Duration::from_millis(100));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !state.stop.load(Ordering::Acquire) {
        tokio::select! {
            packet = packets.recv() => {
                let Some(packet) = packet else { break };
                let target = match decode(packet.remote) {
                    Ok(target) => target,
                    Err(error) => {
                        tracing::warn!(endpoint_id = packet.id, %error, "Failed to parse UDP destination address");
                        continue;
                    }
                };
                let key = (packet.id, target);
                let state = state.clone();
                workers.push(key, packet, |first, receiver| {
                    tokio::spawn(run(state, key, first, receiver))
                });
            }
            _ = cleanup.tick() => workers.prune(),
        }
    }
    // Dropping the workers also cancels inspection, pending connects and relays.
    Ok(())
}

/// Retain the inspector and the original packets until the first flight is parsed.
async fn inspect_initial(
    first: Packet,
    packets: &mut mpsc::Receiver<Packet>,
) -> (Option<inspect::Inspection>, Vec<Packet>) {
    let mut inspector = inspect::DatagramInspector::new();
    let mut outcome = inspector.push(&first.payload);
    let mut bytes = first.payload.len();
    let mut buffered = vec![first];
    let deadline = tokio::time::Instant::now() + INSPECTION_TIMEOUT;
    while outcome == inspect::Outcome::Incomplete && bytes < inspect::MAX_BUFFER {
        let Ok(Some(packet)) = tokio::time::timeout_at(deadline, packets.recv()).await else {
            break;
        };
        bytes += packet.payload.len();
        outcome = inspector.push(&packet.payload);
        buffered.push(packet);
        if buffered.len() >= FLOW_QUEUE {
            break;
        }
    }
    let inspection = match outcome {
        inspect::Outcome::Done(inspection) => Some(inspection),
        // An incomplete decrypted Initial still identifies the protocol.
        inspect::Outcome::Incomplete => Some(inspect::Inspection {
            protocol: flow::AppProtocol::Quic,
            host: None,
        }),
        inspect::Outcome::Unknown => None,
    };
    (inspection, buffered)
}

async fn run(state: Arc<Context>, key: Key, first: Packet, mut packets: mpsc::Receiver<Packet>) {
    let local = match decode(first.info.localAddress) {
        Ok(local) => local,
        Err(error) => {
            tracing::warn!(endpoint_id = key.0, %error, "Failed to parse UDP local address");
            return;
        }
    };
    let flow = state.flow(first.id, first.info.processId, local, key.1, Transport::Udp);
    let manager = session::SessionManager::global();
    let mut conn = session::Connection::admit(manager, session::Backend::WindowsNetfilter, flow);
    let routing = state.routing.snapshot().engine;
    let endpoint = first.endpoint.clone();
    let remote = first.remote;
    let process_id = first.info.processId;
    let span = conn.timing().span("stream-inspect");
    let cancel = conn.cancellation();
    let (inspection, mut buffered) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return,
        result = inspect_initial(first, &mut packets) => result,
    };
    if !endpoint.alive.load(Ordering::Acquire) || state.stop.load(Ordering::Acquire) {
        return;
    }
    span.complete();
    if let Some(inspection) = inspection {
        conn.descriptor_mut().protocol = Some(inspection.protocol);
        if let Some(host) = inspection.host {
            conn.descriptor_mut().domain = Some(host);
            conn.descriptor_mut().domain_source = Some(flow::DomainSource::Sni);
        }
    }
    let span = conn.timing().span("rule");
    let (decision, rule) = routing::decide(&routing, conn.descriptor_mut());
    let identity = routing.hinted_rule_identity(conn.descriptor(), rule);
    span.complete();
    let selected = match routing::choose(&routing, decision) {
        Ok(Some(selected)) => selected,
        Ok(None) => {
            conn.reject(rule, identity);
            return;
        }
        Err(error) => {
            tracing::warn!(endpoint_id = key.0, %error, "UDP outbound selection failed");
            conn.fail(rule, identity, "Outbound failed", error);
            return;
        }
    };
    let name = selected.name;
    let target = outbound::Target {
        host: routing::target_host(conn.descriptor(), key.1.ip(), selected.proxied),
        port: key.1.port(),
    };
    let Some(conn) = conn.forward(rule, identity, routing::selected_outbound(selected), target) else { return; };
    let active = &conn.guard.connection;
    let transport = tokio::select! {
        biased;
        _ = active.cancelled() => { conn.guard.cancel(); return; }
        result = session::relay::connect_udp_with_initial(
            active, &*conn.outbound, &conn.target, outbound::Exit::default(),
            Duration::from_secs(5), buffered.first().map(|packet| packet.payload.as_slice()),
        ) => {
            match result {
                Ok(transport) => transport,
                Err(error) => {
                    let (reason, detail) = match error {
                        session::relay::ConnectError::Outbound(error) => ("Outbound failed", format!("{error:?}")),
                        session::relay::ConnectError::Timeout => ("Outbound timed out", "exceeded 5s".into()),
                    };
                    let error = format!("UDP outbound setup failed for {} (pid {process_id}, endpoint {}, outbound {name}): {detail}", key.1, key.0);
                    tracing::warn!("{error}");
                    conn.guard.fail(reason, error);
                    return;
                }
            }
        }
    };
    let options = if transport.info.initial_upload_consumed() && !buffered.is_empty() {
        let first = buffered.remove(0);
        active.record_upload(&first.payload, manager);
        first.options
    } else {
        Vec::new()
    };
    manager.mark_connected(active.id);
    let session = Session {
        endpoint,
        guard: conn.guard,
        transport: transport.io.into(),
        target: conn.target,
        remote,
        options: Mutex::new(options),
        touched: Mutex::new(Instant::now()),
    };
    if let Err((reason, error)) = relay(
        &session,
        key,
        buffered,
        packets,
        state.api.raw().udp_receive,
    )
    .await
    {
        tracing::warn!("{error}");
        session.guard.fail(reason, error);
    }
}

struct Session {
    endpoint: Arc<UdpEndpoint>,
    guard: session::SessionGuard<'static>,
    transport: Arc<dyn outbound::Datagrams>,
    target: outbound::Target,
    remote: Address,
    options: Mutex<Vec<u8>>,
    touched: Mutex<Instant>,
}
impl Session {
    fn live(&self, timeout: Duration) -> bool {
        self.endpoint.alive.load(Ordering::Acquire)
            && !self.guard.connection.is_cancelled()
            && self.touched.lock().unwrap().elapsed() < timeout
    }
}

async fn send(session: &Session, key: Key, packet: Packet) -> Result<(), Failure> {
    *session.options.lock().unwrap() = packet.options;
    match tokio::time::timeout(
        Duration::from_secs(5),
        session.transport.send_to(&session.target, &packet.payload),
    )
    .await
    {
        Ok(Ok(())) => {
            session
                .guard
                .connection
                .record_upload(&packet.payload, session::SessionManager::global());
            *session.touched.lock().unwrap() = Instant::now();
            Ok(())
        }
        Ok(Err(error)) => Err((
            "Transfer interrupted",
            format!("UDP send failed for {} (endpoint {}): {error}", key.1, key.0),
        )),
        Err(_) => Err((
            "Transfer timed out",
            format!("UDP send timed out for {} (endpoint {}): exceeded 5s", key.1, key.0),
        )),
    }
}

async fn relay(
    session: &Session,
    key: Key,
    buffered: Vec<Packet>,
    mut packets: mpsc::Receiver<Packet>,
    post: ffi::UdpPost,
) -> Result<(), Failure> {
    let sending = async {
        for packet in buffered {
            send(session, key, packet).await?;
        }
        while let Some(packet) = packets.recv().await {
            send(session, key, packet).await?;
        }
        Ok(())
    };
    let receiving = async {
        loop {
            let (peer, payload) = session.transport.recv_from().await.map_err(|error| {
                (
                    "Transfer interrupted",
                    format!("UDP outbound receive failed for {} (endpoint {}): {error}", key.1, key.0),
                )
            })?;
            if peer.port == key.1.port()
                && peer.host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
                    == Some(key.1.ip().to_canonical())
            {
                deliver_reply(session, key, &payload, post)?;
            }
        }
    };
    let lifecycle = async {
        let timeout = Duration::from_secs(if key.1.port() == 53 { 3 } else { 30 });
        while session.live(timeout) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    };
    tokio::select! {
        result = sending => result,
        result = receiving => result,
        result = lifecycle => result,
        _ = session.guard.connection.cancelled() => Ok(()),
    }
}

fn deliver_reply(
    session: &Session,
    key: Key,
    payload: &[u8],
    post: ffi::UdpPost,
) -> Result<(), Failure> {
    if !session.live(Duration::from_secs(30)) {
        return Ok(());
    }
    let mut options = session.options.lock().unwrap();
    let code = unsafe {
        post(
            key.0,
            session.remote.as_ptr(),
            payload.as_ptr().cast(),
            payload.len() as i32,
            if options.is_empty() {
                ptr::null_mut()
            } else {
                options.as_mut_ptr().cast()
            },
        )
    };
    if code != 0 {
        return Err((
            "Transfer interrupted",
            format!(
                "UDP reply failed for {} (endpoint {}): NetFilter status {code}",
                key.1, key.0
            ),
        ));
    }
    session
        .guard
        .connection
        .record_download(payload.len(), session::SessionManager::global());
    *session.touched.lock().unwrap() = Instant::now();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn packet(id: u64, endpoint: &Arc<UdpEndpoint>, payload: &[u8]) -> Packet {
        let mut info = UdpInfo::default();
        info.localAddress = encode("127.0.0.1:12345".parse().unwrap());
        Packet {
            id,
            endpoint: endpoint.clone(),
            info,
            remote: encode("192.0.2.1:443".parse().unwrap()),
            options: Vec::new(),
            payload: payload.to_vec(),
        }
    }

    fn endpoint() -> Arc<UdpEndpoint> {
        Arc::new(UdpEndpoint {
            alive: AtomicBool::new(true),
        })
    }

    struct TestTransport {
        stall_send: bool,
        replies: tokio::sync::Mutex<mpsc::Receiver<(outbound::Target, Vec<u8>)>>,
    }
    impl outbound::Datagrams for TestTransport {
        fn send_to<'a>(
            &'a self,
            target: &'a outbound::Target,
            _: &'a [u8],
        ) -> outbound::Io<'a, ()> {
            Box::pin(async move {
                assert_eq!(target.host, "192.0.2.1");
                if self.stall_send {
                    std::future::pending::<()>().await;
                }
                Ok(())
            })
        }
        fn recv_from(&self) -> outbound::Io<'_, (outbound::Target, Vec<u8>)> {
            Box::pin(async move {
                self.replies
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| std::io::ErrorKind::UnexpectedEof.into())
            })
        }
    }

    fn session(
        endpoint: Arc<UdpEndpoint>,
        stall_send: bool,
    ) -> (Session, mpsc::Sender<(outbound::Target, Vec<u8>)>) {
        let manager = session::SessionManager::global();
        let active = manager.create_active(flow::Transport::Udp, session::ConnectionMeta::default(), "test", true);
        let (sender, receiver) = mpsc::channel(8);
        (
            Session {
                endpoint,
                guard: session::SessionGuard::new(manager, active),
                transport: Arc::new(TestTransport {
                    stall_send,
                    replies: tokio::sync::Mutex::new(receiver),
                }),
                target: outbound::Target {
                    host: "192.0.2.1".into(),
                    port: 443,
                },
                remote: encode("192.0.2.1:443".parse().unwrap()),
                options: Mutex::new(Vec::new()),
                touched: Mutex::new(Instant::now()),
            },
            sender,
        )
    }

    #[tokio::test]
    async fn stalled_send_does_not_block_the_same_flows_replies() {
        static DELIVERED: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn post(
            _: u64,
            _: *const u8,
            _: *const c_char,
            len: i32,
            _: *mut ffi::UdpOptions,
        ) -> i32 {
            DELIVERED.fetch_add(len as usize, Ordering::Relaxed);
            0
        }
        let endpoint = endpoint();
        let (session, replies) = session(endpoint.clone(), true);
        let (keep_open, receiver) = mpsc::channel(8);
        replies
            .send((session.target.clone(), b"reply".to_vec()))
            .await
            .unwrap();
        let result = tokio::time::timeout(
            Duration::from_millis(100),
            relay(
                &session,
                (1, "192.0.2.1:443".parse().unwrap()),
                vec![packet(1, &endpoint, b"blocked")],
                receiver,
                post,
            ),
        )
        .await;
        assert!(result.is_err(), "the send is still pending");
        assert_eq!(
            DELIVERED.load(Ordering::Relaxed),
            5,
            "replies must run independently of the stalled send"
        );
        drop(keep_open);
    }

    #[tokio::test]
    async fn pending_connect_and_full_flow_queue_do_not_block_another_flow() {
        let mut workers = Workers::default();
        let endpoint = endpoint();
        let address = "192.0.2.1:443".parse().unwrap();
        workers.push(
            (1, address),
            packet(1, &endpoint, b"first"),
            |_, receiver| {
                tokio::spawn(async move {
                    let _receiver = receiver;
                    std::future::pending::<()>().await;
                })
            },
        );
        for _ in 0..FLOW_QUEUE + 10 {
            workers.push((1, address), packet(1, &endpoint, b"queued"), |_, _| {
                panic!("must reuse the worker")
            });
        }
        assert_eq!(workers.0[&(1, address)].sender.capacity(), 0);
        let (done, received) = tokio::sync::oneshot::channel();
        workers.push(
            (2, address),
            packet(2, &endpoint, b"healthy"),
            |first, _| {
                tokio::spawn(async move {
                    done.send(first.payload).unwrap();
                })
            },
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), received)
                .await
                .unwrap()
                .unwrap(),
            b"healthy"
        );
    }

    #[tokio::test]
    async fn closing_an_endpoint_cancels_its_pending_worker() {
        struct MarkDrop(Arc<AtomicBool>);
        impl Drop for MarkDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let marker = MarkDrop(dropped.clone());
        let endpoint = endpoint();
        let mut workers = Workers::default();
        workers.push(
            (1, "192.0.2.1:443".parse().unwrap()),
            packet(1, &endpoint, b"first"),
            |_, _| {
                tokio::spawn(async move {
                    let _marker = marker;
                    std::future::pending::<()>().await;
                })
            },
        );
        endpoint.alive.store(false, Ordering::Release);
        workers.prune();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !dropped.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(workers.0.is_empty());
    }

    #[tokio::test]
    async fn injection_failure_and_closed_endpoint_leave_other_sessions_running() {
        unsafe extern "C" fn post(
            id: u64,
            _: *const u8,
            _: *const c_char,
            _: i32,
            _: *mut ffi::UdpOptions,
        ) -> i32 {
            if id == 1 { -2 } else { 0 }
        }
        let (failed, _first) = session(endpoint(), false);
        let (healthy, _second) = session(endpoint(), false);
        let address = "192.0.2.1:443".parse().unwrap();
        assert!(deliver_reply(&failed, (1, address), b"bad", post).is_err());
        failed.endpoint.alive.store(false, Ordering::Release);
        assert!(deliver_reply(&failed, (1, address), b"closed", post).is_ok());
        deliver_reply(&healthy, (2, address), b"healthy", post).unwrap();
        deliver_reply(&healthy, (2, address), b"later", post).unwrap();
        assert_eq!(
            healthy.guard.connection.download_bytes(),
            12
        );
    }

    #[tokio::test]
    async fn inspection_keeps_split_initials_and_forwards_all_buffered_packets() {
        let endpoint = endpoint();
        let first = include_bytes!("udp-fixtures/initial-1.bin");
        let second = include_bytes!("udp-fixtures/initial-2.bin");
        let (sender, mut receiver) = mpsc::channel(8);
        sender.send(packet(1, &endpoint, second)).await.unwrap();
        let (inspection, buffered) =
            inspect_initial(packet(1, &endpoint, first), &mut receiver).await;
        let inspection = inspection.unwrap();
        assert_eq!(inspection.protocol, flow::AppProtocol::Quic);
        assert_eq!(inspection.host.as_deref(), Some("github.githubassets.com"));
        assert_eq!(buffered.len(), 2);
        assert_eq!(buffered[0].payload, first);
        assert_eq!(buffered[1].payload, second);
        let (inspection, buffered) =
            inspect_initial(packet(1, &endpoint, b"dns"), &mut receiver).await;
        assert!(inspection.is_none());
        assert_eq!(buffered[0].payload, b"dns");
    }

    #[tokio::test]
    async fn incomplete_initial_has_a_bounded_wait_and_keeps_quic_metadata() {
        let endpoint = endpoint();
        let (_sender, mut receiver) = mpsc::channel(8);
        let (inspection, buffered) = tokio::time::timeout(
            Duration::from_secs(1),
            inspect_initial(
                packet(1, &endpoint, include_bytes!("udp-fixtures/initial-1.bin")),
                &mut receiver,
            ),
        )
        .await
        .unwrap();
        assert_eq!(inspection.unwrap().protocol, flow::AppProtocol::Quic);
        assert_eq!(buffered.len(), 1);
    }
}
