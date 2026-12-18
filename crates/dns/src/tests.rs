use super::*;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use outbound::{Datagrams, Direct, Target};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    task::{JoinHandle, JoinSet},
};

struct Server {
    address: SocketAddr,
    task: JoinHandle<()>,
}

#[tokio::test]
async fn independent_listeners_record_dns_hints_including_cached_replies() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for dynamic in [false, true] {
            for tcp in [false, true] {
                let last = 1 + u8::from(dynamic) * 2 + u8::from(tcp);
                let address = Ipv4Addr::new(198, 18, 49, last);
                let name = format!("listener-{last}.dns-hints.test");
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let backend = socket.local_addr().unwrap();
                let task = tokio::spawn(async move {
                    let mut buffer = vec![0; 65536];
                    let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
                    let mut reply = answer(&buffer[..length], 1);
                    let end = reply.len();
                    reply[end - 4..].copy_from_slice(&address.octets());
                    socket.send_to(&reply, peer).await.unwrap();
                });
                let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let listen = probe.local_addr().unwrap();
                drop(probe);
                let mut cfg = config("udp", backend);
                cfg.listen = vec![crate::Listener::Address(listen)];
                let svc = service(cfg);
                // Warm up the cache and shut down the upstream; the listener must answer from cache and populate hints.
                let request = query(1, &name);
                svc.exchange(QueryContext::default(), &request)
                    .await
                    .unwrap();
                task.await.unwrap();
                assert!(Hints::global().candidates(address.into()).is_empty());
                let listeners = Listeners::bind(&svc).unwrap();
                let task =
                    if dynamic {
                        let provider = svc.clone();
                        tokio::spawn(listeners.serve_dynamic(
                            Arc::new(move || Some(provider.clone())),
                            Exit::default(),
                        ))
                    } else {
                        tokio::spawn(listeners.serve(svc, Exit::default()))
                    };
                let reply = if tcp {
                    let mut stream = TcpStream::connect(listen).await.unwrap();
                    write_frame(&mut stream, &request).await.unwrap();
                    read_frame(&mut stream).await.unwrap().unwrap()
                } else {
                    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    socket.send_to(&request, listen).await.unwrap();
                    let mut reply = vec![0; 65536];
                    let (length, _) = socket.recv_from(&mut reply).await.unwrap();
                    reply.truncate(length);
                    reply
                };
                task.abort();
                assert_eq!(
                    wire::parse(&reply).unwrap().answers[0].data.ip_addr(),
                    Some(address.into())
                );
                assert_eq!(Hints::global().candidates(address.into()), [name]);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dynamic_listener_switches_new_queries_and_keeps_existing_tcp_flow() {
    async fn backend(count: usize) -> Server {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; 65536];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                socket
                    .send_to(&answer(&buffer[..length], count), peer)
                    .await
                    .unwrap();
            }
        });
        Server { address, task }
    }
    let first = backend(1).await;
    let second = backend(2).await;
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let make = |backend| {
        let mut config = config("udp", backend);
        config.listen = vec![crate::Listener::Address(address)];
        service(config)
    };
    let initial = make(first.address);
    let current = Arc::new(std::sync::RwLock::new(Some(initial.clone())));
    let provider = current.clone();
    let _running = Running::start_dynamic(
        Some(initial),
        Arc::new(move || provider.read().unwrap().clone()),
        Exit::default(),
    )
    .unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let exchange = async |id| {
        udp.send_to(&query(id, "reload.test."), address)
            .await
            .unwrap();
        let mut buffer = vec![0; 65536];
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        wire::parse(&buffer[..length]).unwrap().answers.len()
    };
    assert_eq!(exchange(1).await, 1);
    let mut old_tcp = TcpStream::connect(address).await.unwrap();
    write_frame(&mut old_tcp, &query(2, "reload.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&read_frame(&mut old_tcp).await.unwrap().unwrap())
            .unwrap()
            .answers
            .len(),
        1
    );
    *current.write().unwrap() = Some(make(second.address));
    assert_eq!(exchange(3).await, 2);
    write_frame(&mut old_tcp, &query(4, "reload.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&read_frame(&mut old_tcp).await.unwrap().unwrap())
            .unwrap()
            .answers
            .len(),
        1
    );
    let mut new_tcp = TcpStream::connect(address).await.unwrap();
    write_frame(&mut new_tcp, &query(5, "reload.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&read_frame(&mut new_tcp).await.unwrap().unwrap())
            .unwrap()
            .answers
            .len(),
        2
    );
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub(super) fn query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Message::new(id, MessageType::Query, OpCode::Query);
    q.metadata.recursion_desired = true;
    q.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    q.to_vec().unwrap()
}
pub(super) fn answer(request: &[u8], count: usize) -> Vec<u8> {
    let q = wire::query(request).unwrap();
    let mut r = Message::response(q.id, q.op_code);
    r.queries = q.queries.clone();
    r.edns = q.edns;
    for n in 0..count {
        r.add_answer(Record::from_rdata(
            r.queries[0].name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, n as u8))),
        ));
    }
    r.to_vec().unwrap()
}
pub(super) fn config(protocol: &str, address: SocketAddr) -> Config {
    serde_json::from_value(serde_json::json!({"upstream":[{"name":"test","type":protocol,"server":address.ip().to_string(),"port":address.port()}],"hijack":["udp:53","tcp:53"],"timeoutMs":1000})).unwrap()
}
fn service(config: Config) -> Arc<Service> {
    Service::new(config, |_| Ok(Arc::new(Direct))).unwrap()
}

#[tokio::test]
async fn doq_padding_keeps_dns_cache_usable_and_tcp_keepalive_is_rejected() {
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};

    let mut backend = udp_server().await;
    let service = service(config("udp", backend.address));
    let mut request = wire::query(&query(0, "padded.test.")).unwrap();
    let ask = |request: Vec<u8>| {
        let service = service.clone();
        async move {
            service.exchange_encrypted(
                QueryContext::default(),
                EncryptedProtocol::Doq,
                &request,
                "127.0.0.1:5300".parse().unwrap(),
                "127.0.0.1:853".parse().unwrap(),
            ).await
        }
    };
    for padding in [128, 256] {
        let options = request.edns.get_or_insert_with(Default::default).options_mut();
        options.remove(EdnsCode::Padding);
        options.insert(EdnsOption::Unknown(12, vec![0; padding]));
        let reply = ask(wire::encode(&request).unwrap()).await.unwrap();
        assert_eq!(crate::lookup::addresses(&reply).unwrap(), [std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))]);
        if padding == 128 {
            backend.task.abort();
            let _ = (&mut backend.task).await;
        }
    }
    request.edns.as_mut().unwrap().options_mut().insert(EdnsOption::Unknown(11, Vec::new()));
    let error = ask(wire::encode(&request).unwrap()).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

async fn udp_server() -> Server {
    udp_server_answering(Ipv4Addr::new(192, 0, 2, 0)).await
}

async fn udp_server_answering(answer_address: Ipv4Addr) -> Server {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = vec![0; 65536];
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                request = socket.recv_from(&mut buf) => {
                    let (n, peer) = request.unwrap();
                    let request = buf[..n].to_vec();
                    let socket = socket.clone();
                    tasks.spawn(async move {
                        tokio::task::yield_now().await;
                        let mut reply = wire::parse(&answer(&request, 1)).unwrap();
                        reply.answers[0].data = RData::A(A(answer_address));
                        socket.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    Server { address, task }
}

#[tokio::test]
async fn concurrent_same_id_requests_preserve_question_and_original_peer() {
    let backend = udp_server().await;
    let svc = service(config("udp", backend.address));
    let session = svc.outbound().udp_session(Exit::default()).await.unwrap();
    for n in 0usize..32 {
        let target = Target {
            host: if n.is_multiple_of(2) {
                "192.0.2.53"
            } else {
                "2001:db8::53"
            }
            .into(),
            port: 53,
        };
        session
            .send_to(&target, &query(42, &format!("q{n}.test.")))
            .await
            .unwrap();
    }
    let mut names = std::collections::HashSet::new();
    for _ in 0..32 {
        let (peer, data) = tokio::time::timeout(Duration::from_secs(2), session.recv_from())
            .await
            .unwrap()
            .unwrap();
        let reply = wire::parse(&data).unwrap();
        assert_eq!(reply.id, 42);
        assert_eq!(reply.answers.len(), 1);
        let name = reply.queries[0].name().to_ascii();
        let n: usize = name
            .strip_prefix('q')
            .unwrap()
            .split('.')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            peer.host,
            if n.is_multiple_of(2) {
                "192.0.2.53"
            } else {
                "2001:db8::53"
            }
        );
        assert_eq!(peer.port, 53);
        assert!(names.insert(name));
    }
}

#[tokio::test]
async fn udp_ignores_wrong_peer_id_and_question() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let svc = service(config("udp", socket.local_addr().unwrap()));
    let task = tokio::spawn(async move {
        let mut buf = [0; 1024];
        let (n, source) = socket.recv_from(&mut buf).await.unwrap();
        let reply = answer(&buf[..n], 1);
        let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        rogue.send_to(&reply, source).await.unwrap();
        let mut wrong_id = reply.clone();
        wrong_id[0] ^= 1;
        socket.send_to(&wrong_id, source).await.unwrap();
        let mut wrong_question = wire::parse(&reply).unwrap();
        wrong_question.queries[0].set_name(Name::from_ascii("wrong.test.").unwrap());
        socket
            .send_to(&wrong_question.to_vec().unwrap(), source)
            .await
            .unwrap();
        socket.send_to(&reply, source).await.unwrap();
    });
    let data = svc
        .exchange(QueryContext::default(), &query(9, "right.test."))
        .await
        .unwrap();
    assert_eq!(wire::parse(&data).unwrap().answers.len(), 1);
    task.await.unwrap();
}

#[tokio::test]
async fn udp_truncation_retries_tcp_and_respects_client_payload_limit() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind(udp.local_addr().unwrap()).await.unwrap();
    let svc = service(config("udp", udp.local_addr().unwrap()));
    let udp_task = tokio::spawn(async move {
        let mut buf = [0; 1024];
        let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
        let mut r = wire::parse(&answer(&buf[..n], 0)).unwrap();
        r.metadata.truncation = true;
        udp.send_to(&r.to_vec().unwrap(), peer).await.unwrap();
    });
    let tcp_task = tokio::spawn(async move {
        let (mut s, _) = tcp.accept().await.unwrap();
        let q = read_frame(&mut s).await.unwrap().unwrap();
        write_frame(&mut s, &answer(&q, 50)).await.unwrap();
    });
    let request = query(19, "large.test.");
    let reply = svc
        .exchange(QueryContext::default(), &request)
        .await
        .unwrap();
    assert!(reply.len() <= 512);
    let reply = wire::parse(&reply).unwrap();
    assert!(reply.truncation);
    assert!(reply.answers.is_empty());
    assert_eq!(reply.id, 19);
    // Cache stores the full pre-truncation response so TCP retries do not hit the upstream again.
    let reply = svc
        .exchange(
            QueryContext {
                transport: Transport::Tcp,
                exit: Exit::default(),
            },
            &request,
        )
        .await
        .unwrap();
    assert_eq!(wire::parse(&reply).unwrap().answers.len(), 50);
    udp_task.await.unwrap();
    tcp_task.await.unwrap();
}

#[tokio::test]
async fn timeout_uses_configured_backup_within_total_deadline() {
    let stalled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let backup = udp_server().await;
    let mut cfg = config("udp", stalled.local_addr().unwrap());
    cfg.timeout_ms = 200;
    cfg.upstream
        .push(config("udp", backup.address).upstream.remove(0));
    cfg.upstream[1].name = "backup".into();
    let svc = service(cfg);
    let start = tokio::time::Instant::now();
    let data = svc
        .exchange(QueryContext::default(), &query(51, "fallback.test."))
        .await
        .unwrap();
    assert_eq!(wire::parse(&data).unwrap().answers.len(), 1);
    assert!(start.elapsed() < Duration::from_millis(400));
    let mut buf = [0; 1024];
    assert!(stalled.try_recv_from(&mut buf).is_ok());
}

#[tokio::test]
async fn nxdomain_is_a_valid_response_and_does_not_trigger_backup() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config("udp", udp.local_addr().unwrap());
    cfg.upstream.push(
        config("udp", backup.local_addr().unwrap())
            .upstream
            .remove(0),
    );
    cfg.upstream[1].name = "backup".into();
    let svc = service(cfg);
    let task = tokio::spawn(async move {
        let mut buf = [0; 1024];
        let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
        let q = wire::query(&buf[..n]).unwrap();
        udp.send_to(&wire::failure(&q, ResponseCode::NXDomain).unwrap(), peer)
            .await
            .unwrap();
    });
    let data = svc
        .exchange(QueryContext::default(), &query(20, "absent.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&data).unwrap().response_code,
        ResponseCode::NXDomain
    );
    let mut buf = [0; 1024];
    assert!(backup.try_recv_from(&mut buf).is_err());
    task.await.unwrap();
}

#[tokio::test]
async fn overload_and_cancellation_release_global_permits() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config("udp", socket.local_addr().unwrap());
    cfg.max_inflight = 1;
    let svc = service(cfg);
    let first = svc.clone();
    let task = tokio::spawn(async move {
        first
            .exchange(QueryContext::default(), &query(1, "slow.test."))
            .await
    });
    let mut buf = [0; 1024];
    socket.recv_from(&mut buf).await.unwrap();
    let reply = svc
        .exchange(QueryContext::default(), &query(2, "busy.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().response_code,
        ResponseCode::ServFail
    );
    task.abort();
    let _ = task.await;
    assert_eq!(svc.permits.available_permits(), 1);
    let datagrams = svc.outbound().udp_session(Exit::default()).await.unwrap();
    let target = Target {
        host: "192.0.2.53".into(),
        port: 53,
    };
    datagrams
        .send_to(&target, &query(3, "cancel.test."))
        .await
        .unwrap();
    socket.recv_from(&mut buf).await.unwrap();
    drop(datagrams);
    tokio::task::yield_now().await;
    for _ in 0..10 {
        if svc.permits.available_permits() == 1 {
            return;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(svc.permits.available_permits(), 1);
}

#[tokio::test]
async fn malformed_requests_and_unsupported_operations_do_not_reach_backend() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let svc = service(config("udp", socket.local_addr().unwrap()));
    assert!(
        svc.exchange(QueryContext::default(), &[0; 11])
            .await
            .is_err()
    );
    let mut q = wire::query(&query(2, "notify.test.")).unwrap();
    q.metadata.op_code = OpCode::Notify;
    let data = svc
        .exchange(QueryContext::default(), &q.to_vec().unwrap())
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&data).unwrap().response_code,
        ResponseCode::Refused
    );
    let mut buf = [0; 1024];
    assert!(socket.try_recv_from(&mut buf).is_err());
}

#[tokio::test]
async fn listeners_support_udp_and_pipelined_tcp_and_release_ports() {
    let backend = udp_server().await;
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let mut cfg = config("udp", backend.address);
    cfg.listen = vec![crate::Listener::Address(address)];
    let svc = service(cfg);
    let listeners = Listeners::bind(&svc).unwrap();
    let task = tokio::spawn(listeners.serve(svc, Exit::default()));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(&query(11, "udp.test."), address).await.unwrap();
    let mut buf = [0; 1024];
    let (n, source) = udp.recv_from(&mut buf).await.unwrap();
    assert_eq!(source, address);
    assert_eq!(wire::parse(&buf[..n]).unwrap().id, 11);
    let mut tcp = TcpStream::connect(address).await.unwrap();
    write_frame(&mut tcp, &query(12, "tcp.test."))
        .await
        .unwrap();
    write_frame(&mut tcp, &query(13, "pipeline.test."))
        .await
        .unwrap();
    for id in [12, 13] {
        assert_eq!(
            wire::parse(&read_frame(&mut tcp).await.unwrap().unwrap())
                .unwrap()
                .id,
            id
        );
    }
    drop(tcp);
    task.abort();
    let _ = task.await;
    tokio::task::yield_now().await;
    std::net::TcpListener::bind(address).unwrap();
    std::net::UdpSocket::bind(address).unwrap();
}

#[tokio::test]
async fn failed_listener_bind_releases_previously_bound_addresses() {
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = first.local_addr().unwrap();
    drop(first);
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cfg = config("udp", "127.0.0.1:53".parse().unwrap());
    cfg.listen = vec![address, occupied.local_addr().unwrap()]
        .into_iter().map(crate::Listener::Address).collect();
    assert!(Listeners::bind(&service(cfg)).is_err());
    std::net::UdpSocket::bind(address).unwrap();
    std::net::TcpListener::bind(address).unwrap();
}

#[test]
fn configuration_rejects_bootstrap_loops_and_accepts_all_protocols() {
    for protocol in ["udp", "tcp", "dot", "doq"] {
        let cfg = config(protocol, "127.0.0.1:53".parse().unwrap());
        assert!(cfg.validate().is_ok());
        let mut invalid = cfg.clone();
        invalid.upstream[0].server = Some("resolver.test".into());
        assert!(invalid.validate().is_err());
        invalid.upstream[0].bootstrap = vec![Ipv4Addr::LOCALHOST.into()];
        assert!(invalid.validate().is_ok());
    }
    let cfg: Config = serde_json::from_value(serde_json::json!({"upstream":[{"name":"doh","type":"doh","url":"https://resolver.test/dns-query","bootstrap":["127.0.0.1"]}],"listen":"127.0.0.1:5353"})).unwrap();
    assert!(cfg.validate().is_ok());
    assert_eq!(cfg.listen.len(), 1);
    let mut invalid = cfg.clone();
    invalid.upstream[0].url = Some("https://resolver.test:0/dns-query".into());
    assert!(invalid.validate().is_err());
    invalid = cfg.clone();
    invalid.timeout_ms = u64::MAX;
    assert!(invalid.validate().is_err());
    for value in [
        serde_json::json!({"upstream":[]}),
        serde_json::json!({"upstream":[],"timeout":5}),
        serde_json::json!({"upstream":[],"hijack":["udp:5353"]}),
    ] {
        assert!(serde_json::from_value::<Config>(value).map_or(true, |c| c.validate().is_err()));
    }
}

fn system_config() -> Config {
    serde_json::from_value(serde_json::json!({
        "upstream": [{"name": "local", "type": "system"}],
        "timeoutMs": 2000
    }))
    .unwrap()
}

#[test]
fn system_backend_needs_no_outbound_and_rejects_network_options() {
    let config = system_config();
    config.validate().unwrap();
    Service::new(config.clone(), |_| {
        panic!("system backend must not create an outbound")
    })
    .unwrap();
    let json = serde_json::to_value(&config).unwrap();
    assert!(json["upstream"][0].get("outbound").is_none());
    for (field, value) in [
        ("server", serde_json::json!("127.0.0.1")),
        ("port", serde_json::json!(53)),
        ("url", serde_json::json!("https://resolver.test/dns-query")),
        ("serverName", serde_json::json!("resolver.test")),
        ("bootstrap", serde_json::json!(["127.0.0.1"])),
        ("outbound", serde_json::json!("DIRECT")),
    ] {
        let mut json = json.clone();
        json["upstream"][0][field] = value;
        let invalid: Config = serde_json::from_value(json).unwrap();
        assert!(invalid.validate().is_err(), "{field}");
    }
}

#[test]
fn system_backend_requires_user_bypass_for_local_capture() {
    let mut config = system_config();
    config.hijack = vec![Hijack::Udp53];
    assert!(config.validate_system_capture(true, 123, &[]).is_err());
    assert!(config.validate_system_capture(true, 123, &[456]).is_err());
    config.validate_system_capture(true, 123, &[123]).unwrap();
    config.validate_system_capture(false, 123, &[]).unwrap();
    config.hijack.clear();
    config.validate_system_capture(true, 123, &[]).unwrap();
    let config = self::config("udp", "127.0.0.1:53".parse().unwrap());
    config.validate_system_capture(true, 123, &[]).unwrap();
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[tokio::test]
async fn system_backend_resolves_localhost_without_network_outbound() {
    let service = Service::new(system_config(), |_| panic!("unexpected outbound")).unwrap();
    for kind in [RecordType::A, RecordType::AAAA] {
        let request = lookup::request("localhost", Some(&kind.to_string())).unwrap();
        let question = wire::query(&request).unwrap();
        let response = service
            .exchange(QueryContext::default(), &request)
            .await
            .unwrap();
        let reply = wire::response(&response, &question, question.id).unwrap();
        assert_eq!(reply.response_code, ResponseCode::NoError, "{kind}");
        assert!(!reply.authoritative);
        assert!(!reply.authentic_data);
        assert!(!reply.answers.is_empty(), "{kind}");
        for record in &reply.answers {
            assert_eq!(record.record_type(), kind);
            match &record.data {
                RData::A(address) => assert!(address.0.is_loopback()),
                RData::AAAA(address) => assert!(address.0.is_loopback()),
                other => panic!("unexpected record: {other:?}"),
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn system_backend_honors_hosts_mapping_and_missing_address_family() {
    // Entry present in macOS default /etc/hosts; does not exist in public DNS, so no system file changes are needed.
    let service = Service::new(system_config(), |_| panic!("unexpected outbound")).unwrap();
    let request = lookup::request("broadcasthost", Some("A")).unwrap();
    let response = service
        .exchange(QueryContext::default(), &request)
        .await
        .unwrap();
    let reply = wire::parse(&response).unwrap();
    assert_eq!(reply.response_code, ResponseCode::NoError);
    assert!(reply.answers.iter().any(
        |record| matches!(&record.data, RData::A(address) if address.0 == Ipv4Addr::BROADCAST)
    ));
    let request = lookup::request("broadcasthost", Some("AAAA")).unwrap();
    let response = service
        .exchange(QueryContext::default(), &request)
        .await
        .unwrap();
    let reply = wire::parse(&response).unwrap();
    assert_eq!(reply.response_code, ResponseCode::NoError);
    assert!(reply.answers.is_empty());
}

#[tokio::test]
async fn system_backend_failure_uses_next_configured_backend() {
    let backend = udp_server().await;
    let mut config = system_config();
    let mut network = self::config("udp", backend.address).upstream.remove(0);
    network.name = "backup".into();
    config.upstream.push(network);
    let service = service(config);
    let mut question = wire::query(&query(321, "fallback.test.")).unwrap();
    question.queries[0].set_query_class(hickory_proto::rr::DNSClass::CH);
    let reply = service
        .exchange(QueryContext::default(), &wire::encode(&question).unwrap())
        .await
        .unwrap();
    let reply = wire::response(&reply, &question, 321).unwrap();
    assert_eq!(reply.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers.len(), 1);
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[tokio::test]
#[ignore = "requires working system DNS network access"]
async fn system_backend_queries_native_records_and_negative_answers() {
    let mut config = system_config();
    config.timeout_ms = 10000;
    let service = Service::new(config, |_| panic!("unexpected outbound")).unwrap();
    for (name, kind) in [
        ("example.com", "TXT"),
        ("cloudflare.com", "HTTPS"),
        ("127.0.0.1", "PTR"),
    ] {
        let request = lookup::request(name, Some(kind)).unwrap();
        let question = wire::query(&request).unwrap();
        let reply = service
            .exchange(QueryContext::default(), &request)
            .await
            .unwrap();
        let reply = wire::response(&reply, &question, question.id).unwrap();
        assert_eq!(reply.response_code, ResponseCode::NoError, "{name} {kind}");
        assert!(
            reply
                .answers
                .iter()
                .any(|record| record.record_type() == question.queries[0].query_type()),
            "{name} {kind}: {reply:?}"
        );
    }
    let request = lookup::request("cage-system-negative.invalid", Some("A")).unwrap();
    let response = service
        .exchange(QueryContext::default(), &request)
        .await
        .unwrap();
    let reply = wire::parse(&response).unwrap();
    assert!(
        matches!(
            reply.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ),
        "{reply:?}"
    );
    assert!(reply.answers.is_empty());
}

pub(super) fn certificate(
    alpn: &[u8],
) -> (
    tokio_rustls::rustls::ServerConfig,
    Arc<tokio_rustls::rustls::ClientConfig>,
) {
    use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["resolver.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !alpn.is_empty() {
        server.alpn_protocols = vec![alpn.to_vec()];
        client.alpn_protocols = vec![alpn.to_vec()];
    }
    (server, Arc::new(client))
}
async fn dot_server(tls: tokio_rustls::rustls::ServerConfig) -> Server {
    dot_server_with_response(tls, |q| answer(q, 1)).await
}

async fn dot_server_with_response(
    tls: tokio_rustls::rustls::ServerConfig,
    response: fn(&[u8]) -> Vec<u8>,
) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap(); let acceptor = acceptor.clone();
                    tasks.spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else { return; };
                        while let Ok(Some(q)) = read_frame(&mut tls).await {
                            if write_frame(&mut tls, &response(&q)).await.is_err() {
                                break;
                            }
                        }
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    Server { address, task }
}
fn trusted_service(mut cfg: Config, tls: Arc<tokio_rustls::rustls::ClientConfig>) -> Arc<Service> {
    cfg.upstream[0].server_name = Some("resolver.test".into());
    let mut svc = service(cfg);
    let Backend::Network(backend) = &mut Arc::get_mut(&mut svc).unwrap().backends[0] else {
        panic!("expected network backend")
    };
    backend.tls = Some(tls);
    svc
}

#[tokio::test]
async fn dot_performs_authenticated_tls_and_rejects_untrusted_and_wrong_names() {
    let (server_tls, client_tls) = certificate(b"");
    let backend = dot_server(server_tls).await;
    let cfg = config("dot", backend.address);
    let svc = trusted_service(cfg.clone(), client_tls.clone());
    let reply = svc
        .exchange(QueryContext::default(), &query(99, "dot.test."))
        .await
        .unwrap();
    assert_eq!(wire::parse(&reply).unwrap().answers.len(), 1);
    let svc = service(cfg.clone());
    let reply = svc
        .exchange(QueryContext::default(), &query(99, "dot.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().response_code,
        ResponseCode::ServFail
    );
    let mut wrong = trusted_service(cfg, client_tls);
    let Backend::Network(backend) = &mut Arc::get_mut(&mut wrong).unwrap().backends[0] else {
        panic!("expected network backend")
    };
    backend.config.server_name = Some("wrong.test".into());
    let reply = wrong
        .exchange(QueryContext::default(), &query(99, "dot.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().response_code,
        ResponseCode::ServFail
    );
}

#[tokio::test]
async fn node_dnssec_requires_authenticated_aliases_and_addresses() {
    use hickory_proto::rr::rdata::{
        AAAA, CNAME, HTTPS,
        svcb::{EchConfigList, IpHint, SVCB, SvcParamKey, SvcParamValue},
    };

    let (server_tls, client_tls) = certificate(b"");
    let backend = dot_server_with_response(server_tls, |request| {
        let query = wire::query(request).unwrap();
        let question = &query.queries[0];
        let name = question.name().clone();
        let host = name.to_ascii();
        let kind = question.query_type();
        let mut reply = Message::new(query.id, MessageType::Response, OpCode::Query);
        reply.metadata.recursion_available = true;
        reply.add_query(question.clone());

        let (signed, data) = match (host.as_str(), kind) {
            ("unsigned-alias.test.", _) => (
                false,
                RData::CNAME(CNAME(Name::from_ascii("signed.test.").unwrap())),
            ),
            ("signed-alias.test.", _) => (
                true,
                RData::CNAME(CNAME(Name::from_ascii("signed.test.").unwrap())),
            ),
            ("signed.test.", RecordType::A) => (true, RData::A(A(Ipv4Addr::LOCALHOST))),
            (host, RecordType::HTTPS) => (
                host == "signed-ech.test.",
                RData::HTTPS(HTTPS(SVCB::new(
                    1,
                    Name::from_ascii("unsigned.test.").unwrap(),
                    vec![
                        (
                            SvcParamKey::Ipv4Hint,
                            SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(192, 0, 2, 15))])),
                        ),
                        (
                            SvcParamKey::EchConfigList,
                            SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
                        ),
                    ],
                ))),
            ),
            (_, RecordType::AAAA) => (false, RData::AAAA(AAAA(std::net::Ipv6Addr::LOCALHOST))),
            _ => (false, RData::A(A(Ipv4Addr::LOCALHOST))),
        };
        reply.metadata.authentic_data =
            signed && query.metadata.authentic_data && !query.metadata.checking_disabled;
        reply.add_answer(Record::from_rdata(name, 60, data));
        reply.to_vec().unwrap()
    })
    .await;
    let service = trusted_service(config("dot", backend.address), client_tls);
    let strict = NodeResolver::for_test(service.clone(), true);
    let ordinary = NodeResolver::for_test(service, false);
    let exit = Exit::default();

    assert_eq!(
        strict.resolve("[2001:db8::1]", 443, exit).await.unwrap(),
        ["[2001:db8::1]:443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(
        strict.resolve("signed-alias.test", 443, exit).await.unwrap(),
        ["127.0.0.1:443".parse::<SocketAddr>().unwrap()]
    );
    for host in ["unsigned-alias.test", "unsigned.test"] {
        assert_eq!(
            strict.resolve(host, 443, exit).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    assert_eq!(
        ordinary.resolve("unsigned-alias.test", 443, exit).await.unwrap(),
        [
            "127.0.0.1:443".parse::<SocketAddr>().unwrap(),
            "[::1]:443".parse::<SocketAddr>().unwrap(),
        ]
    );
    let ech = https::EchResolver::with_resolver(strict);
    let endpoints = ech
        .discover("signed-ech.test", 443, https::HttpsTransport::Tcp, exit)
        .await
        .unwrap();
    assert_eq!(endpoints.len(), 1);
    assert_eq!(
        endpoints[0].addresses,
        ["192.0.2.15:443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(endpoints[0].config_list, [1, 2, 3]);
    assert_eq!(
        ech.discover("unsigned-ech.test", 443, https::HttpsTransport::Tcp, exit)
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn doq_reuses_one_connection_with_independent_streams_and_reconnects_after_close() {
    let (server_tls, client_tls) = certificate(b"doq");
    let server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(server)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = endpoint.local_addr().unwrap();
    async fn respond(connection: &quinn::Connection) {
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let q = read_frame(&mut recv).await.unwrap().unwrap();
        assert_eq!(q.len() % 128, 0);
        let message = wire::query(&q).unwrap();
        assert_eq!(message.id, 0);
        assert!(
            message
                .edns
                .unwrap()
                .option(hickory_proto::rr::rdata::opt::EdnsCode::Padding)
                .is_some()
        );
        let mut extra = [0];
        assert_eq!(
            tokio::io::AsyncReadExt::read(&mut recv, &mut extra)
                .await
                .unwrap(),
            0
        );
        write_frame(&mut send, &answer(&q, 1)).await.unwrap();
        send.finish().unwrap();
    }
    let task = tokio::spawn(async move {
        // Two consecutive queries share a single handshake, using one bidirectional stream each.
        let first = endpoint.accept().await.unwrap().await.unwrap();
        respond(&first).await;
        respond(&first).await;
        // Close the connection when the third query arrives; the client retries on a new connection.
        let _pending = first.accept_bi().await.unwrap();
        first.close(0u32.into(), b"");
        let second = endpoint.accept().await.unwrap().await.unwrap();
        respond(&second).await;
        // Dropping the service closes the connection with DOQ_NO_ERROR.
        assert!(matches!(
            second.closed().await,
            quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 0u32.into()
        ));
    });
    let svc = trusted_service(config("doq", address), client_tls);
    for (id, name) in [
        (513, "doq.test."),
        (514, "again.doq.test."),
        (515, "reconnect.doq.test."),
    ] {
        let reply = svc
            .exchange(QueryContext::default(), &query(id, name))
            .await
            .unwrap();
        let message = wire::parse(&reply).unwrap();
        assert_eq!(message.id, id);
        assert_eq!(message.answers.len(), 1);
    }
    drop(svc);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn doh_multiplexes_one_http2_connection_and_validates_content_type() {
    let (server_tls, client_tls) = certificate(b"h2");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let mut h2 = h2::server::handshake(tls).await.unwrap();
        for valid in [true, false] {
            let (request, mut responder) = h2.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), "POST");
            assert_eq!(request.uri().path(), "/dns-query");
            assert_eq!(request.headers()["content-type"], "application/dns-message");
            let mut body = request.into_body();
            let mut wire = Vec::new();
            while let Some(part) = body.data().await {
                let part = part.unwrap();
                wire.extend_from_slice(&part);
                body.flow_control().release_capacity(part.len()).unwrap();
            }
            let response = http::Response::builder()
                .status(200)
                .header(
                    "content-type",
                    if valid {
                        "application/dns-message"
                    } else {
                        "text/html"
                    },
                )
                .body(())
                .unwrap();
            let mut send = responder.send_response(response, false).unwrap();
            send.send_data(bytes::Bytes::from(answer(&wire, 1)), true)
                .unwrap();
        }
        while h2.accept().await.is_some() {}
        listener
    });
    let mut cfg = config("doh", address);
    cfg.upstream[0].server = None;
    cfg.upstream[0].port = None;
    cfg.upstream[0].url = Some(format!(
        "https://resolver.test:{}/dns-query",
        address.port()
    ));
    cfg.upstream[0].bootstrap = vec![address.ip()];
    let svc = trusted_service(cfg, client_tls);
    let reply = svc
        .exchange(QueryContext::default(), &query(76, "doh.test."))
        .await
        .unwrap();
    assert_eq!(wire::parse(&reply).unwrap().answers.len(), 1);
    let reply = svc
        .exchange(QueryContext::default(), &query(77, "invalid.doh.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().response_code,
        ResponseCode::ServFail
    );
    drop(svc);
    let listener = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    // Invalid response content type is not treated as a connection failure; both queries share one connection.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cache_answers_repeated_questions_without_backend_until_ttl_expires() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let queries = count.clone();
    let _server = Server {
        address,
        task: tokio::spawn(async move {
            let mut buf = vec![0; 65536];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                queries.fetch_add(1, Ordering::SeqCst);
                let mut reply = wire::parse(&answer(&buf[..n], 1)).unwrap();
                reply.answers[0].ttl = 1;
                socket.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        }),
    };
    let svc = service(config("udp", address));
    let ask = async |id, name| {
        let reply = svc
            .exchange(QueryContext::default(), &query(id, name))
            .await
            .unwrap();
        wire::parse(&reply).unwrap()
    };
    assert_eq!(ask(1, "cache.test.").await.answers.len(), 1);
    // Cache hits preserve the new request's transaction ID and question name casing.
    let hit = ask(2, "CACHE.Test.").await;
    assert_eq!(hit.id, 2);
    assert_eq!(hit.queries[0].name().to_ascii(), "CACHE.Test.");
    assert_eq!(hit.answers.len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(ask(3, "cache.test.").await.answers.len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

struct EchoOutbound(Arc<AtomicUsize>);
impl Outbound for EchoOutbound {
    fn connect_tcp<'a>(&'a self, _target: &'a Target, _exit: Exit) -> outbound::Connecting<'a> {
        Box::pin(async move { Err(outbound::Error::Unsupported) })
    }
    fn udp_session<'a>(&'a self, _exit: Exit) -> outbound::UdpConnecting<'a> {
        Box::pin(async move {
            let (tx, rx) = tokio::sync::mpsc::channel(32);
            Ok(Box::new(EchoDatagrams {
                count: self.0.clone(),
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }) as Box<dyn Datagrams>)
        })
    }
}
struct EchoDatagrams {
    count: Arc<AtomicUsize>,
    tx: tokio::sync::mpsc::Sender<(Target, Vec<u8>)>,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Target, Vec<u8>)>>,
}
impl Datagrams for EchoDatagrams {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> outbound::Io<'a, ()> {
        Box::pin(async move {
            self.count.fetch_add(1, Ordering::Relaxed);
            self.tx
                .send((target.clone(), payload.to_vec()))
                .await
                .map_err(io::Error::other)
        })
    }
    fn recv_from(&self) -> outbound::Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::Error::other("closed"))
        })
    }
}
#[tokio::test]
async fn common_outbound_intercepts_dns_and_preserves_other_datagrams() {
    // Hints are process-wide; use a dedicated answer IP so parallel listener tests do not record other domains.
    let address = Ipv4Addr::new(198, 18, 50, 1);
    let backend = udp_server_answering(address).await;
    let svc = service(config("udp", backend.address));
    let count = Arc::new(AtomicUsize::new(0));
    // Observe sits outside interception so hijacked responses also populate hints.
    let outbound = observe(svc.wrap(Arc::new(EchoOutbound(count.clone()))), Some(&svc));
    let address = address.into();
    let udp = outbound.udp_session(Exit::default()).await.unwrap();
    let dns = Target {
        host: "192.0.2.53".into(),
        port: 53,
    };
    let other = Target {
        host: "192.0.2.53".into(),
        port: 443,
    };
    udp.send_to(&other, b"quic").await.unwrap();
    udp.send_to(&dns, &query(66, "wrap.test.")).await.unwrap();
    for _ in 0..2 {
        let (peer, data) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from())
            .await
            .unwrap()
            .unwrap();
        if peer == other {
            assert_eq!(&data, b"quic");
        } else {
            assert_eq!(peer, dns);
            assert_eq!(wire::parse(&data).unwrap().answers.len(), 1);
        }
    }
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert_eq!(Hints::global().candidates(address), ["wrap.test"]);
    let mut stream = outbound.connect_tcp(&dns, Exit::default()).await.unwrap();
    write_frame(&mut stream, &query(67, "tcp-wrap.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&read_frame(&mut stream).await.unwrap().unwrap())
            .unwrap()
            .id,
        67
    );
    // Frames remain intact even when length prefix and payload arrive in separate reads.
    assert_eq!(
        Hints::global().candidates(address),
        ["tcp-wrap.test", "wrap.test"]
    );
}
#[tokio::test]
async fn records_hijacked_queries_once_and_pairs_observed_plain_queries_with_origin() {
    let recorder = records::Recorder::global();
    let (generation, receiver) = recorder.install();
    recorder.enable(generation, true);
    let backend = udp_server().await;
    let svc = service(config("udp", backend.address));
    let origin = Arc::new(outbound::origin::Origin {
        connection: Some(("instance".into(), 9)),
        app_name: "app".into(),
        route: "DIRECT".into(),
        ..Default::default()
    });
    let target = Target {
        host: "192.0.2.53".into(),
        port: 53,
    };
    // Hijacked: recorded once by the DNS service, not duplicated by outer observation.
    let hijacking = observe(
        svc.wrap(Arc::new(EchoOutbound(Arc::default()))),
        Some(&svc),
    );
    let udp = outbound::origin::scope(origin.clone(), hijacking.udp_session(Exit::default()))
        .await
        .unwrap();
    for id in [1, 2] {
        udp.send_to(&target, &query(id, "hijacked.records.test."))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), udp.recv_from())
            .await
            .unwrap()
            .unwrap();
    }
    // Plaintext: queries left unanswered in the same session are recorded as unanswered on session close.
    let plain = observe(Arc::new(EchoOutbound(Arc::default())), None);
    let udp = outbound::origin::scope(origin, plain.udp_session(Exit::default()))
        .await
        .unwrap();
    udp.send_to(&target, &query(3, "observed.records.test."))
        .await
        .unwrap();
    udp.recv_from().await.unwrap();
    udp.send_to(&target, &query(4, "lost.records.test."))
        .await
        .unwrap();
    drop(udp);
    recorder.uninstall(generation);
    let records: Vec<_> = receiver
        .try_iter()
        .filter(|record| {
            wire::parse(&record.request)
                .is_ok_and(|m| m.queries[0].name.to_ascii().ends_with(".records.test."))
        })
        .collect();
    let summary: Vec<_> = records
        .iter()
        .map(|r| (r.source, r.answered_by, r.outcome.map(Outcome::code), r.response.is_some()))
        .collect();
    assert_eq!(
        summary,
        [
            (records::Source::Hijacked, Some("upstream"), Some("answer"), true),
            (records::Source::Hijacked, Some("memoryCache"), Some("answer"), true),
            (records::Source::Observed, None, None, true),
            (records::Source::Observed, None, None, false),
        ]
    );
    assert_eq!(records[0].attempts.len(), 1);
    assert_eq!(records[0].attempts[0].outcome, "answer");
    assert!(records[1].attempts.is_empty());
    for record in &records {
        assert_eq!(record.server.as_deref(), Some("192.0.2.53:53"));
        let origin = record.origin.as_ref().unwrap();
        assert_eq!(origin.connection, Some(("instance".into(), 9)));
    }
}
#[tokio::test]
async fn tcp_only_hijack_does_not_intercept_udp_53() {
    let mut cfg = config("udp", "127.0.0.1:53".parse().unwrap());
    cfg.hijack = vec![Hijack::Tcp53];
    let svc = service(cfg);
    let count = Arc::new(AtomicUsize::new(0));
    let outbound = svc.wrap(Arc::new(EchoOutbound(count.clone())));
    let udp = outbound.udp_session(Exit::default()).await.unwrap();
    let target = Target {
        host: "192.0.2.53".into(),
        port: 53,
    };
    udp.send_to(&target, b"opaque").await.unwrap();
    assert_eq!(udp.recv_from().await.unwrap(), (target, b"opaque".to_vec()));
    assert_eq!(count.load(Ordering::Relaxed), 1);
}

#[test]
fn lookup_builds_queries_and_renders_answers() {
    let ptr = wire::query(&lookup::request("192.0.2.1", None).unwrap()).unwrap();
    assert_eq!(ptr.queries[0].query_type(), RecordType::PTR);
    assert_eq!(ptr.queries[0].name().to_string(), "1.2.0.192.in-addr.arpa.");
    assert!(lookup::request("192.0.2.1", Some("A")).is_err());
    assert!(lookup::request("example.test", Some("bogus")).is_err());

    let request = lookup::request("example.test", Some("a")).unwrap();
    let text = lookup::render(&answer(&request, 1)).unwrap();
    assert!(text.contains("Query: example.test. A"));
    assert!(text.contains("Status: No Error"));
    assert!(text.contains("192.0.2.0"));
    assert!(
        lookup::render(&answer(&request, 0))
            .unwrap()
            .contains("No answer records")
    );
}

#[tokio::test]
async fn local_name_answers_without_backend_and_other_names_still_resolve() {
    let backend = udp_server().await;
    let service = Service::with_local(
        config("udp", backend.address),
        Some(("Cage.Internal", Ipv4Addr::new(198, 19, 255, 254))),
        None,
        |_| Ok(Arc::new(Direct)),
    )
    .unwrap();
    let ask = async |name: &str, kind| {
        let mut q = Message::new(7, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        let reply = service
            .exchange(QueryContext::default(), &q.to_vec().unwrap())
            .await
            .unwrap();
        wire::parse(&reply).unwrap()
    };
    let a = ask("cage.internal.", RecordType::A).await;
    assert_eq!(a.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        a.answers[0].data,
        RData::A(A(Ipv4Addr::new(198, 19, 255, 254)))
    );
    for kind in [RecordType::AAAA, RecordType::HTTPS] {
        let empty = ask("CAGE.internal.", kind).await;
        assert_eq!(empty.metadata.response_code, ResponseCode::NoError);
        assert!(empty.answers.is_empty());
    }
    let sub = ask("api.cage.internal.", RecordType::A).await;
    assert_eq!(sub.metadata.response_code, ResponseCode::NXDomain);
    let other = ask("example.test.", RecordType::A).await;
    assert_eq!(other.answers.len(), 1);
    assert_eq!(
        other.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 0)))
    );
}

#[tokio::test]
async fn hijacked_queries_for_an_unavailable_family_get_empty_answers() {
    let server = udp_server().await;
    let svc = service(config("udp", server.address));
    svc.restrict_families(Box::new(|name| (true, name != "v4.test")));
    let via = || records::Via { source: records::Source::Hijacked, encrypted: None, origin: None, client: None, server: None };
    let ask = |kind| {
        let mut q = Message::new(30, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(Name::from_ascii("v4.test.").unwrap(), kind));
        q.to_vec().unwrap()
    };
    let hijacked = svc.exchange_via(QueryContext::default(), &ask(RecordType::AAAA), via()).await.unwrap();
    let hijacked = wire::parse(&hijacked).unwrap();
    assert_eq!((hijacked.response_code, hijacked.answers.len()), (ResponseCode::NoError, 0));
    let available = svc.exchange_via(QueryContext::default(), &ask(RecordType::A), via()).await.unwrap();
    assert_eq!(wire::parse(&available).unwrap().answers.len(), 1);
    let diagnostic = svc.exchange_diagnostic(QueryContext::default(), &ask(RecordType::AAAA)).await.unwrap();
    assert_eq!(wire::parse(&diagnostic).unwrap().answers.len(), 1);
}

#[tokio::test]
async fn fake_ip_answers_entry_queries_only_and_restores_domains_for_outbounds() {
    struct Recorder(std::sync::Mutex<Vec<Target>>);
    impl Outbound for Recorder {
        fn connect_tcp<'a>(&'a self, target: &'a Target, _: Exit) -> outbound::Connecting<'a> {
            self.0.lock().unwrap().push(target.clone());
            Box::pin(async { Err(outbound::Error::Unsupported) })
        }
    }
    let request = |id, name: &str, kind| {
        let mut q = Message::new(id, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        q.to_vec().unwrap()
    };
    let backend = udp_server().await;
    let mut cfg = config("udp", backend.address);
    cfg.fake_ip = Some(
        serde_json::from_value(serde_json::json!({
            "enabled": true, "mode": "exclude", "domainSuffix": ["real.fake-ip.test"],
            "inet4Range": "240.0.4.0/24", "ttl": 1
        }))
        .unwrap(),
    );
    let svc = service(cfg);
    svc.require_addresses(Box::new(|name| name.starts_with("ip.")));
    FakeIp::global().configure(svc.config().fake_ip.as_ref(), &[]);
    let session = svc.outbound().udp_session(Exit::default()).await.unwrap();
    let client = Target {
        host: "127.0.0.1".into(),
        port: 5300,
    };
    let ask = async |id, name: &str, kind| {
        session
            .send_to(&client, &request(id, name, kind))
            .await
            .unwrap();
        let (_, reply) = session.recv_from().await.unwrap();
        wire::parse(&reply).unwrap()
    };
    let fake = ask(1, "www.fake-ip.test.", RecordType::A).await;
    let address = fake.answers[0].data.ip_addr().unwrap();
    assert!(
        "240.0.4.0/24"
            .parse::<ipnet::IpNet>()
            .unwrap()
            .contains(&address)
    );
    assert_eq!(fake.answers[0].ttl, 1);
    assert_eq!(
        FakeIp::global().lookup(address),
        FakeIpLookup::Domain("www.fake-ip.test".into())
    );
    // HTTPS records and AAAA (without an IPv6 range) could leak real addresses, so both return empty answers.
    for kind in [RecordType::HTTPS, RecordType::AAAA] {
        let reply = ask(2, "www.fake-ip.test.", kind).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(reply.answers.is_empty());
    }
    // Exempt domains and internal queries return real addresses.
    let real = ask(3, "a.real.fake-ip.test.", RecordType::A).await;
    assert_eq!(
        real.answers[0].data.ip_addr(),
        Some(Ipv4Addr::new(192, 0, 2, 0).into())
    );
    let internal = svc
        .exchange(QueryContext::default(), &query(4, "www.fake-ip.test."))
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&internal).unwrap().answers[0].data.ip_addr(),
        Some(Ipv4Addr::new(192, 0, 2, 0).into())
    );
    let remote = svc.exchange_encrypted(
        QueryContext::default(),
        crate::EncryptedProtocol::Doq,
        &query(0, "www.fake-ip.test."),
        "127.0.0.1:5300".parse().unwrap(),
        "127.0.0.1:853".parse().unwrap(),
    ).await.unwrap();
    assert_eq!(
        wire::parse(&remote).unwrap().answers[0].data.ip_addr(),
        Some(Ipv4Addr::new(192, 0, 2, 0).into())
    );
    // Domains needing IP-based routing resolve real addresses first.
    let resolved = ask(5, "ip.fake-ip.test.", RecordType::A).await;
    assert_ne!(
        resolved.answers[0].data.ip_addr(),
        Some(Ipv4Addr::new(192, 0, 2, 0).into())
    );
    assert_eq!(
        FakeIp::global().addresses("ip.fake-ip.test"),
        Some(vec![Ipv4Addr::new(192, 0, 2, 0).into()])
    );

    // Proxy receives the domain; direct rewrites to the real IP; unmapped Fake IPs do not connect.
    for (resolve, expected) in [(false, "www.fake-ip.test"), (true, "192.0.2.0")] {
        let recorder = Arc::new(Recorder(Default::default()));
        let outbound = translate_fake_ip(recorder.clone(), Some(svc.clone()), resolve);
        let target = Target {
            host: address.to_string(),
            port: 443,
        };
        assert!(
            outbound
                .connect_tcp(&target, Exit::default())
                .await
                .is_err()
        );
        assert_eq!(recorder.0.lock().unwrap()[0].host, expected);
        let missing = Target {
            host: "240.0.4.254".into(),
            port: 443,
        };
        assert!(
            outbound
                .connect_tcp(&missing, Exit::default())
                .await
                .is_err()
        );
        assert_eq!(recorder.0.lock().unwrap().len(), 1);
        // Normal target domains use the same configured answer cache for direct
        // routes, while a proxy still receives the unmodified domain.
        let ordinary = Target { host: "a.real.fake-ip.test".into(), port: 443 };
        assert!(outbound.connect_tcp(&ordinary, Exit::default()).await.is_err());
        assert_eq!(recorder.0.lock().unwrap().last().unwrap().host,
            if resolve { "192.0.2.0" } else { "a.real.fake-ip.test" });
    }
}

#[test]
fn cache_capacity_is_optional_and_bounded() {
    let parse = |value: serde_json::Value| serde_json::from_value::<Config>(value).unwrap();
    let upstream = serde_json::json!([{"name":"test","type":"system"}]);
    let unset = parse(serde_json::json!({"upstream": upstream}));
    unset.validate().unwrap();
    assert_eq!(unset.cache_capacity, None);
    assert!(serde_json::to_value(&unset).unwrap().get("cacheCapacity").is_none());
    for capacity in [0, 4096, 1_000_000] {
        let config = parse(serde_json::json!({"upstream": upstream, "cacheCapacity": capacity}));
        config.validate().unwrap();
        assert_eq!(config.cache_capacity, Some(capacity));
    }
    assert!(parse(serde_json::json!({"upstream": upstream, "cacheCapacity": 1_000_001})).validate().is_err());
}

#[test]
fn system_resolvers_parse_filters_virtual_loopback_and_deduplicates() {
    let parsed = SystemResolvers::parse_physical(
        "198.18.0.1, fd00:6361:6765:1::1, 127.0.0.1, ::1, 0.0.0.0, ::, 224.0.0.1, 192.168.1.1, 192.168.1.1, 2001:db8::53",
    );
    assert_eq!(
        parsed,
        vec![
            "192.168.1.1:53".parse::<SocketAddr>().unwrap(),
            "[2001:db8::53]:53".parse::<SocketAddr>().unwrap(),
        ]
    );
    let resolvers = SystemResolvers::default();
    assert_eq!(resolvers.generation(), 0);
    resolvers.set(parsed.clone());
    assert_eq!(resolvers.generation(), 1);
    // Identical contents do not increment the generation.
    resolvers.set(parsed);
    assert_eq!(resolvers.generation(), 1);
    resolvers.set(["10.0.0.1:53".parse().unwrap()]);
    assert_eq!(resolvers.generation(), 2);
}

#[tokio::test]
async fn default_client_splits_direct_system_and_proxy_network_fail_closed() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn mock_udp(octet: u8) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((size, peer)) = socket.recv_from(&mut buf).await {
                counter.fetch_add(1, Ordering::SeqCst);
                let q = wire::query(&buf[..size]).unwrap();
                let mut reply = wire::reply(&q, ResponseCode::NoError);
                reply.add_answer(Record::from_rdata(
                    q.queries[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, octet))),
                ));
                let _ = socket.send_to(&wire::encode(&reply).unwrap(), peer).await;
            }
        });
        (addr, hits, task)
    }

    let (sys_a, sys_a_hits, sys_a_task) = mock_udp(11).await;
    let (sys_b, sys_b_hits, sys_b_task) = mock_udp(12).await;
    let (proxy_dns, proxy_dns_hits, proxy_dns_task) = mock_udp(22).await;

    struct FailingOutbound;
    impl Outbound for FailingOutbound {
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
            Box::pin(async { Err(outbound::Error::Connect(io::Error::other("proxy down"))) })
        }
        fn udp_session<'a>(&'a self, _: Exit) -> outbound::UdpConnecting<'a> {
            Box::pin(async { Err(outbound::Error::Connect(io::Error::other("proxy down"))) })
        }
    }

    let mut cfg = default_client_config(vec![Hijack::Udp53, Hijack::Tcp53], vec![Ipv4Addr::LOCALHOST.into()]);
    cfg.timeout_ms = 500;
    cfg.upstream[1] = Upstream {
        name: "proxy-dns".into(),
        kind: Protocol::Udp,
        server: Some(proxy_dns.ip().to_string()),
        port: Some(proxy_dns.port()),
        url: None,
        server_name: None,
        bootstrap: Vec::new(),
        outbound: None,
        zero_rtt: None,
    };

    let direct: Arc<dyn Outbound> = Arc::new(Direct);
    let broken: Arc<dyn Outbound> = Arc::new(FailingOutbound);
    let svc = Service::new_default_client(cfg, None, direct.clone()).unwrap();
    assert!(svc.is_default());
    let resolvers = SystemResolvers::new([sys_a]);
    svc.attach_system_resolvers(resolvers.clone());

    let direct_route = direct.clone();
    let proxy_route = direct.clone();
    let broken_route = broken.clone();
    svc.route_queries(Box::new(move |name, _, _, _, _| match name {
        "direct.test" => QueryRoute::Direct {
            outbound: direct_route.clone(),
            index: None,
            interface_index: None,
        },
        "proxy.test" => QueryRoute::Proxy {
            index: 0,
            outbound: proxy_route.clone(),
        },
        "broken-proxy.test" => QueryRoute::Proxy {
            index: 1,
            outbound: broken_route.clone(),
        },
        "blocked.test" => QueryRoute::Block,
        _ => QueryRoute::Direct {
            outbound: direct_route.clone(),
            index: None,
            interface_index: None,
        },
    }));

    let via = || records::Via {
        source: records::Source::Hijacked,
        encrypted: None,
        origin: None,
        client: None,
        server: None,
    };

    // Direct queries only system DNS and never contacts the proxy upstream.
    let reply = svc
        .exchange_via(QueryContext::default(), &query(1, "direct.test."), via())
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().answers[0].data.ip_addr(),
        Some(Ipv4Addr::new(192, 0, 2, 11).into())
    );
    assert_eq!(sys_a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy_dns_hits.load(Ordering::SeqCst), 0);

    // Switching physical-network DNS invalidates stale cache entries and hits the new resolver.
    resolvers.set([sys_b]);
    let reply = svc
        .exchange_via(QueryContext::default(), &query(2, "direct.test."), via())
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().answers[0].data.ip_addr(),
        Some(Ipv4Addr::new(192, 0, 2, 12).into())
    );
    assert_eq!(sys_b_hits.load(Ordering::SeqCst), 1);

    // Proxy queries only the proxy upstream and never touches system DNS.
    let reply = svc
        .exchange_via(QueryContext::default(), &query(3, "proxy.test."), via())
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().answers[0].data.ip_addr(),
        Some(Ipv4Addr::new(192, 0, 2, 22).into())
    );
    assert_eq!(proxy_dns_hits.load(Ordering::SeqCst), 1);
    assert_eq!(sys_a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(sys_b_hits.load(Ordering::SeqCst), 1);

    // Proxy upstream failure returns SERVFAIL and never falls back to local system DNS.
    let reply = svc
        .exchange_via(QueryContext::default(), &query(4, "broken-proxy.test."), via())
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().response_code,
        ResponseCode::ServFail
    );
    assert_eq!(sys_a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(sys_b_hits.load(Ordering::SeqCst), 1);

    // Reject rules directly return REFUSED.
    let reply = svc
        .exchange_via(QueryContext::default(), &query(5, "blocked.test."), via())
        .await
        .unwrap();
    assert_eq!(
        wire::parse(&reply).unwrap().response_code,
        ResponseCode::Refused
    );

    sys_a_task.abort();
    sys_b_task.abort();
    proxy_dns_task.abort();
}
