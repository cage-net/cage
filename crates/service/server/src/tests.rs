use super::*;

#[tokio::test]
async fn http_response_relay_flushes_upload_before_client_eof() {
    let (mut client, accepted) = tokio::io::duplex(32 * 1024);
    let (upstream, mut target) = tokio::io::duplex(32 * 1024);
    let relay = tokio::spawn(relay_http_response(
        accepted,
        tokio::io::BufStream::new(upstream),
        None,
    ));
    let server = tokio::spawn(async move {
        let mut payload = vec![0; 65537];
        target.read_exact(&mut payload).await.unwrap();
        assert!(payload.iter().all(|byte| *byte == 37));
        target.write_all(b"ok").await.unwrap();
        target.shutdown().await.unwrap();
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        client.write_all(&vec![37; 65537]).await.unwrap();
        // Keep the send half open while waiting for the response to cover buffered TLS writes.
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ok");
    })
    .await
    .unwrap();
    server.await.unwrap();
    relay.await.unwrap().unwrap();
}

#[tokio::test]
async fn capture_starts_wildcard_mixed_inbound_and_owns_dns_once() {
    let reserved = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let address = reserved.local_addr().unwrap();
    let dns_reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dns_address = dns_reserved.local_addr().unwrap();
    let config: ProxyConfig = serde_json::from_value(serde_json::json!({"dns":{"listen":[dns_address.to_string()],"upstreams":[{"name":"test","type":"udp","server":"127.0.0.1"}]},"inbounds":[{"name":"mixed","type":"mixed","listen":address.to_string()}]})).unwrap();
    let live = LiveEngine::new(Arc::new(Engine::new(&config).unwrap()), 0);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backend_live = live.clone();
    let backend_stop = stop.clone();
    let (ready, started) = std::sync::mpsc::sync_channel(1);
    drop(reserved);
    drop(dns_reserved);
    let worker = tokio::spawn(serve_with_capture(
        config,
        live,
        stop.clone(),
        Some(ready),
        move |ready| {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async move {
                let _dns = backend_live.start_dns_listeners(Exit::default())?;
                ready.send(()).map_err(|e| e.to_string())?;
                wait_stop(&backend_stop).await;
                Ok(())
            })
        },
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match started.try_recv() {
                Ok(()) => break,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(error) => panic!("startup failed: {error}"),
            }
        }
    })
    .await
    .unwrap();
    let (target, echo) = echo_server(1).await;
    let mut client = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, address.port()))
        .await
        .unwrap();
    client
        .write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut header = [0; 39];
    client.read_exact(&mut header).await.unwrap();
    assert_eq!(&header, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    client.write_all(b"capture").await.unwrap();
    let mut payload = [0; 7];
    client.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"capture");
    drop(client);
    echo.await.unwrap();
    stop.store(true, std::sync::atomic::Ordering::Release);
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    std::net::TcpListener::bind(address).unwrap();
    std::net::TcpListener::bind(dns_address).unwrap();
    std::net::UdpSocket::bind(dns_address).unwrap();
}

#[tokio::test]
async fn managed_default_listener_keeps_its_bound_port_and_forwards() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let config = serde_json::from_value(serde_json::json!({
        "inbounds": [{"name":"system-proxy","type":"mixed","listen":address}],
    }))
    .unwrap();
    let live = LiveEngine::new(Arc::new(Engine::new(&config).unwrap()), 0);
    let stop = Arc::new(AtomicBool::new(false));
    let (ready, started) = std::sync::mpsc::sync_channel(1);
    let worker = tokio::spawn(serve_managed(
        config,
        live,
        stop.clone(),
        ready,
        InboundOptions {
            listener: Some((address, listener)),
            exit: None,
        },
    ));
    let (target, echo) = echo_server(1).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match started.try_recv() {
                Ok(()) => break,
                Err(std::sync::mpsc::TryRecvError::Empty) => tokio::task::yield_now().await,
                Err(error) => panic!("managed listener failed: {error}"),
            }
        }
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = [0; 39];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"probe").await.unwrap();
        let mut payload = [0; 5];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"probe");
        echo.await.unwrap();
        stop.store(true, Ordering::Release);
        worker.await.unwrap().unwrap();
    })
    .await
    .unwrap();
    std::net::TcpListener::bind(address).unwrap();
}

#[tokio::test]
async fn inbound_startup_failure_stops_capture() {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config: ProxyConfig = serde_json::from_value(serde_json::json!({
        "inbounds":[{"name":"occupied","type":"mixed","listen":occupied.local_addr().unwrap().to_string()}],
    })).unwrap();
    let live = LiveEngine::new(Arc::new(Engine::new(&config).unwrap()), 0);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backend_stop = stop.clone();
    let (ready, started) = std::sync::mpsc::sync_channel(1);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        serve_with_capture(config, live, stop.clone(), Some(ready), move |ready| {
            ready.send(()).map_err(|e| e.to_string())?;
            while !backend_stop.load(std::sync::atomic::Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        }),
    )
    .await
    .unwrap();
    assert!(result.unwrap_err().contains("Failed to bind"));
    assert!(stop.load(std::sync::atomic::Ordering::Acquire));
    assert!(started.try_recv().is_err());
}

async fn echo_server(connections: usize) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut bytes = [0; 16];
                let n = stream.read(&mut bytes).await.unwrap();
                stream.write_all(&bytes[..n]).await.unwrap();
            });
        }
    });
    (address, task)
}

fn config(ports: &[u16], rules: &[String]) -> (Arc<Engine>, Vec<InboundConfig>) {
    let inbounds: Vec<_> = ports.iter().enumerate().map(|(index, port)| {
        serde_json::json!({"name": format!("local{index}"), "listen": format!("127.0.0.1:{port}"), "type": "mixed"})
    }).collect();
    let config: ProxyConfig =
        serde_json::from_value(serde_json::json!({"rules":rules,"inbounds":inbounds})).unwrap();
    let engine = Arc::new(Engine::new(&config).unwrap());
    (engine, config.inbounds)
}

fn serve(
    listener: TcpListener,
    inbound: InboundConfig,
    engine: Arc<Engine>,
    addresses: Vec<SocketAddr>,
    count: usize,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..count {
            let (client, peer) = listener.accept().await.unwrap();
            let inbound = inbound.clone();
            let engine = engine.clone();
            let addresses = addresses.clone();
            tasks.push(tokio::spawn(async move {
                match handle(client, peer, &inbound, &engine, &addresses).await {
                    Ok(()) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                        ) => {}
                    Err(error) => panic!("{error}"),
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    })
}

#[tokio::test]
async fn tunnel_entries_preserve_server_half_close_but_http_forward_finishes() {
    tokio::time::timeout(Duration::from_secs(3), async {
        for mode in ["socks", "connect", "forward"] {
            let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = target_listener.local_addr().unwrap();
            let target_task = tokio::spawn(async move {
                let (mut stream, _) = target_listener.accept().await.unwrap();
                if mode == "forward" {
                    let mut header = Vec::new();
                    while !header.ends_with(b"\r\n\r\n") {
                        header.push(stream.read_u8().await.unwrap());
                    }
                    assert!(header.starts_with(b"GET / HTTP/1.1"));
                }
                stream.write_all(b"response").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut tail = Vec::new();
                stream.read_to_end(&mut tail).await.unwrap();
                assert_eq!(
                    tail,
                    if mode == "forward" {
                        &b""[..]
                    } else {
                        &b"tail"[..]
                    }
                );
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (engine, inbounds) = config(&[address.port()], &[]);
            let proxy = serve(listener, inbounds[0].clone(), engine, vec![address], 1);
            let mut client = TcpStream::connect(address).await.unwrap();
            match mode {
                "socks" => socks5::connect(&mut client, "127.0.0.1", target.port())
                    .await
                    .unwrap(),
                "connect" => {
                    client
                        .write_all(
                            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
                                .as_bytes(),
                        )
                        .await
                        .unwrap();
                    let mut header = [0; 39];
                    client.read_exact(&mut header).await.unwrap();
                    assert_eq!(&header, b"HTTP/1.1 200 Connection Established\r\n\r\n");
                }
                _ => client
                    .write_all(
                        format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .unwrap(),
            }
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response");
            if mode != "forward" {
                client.write_all(b"tail").await.unwrap();
                client.shutdown().await.unwrap();
            }
            // Plain HTTP must also complete while the client write half remains open.
            proxy.await.unwrap();
            target_task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn explicit_proxy_records_traffic_and_failure_details() {
    let (target, echo) = echo_server(1).await;
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unreachable = closed.local_addr().unwrap();
    drop(closed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (engine, inbounds) = config(&[address.port()], &[]);
    let server = serve(listener, inbounds[0].clone(), engine, vec![address], 2);

    for (port, payload) in [
        (target.port(), &b"hello"[..]),
        (unreachable.port(), &b""[..]),
    ] {
        let mut client = TcpStream::connect(address).await.unwrap();
        let request =
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        if payload.is_empty() {
            client.read_to_end(&mut response).await.unwrap();
            assert!(!response.starts_with(b"HTTP/1.1 200"));
            continue;
        }
        let mut header = [0; 39];
        client.read_exact(&mut header).await.unwrap();
        client.write_all(payload).await.unwrap();
        client.shutdown().await.unwrap();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, payload);
    }
    server.await.unwrap();
    echo.await.unwrap();

    let closed = session::SessionManager::global().snapshot().closed;
    let record = |port| {
        closed
            .iter()
            .find(|item| item.flow.target_port == port)
            .unwrap()
    };
    let relayed = record(target.port());
    assert_eq!(relayed.flow.backend, session::Backend::Mixed);
    assert_eq!((relayed.upload_bytes, relayed.download_bytes), (5, 5));
    assert_eq!(relayed.error, None);
    let failed = record(unreachable.port());
    assert_eq!(failed.status_text, "Outbound failed");
    assert!(
        failed
            .error
            .as_deref()
            .is_some_and(|error| error.starts_with("TCP outbound initialization failed"))
    );
}

#[tokio::test]
async fn one_port_accepts_socks5_and_http_connect() {
    let (target, echo) = echo_server(2).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (engine, inbounds) = config(&[address.port()], &[]);
    let server = serve(listener, inbounds[0].clone(), engine, vec![address], 2);

    let mut socks = TcpStream::connect(address).await.unwrap();
    socks.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    socks.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    socks.write_all(&request).await.unwrap();
    let mut result = [0; 10];
    socks.read_exact(&mut result).await.unwrap();
    assert_eq!(result[1], 0);
    socks.write_all(b"socks").await.unwrap();
    let mut payload = [0; 5];
    socks.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"socks");
    drop(socks);

    let mut http = TcpStream::connect(address).await.unwrap();
    http.write_all(
        format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            target.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut response = vec![0; b"HTTP/1.1 200 Connection Established\r\n\r\n".len()];
    http.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    http.write_all(b"http").await.unwrap();
    let mut payload = [0; 4];
    http.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"http");
    drop(http);
    server.await.unwrap();
    echo.await.unwrap();
}

#[tokio::test]
async fn inbound_port_and_proto_rules_distinguish_listeners() {
    let (target, echo) = echo_server(1).await;
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addresses = vec![first.local_addr().unwrap(), second.local_addr().unwrap()];
    let rules = vec![format!(
        "AND,((INBOUND.PORT,{}),(INBOUND.PROTO,HTTP)),REJECT",
        addresses[1].port()
    )];
    let (engine, inbounds) = config(
        &addresses.iter().map(SocketAddr::port).collect::<Vec<_>>(),
        &rules,
    );
    let first_server = serve(
        first,
        inbounds[0].clone(),
        engine.clone(),
        addresses.clone(),
        1,
    );
    let second_server = serve(second, inbounds[1].clone(), engine, addresses.clone(), 1);
    for (index, address) in addresses.iter().enumerate() {
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", target.port()).as_bytes())
            .await
            .unwrap();
        let mut response = [0; 12];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(
            &response,
            if index == 0 {
                b"HTTP/1.1 200"
            } else {
                b"HTTP/1.1 403"
            }
        );
        drop(client);
    }
    first_server.await.unwrap();
    second_server.await.unwrap();
    echo.await.unwrap();
}

#[tokio::test]
async fn forwards_absolute_http_request_as_origin_form() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let observed = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            .await
            .unwrap();
        String::from_utf8(bytes).unwrap()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (engine, inbounds) = config(&[address.port()], &[]);
    let server = serve(listener, inbounds[0].clone(), engine, vec![address], 1);
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(format!("GET http://127.0.0.1:{}/hello HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n", target.port()).as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    let request = observed.await.unwrap();
    assert!(request.starts_with("GET /hello HTTP/1.1\r\n"));
    assert!(!request.contains("Proxy-Connection"));
    assert!(request.contains("Connection: close\r\n"));
    server.await.unwrap();
}

async fn udp_associate(control: &mut TcpStream) -> SocketAddr {
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    SocketAddr::from((
        std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ))
}

#[tokio::test]
async fn socks5_udp_dns_uses_configured_backend_and_original_reply_target() {
    let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let backend_address = backend.local_addr().unwrap();
    let served = tokio::spawn(async move {
        let mut buffer = [0; 512];
        let (length, source) = backend.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[12..length], b"\x03www\x04test\x00\x00\x01\x00\x01");
        buffer[2] |= 0x80;
        buffer[3] |= 0x80;
        backend.send_to(&buffer[..length], source).await.unwrap();
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config: ProxyConfig = serde_json::from_value(serde_json::json!({"dns":{"hijack":["udp:53"],"upstreams":[{"name":"backend","type":"udp","server":"127.0.0.1","port":backend_address.port()}]},"rules":["NETWORK,UDP,REJECT"],"inbounds":[{"name":"test","type":"mixed","listen":address.to_string()}]})).unwrap();
    let engine = Arc::new(Engine::new(&config).unwrap());
    let server = serve(
        listener,
        config.inbounds[0].clone(),
        engine,
        vec![address],
        1,
    );
    let mut control = TcpStream::connect(address).await.unwrap();
    let relay = udp_associate(&mut control).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let question =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x04test\x00\x00\x01\x00\x01";
    let mut datagram = socks5::udp_header("192.0.2.53", 53).unwrap();
    datagram.extend_from_slice(question);
    client.send_to(&datagram, relay).await.unwrap();
    let mut response = [0; 512];
    let (length, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut response))
        .await
        .unwrap()
        .unwrap();
    let (peer, offset) = socks5::parse_udp(&response[..length]).unwrap();
    assert_eq!(peer.host, "192.0.2.53");
    assert_eq!(peer.port, 53);
    assert_eq!(&response[offset..offset + 2], &question[..2]);
    assert_ne!(response[offset + 2] & 0x80, 0);
    served.await.unwrap();
    drop(control);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn socks5_udp_targets_keep_independent_timing_after_one_closes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_port = first.local_addr().unwrap().port();
        let second_port = second.local_addr().unwrap().port();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (engine, inbounds) = config(&[address.port()], &[]);
        let server = serve(listener, inbounds[0].clone(), engine, vec![address], 1);
        let mut control = TcpStream::connect(address).await.unwrap();
        let relay = udp_associate(&mut control).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buffer = [0; 64];
        let mut second_source = None;
        for target in [&first, &second] {
            let mut packet =
                socks5::udp_header("127.0.0.1", target.local_addr().unwrap().port()).unwrap();
            packet.extend_from_slice(b"request");
            client.send_to(&packet, relay).await.unwrap();
            let (length, source) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], b"request");
            second_source = Some(source);
        }

        let manager = session::SessionManager::global();
        let snapshot = manager.snapshot();
        let first_record = snapshot
            .active
            .iter()
            .find(|item| item.flow.target_port == first_port)
            .unwrap();
        let second_record = snapshot
            .active
            .iter()
            .find(|item| item.flow.target_port == second_port)
            .unwrap();
        let first_id = first_record.id.parse().unwrap();
        let second_id = second_record.id.clone();
        assert_ne!(
            first_record.timing.as_ref().unwrap().trace_id,
            second_record.timing.as_ref().unwrap().trace_id
        );
        assert!(manager.abort(first_id));
        loop {
            if manager
                .snapshot()
                .closed
                .iter()
                .any(|item| item.id == first_record.id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // Even after A closes, B's first reply must still be recorded in B's timing entry.
        second
            .send_to(b"reply", second_source.unwrap())
            .await
            .unwrap();
        let (length, _) = client.recv_from(&mut buffer).await.unwrap();
        let (source, offset) = socks5::parse_udp(&buffer[..length]).unwrap();
        assert_eq!(source.port, second_port);
        assert_eq!(&buffer[offset..length], b"reply");
        loop {
            let snapshot = manager.snapshot();
            let remaining = snapshot
                .active
                .iter()
                .find(|item| item.id == second_id)
                .unwrap();
            if remaining.download_bytes == 5 {
                let timing = remaining.timing.as_ref().unwrap();
                assert_eq!(
                    timing
                        .stages
                        .iter()
                        .filter(|stage| stage.name == "first-upload")
                        .count(),
                    1
                );
                assert_eq!(
                    timing
                        .stages
                        .iter()
                        .filter(|stage| stage.name == "first-download")
                        .count(),
                    1
                );
                assert!(
                    timing
                        .stages
                        .iter()
                        .all(|stage| stage.name != "inbound-handshake")
                );
                let closed = snapshot
                    .closed
                    .iter()
                    .find(|item| item.id == first_record.id)
                    .unwrap();
                assert!(
                    closed
                        .timing
                        .as_ref()
                        .unwrap()
                        .stages
                        .iter()
                        .all(|stage| stage.name != "first-download")
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(control);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks5_udp_associate_relays_datagrams_until_control_closes() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut buffer = [0; 64];
        let (count, source) = target.recv_from(&mut buffer).await.unwrap();
        target.send_to(&buffer[..count], source).await.unwrap();
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (engine, inbounds) = config(&[address.port()], &[]);
    let server = serve(listener, inbounds[0].clone(), engine, vec![address], 1);
    let mut control = TcpStream::connect(address).await.unwrap();
    let relay_addr = udp_associate(&mut control).await;
    assert_eq!(relay_addr.ip(), address.ip());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut datagram = socks5::udp_header("127.0.0.1", target_addr.port()).unwrap();
    datagram.extend_from_slice(b"udp-ping");
    client.send_to(&datagram, relay_addr).await.unwrap();
    let mut received = [0; 64];
    let (count, source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut received))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(source, relay_addr);
    let (from, offset) = socks5::parse_udp(&received[..count]).unwrap();
    assert_eq!(from.port, target_addr.port());
    assert_eq!(&received[offset..count], b"udp-ping");
    echo.await.unwrap();
    drop(control);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    client.send_to(&datagram, relay_addr).await.unwrap();
    let closed =
        tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut received)).await;
    match closed {
        Err(_) => {}
        // Windows may report the closed relay's ICMP error immediately.
        #[cfg(target_os = "windows")]
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
            ) => {}
        result => panic!("unexpected result after control connection closed: {result:?}"),
    }
}

#[tokio::test]
async fn udp_packets_obey_inbound_port_and_network_rules() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let rules = vec![format!(
        "AND,((INBOUND.PORT,{}),(NETWORK,UDP)),REJECT",
        address.port()
    )];
    let (engine, inbounds) = config(&[address.port()], &rules);
    let server = serve(listener, inbounds[0].clone(), engine, vec![address], 1);
    let mut control = TcpStream::connect(address).await.unwrap();
    let relay_addr = udp_associate(&mut control).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut datagram =
        socks5::udp_header("127.0.0.1", target.local_addr().unwrap().port()).unwrap();
    datagram.extend_from_slice(b"blocked");
    client.send_to(&datagram, relay_addr).await.unwrap();
    let mut buffer = [0; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target.recv_from(&mut buffer))
            .await
            .is_err()
    );
    drop(control);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn socks_inbound_routes_through_configured_http_outbound_and_http_server() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (target, echo) = echo_server(1).await;
        let remote = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote_address = remote.local_addr().unwrap();
        let (remote_engine, remote_inbounds) = config(&[remote_address.port()], &[]);
        let remote_task = serve(remote, remote_inbounds[0].clone(), remote_engine, vec![remote_address], 1);
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_address = local.local_addr().unwrap();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,http-upstream"],"proxies":[{"name":"http-upstream","type":"http","server":"127.0.0.1","port":remote_address.port()}],"inbounds":[{"name":"local-http-chain","type":"mixed","listen":local_address.to_string()}]})).unwrap();
        config.validate().unwrap();
        let engine = Arc::new(Engine::new(&config).unwrap());
        let local_task = serve(local, config.inbounds[0].clone(), engine, vec![local_address], 1);
        let mut client = TcpStream::connect(local_address).await.unwrap();
        socks5::connect(&mut client, "127.0.0.1", target.port()).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received,b"hello");
        local_task.await.unwrap();remote_task.await.unwrap();echo.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn decoded_request_uses_non_socket_stream_in_common_handler() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (target, echo) = echo_server(1).await;
        let (engine, inbounds) = config(&[10808], &[]);
        let (mut client, mut incoming) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            let request = http_proxy::server::accept(&mut incoming).await.unwrap();
            handle_request(
                Box::new(incoming),
                "127.0.0.1:54321".parse().unwrap(),
                "127.0.0.1:10808".parse().unwrap(),
                &inbounds[0],
                &engine,
                &[],
                None,
                request,
                None,
                None,
            )
            .await
            .unwrap();
        });
        client
            .write_all(
                format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nhello").as_bytes(),
            )
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert!(received.starts_with(b"HTTP/1.1 200 Connection Established\r\n\r\n"));
        assert!(received.ends_with(b"hello"));
        task.await.unwrap();
        echo.await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[path = "udp_bench.rs"]
mod udp_bench;
