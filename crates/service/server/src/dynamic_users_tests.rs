//! User revocation and credential rotation must close existing streams while keeping other users' connections intact.
use super::*;
use cage_cable::Carrier;
use inbound::{DynamicUserRegistry, UserEntry};
use outbound::Outbound;

const OTHER_UUID: &str = "b8c4e2a0-1234-4abc-8def-0123456789ab";
fn user(id: &str, uuid: &str, password: &str) -> UserEntry {
    UserEntry {
        user_id: id.into(),
        uuid: outbound::parse_uuid(uuid).unwrap(),
        password: password.into(),
        previous_password: None,
        vless_vision: false,
        rate_limit: None,
        max_connections: None,
    }
}
fn client(
    kind: &str,
    carrier: &str,
    address: SocketAddr,
    uuid: &str,
    password: &str,
) -> Arc<dyn outbound::Outbound> {
    let mut node = serde_json::json!({"name":"client","type":kind,"server":address.ip().to_string(),"port":address.port(),"tls":{"sni":"localhost","skipCertVerify":true}});
    if matches!(kind, "cage-cable" | "cage-wire") {
        node["uuid"] = uuid.into();
        node["psk"] = password.into();
        node["serviceId"] = "localhost".into();
        if kind == "cage-cable" {
            node["carrier"] = carrier.into();
        }
    } else if matches!(kind, "vless" | "tuic") {
        node["uuid"] = uuid.into();
        if kind == "tuic" {
            node["password"] = password.into();
        }
    } else if kind == "http" {
        node.as_object_mut().unwrap().remove("tls");
        node["protocol"] =
            serde_json::json!({"type":carrier,"tls":{"sni":"localhost","skipCertVerify":true}});
        node["username"] = uuid.into();
        node["password"] = password.into();
    } else {
        node["password"] = password.into();
    }
    let config: ProxyConfig =
        serde_json::from_value(serde_json::json!({"proxies":[node]})).unwrap();
    Engine::new(&config).unwrap().proxy(0).unwrap()
}
async fn ping(stream: &mut outbound::BoxStream) {
    tokio::time::timeout(Duration::from_secs(2), async {
        stream.write_all(b"alive").await.unwrap();
        let mut data = [0; 5];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"alive");
    })
    .await
    .expect("active user's connection must remain usable");
}
async fn disconnected(stream: &mut outbound::BoxStream) {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut data = [0; 1024];
        loop {
            if !matches!(stream.read(&mut data).await, Ok(n) if n > 0) {
                break;
            }
        }
    })
    .await
    .expect("revocation must terminate connections, including those waiting for rate-limit tokens");
}

#[tokio::test]
async fn flow_limits_share_user_policy_across_protocols_and_update_on_existing_carriers() {
    let files = CertificateFiles::new();
    let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"tweak":{"inbound":{"maxFlows":2}},"inbounds":[{"name":"vless","type":"vless","listen":"127.0.0.1:0","tls":files.tls(),"users":[]},{"name":"cable","type":"cage-cable","listen":"127.0.0.1:0","tls":files.tls(),"serviceId":"localhost","users":[]}]}))
    .unwrap();
    let flows = Arc::new(flow_admission::FlowAdmission::new(config.max_inbound_flows));
    let registry = DynamicUserRegistry::default();
    let a_psk = cage_cable::encode_psk(&[0x41; 32]);
    let b_psk = cage_cable::encode_psk(&[0x42; 32]);
    let c_psk = cage_cable::encode_psk(&[0x43; 32]);
    const THIRD_UUID: &str = "c8c4e2a0-1234-4abc-8def-0123456789ab";
    let a = UserEntry {
        max_connections: Some(1),
        ..user("a", UUID, &a_psk)
    };
    registry
        .sync(
            1,
            vec![
                a.clone(),
                user("b", OTHER_UUID, &b_psk),
                user("c", THIRD_UUID, &c_psk),
            ],
        )
        .unwrap();
    let mut routing = config.clone();
    routing.inbounds.clear();
    let live = LiveEngine::new(Arc::new(Engine::new(&routing).unwrap()), 1);
    let mut tasks = tokio::task::JoinSet::new();
    let mut addresses = Vec::new();
    for inbound in &config.inbounds {
        let listener = protocol_listener::bind_with_user_registry(
            inbound,
            config.tweak.quic_transmit(),
            None,
            Some(registry.clone()),
            None,
        )
        .await
        .unwrap();
        let address = listener.local_addr().unwrap();
        addresses.push(address);
        tasks.spawn(serve_protocol(
            listener,
            inbound.at(address),
            live.clone(),
            Arc::new(vec![address]),
            None,
            flows.clone(),
        ));
    }
    let vless = client("vless", "auto", addresses[0], UUID, &a_psk);
    let cable_client = |carrier, uuid, psk| {
        let address = addresses[1];
        let mut config = cage_cable::Config::new(
            Target {
                host: address.ip().to_string(),
                port: address.port(),
            },
            cage_cable::parse_uuid(uuid).unwrap(),
            cage_cable::parse_psk(psk).unwrap(),
        );
        config.carrier = carrier;
        config.service_id = "localhost".into();
        config.server_name = Some("localhost".into());
        config.skip_cert_verify = true;
        cage_cable::Client::new(config).unwrap()
    };
    let ws = cable_client(Carrier::Ws, UUID, &a_psk);
    let h3 = cable_client(Carrier::H3, UUID, &a_psk);
    let other = client("cage-cable", "h2", addresses[1], OTHER_UUID, &b_psk);
    let third = cable_client(Carrier::H2, THIRD_UUID, &c_psk);

    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();
    let target = Target {
        host: echo_address.ip().to_string(),
        port: echo_address.port(),
    };
    let echo_task = tokio::spawn(async move {
        let mut relays = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                connection = echo.accept() => {
                    let (stream, _) = connection.unwrap();
                    relays.spawn(async move {
                        let (mut reader, mut writer) = stream.into_split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    });
                }
                _ = relays.join_next(), if !relays.is_empty() => {}
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut first = vless.connect_tcp(&target, Exit::default()).await.unwrap();
        ping(&mut first).await;
        assert_eq!(ws.load_hint(), None);
        cable_quota_exceeded(&ws, &target).await;
        assert_eq!(ws.load_hint(), Some(127));
        let udp = h3.udp_session(Exit::default()).await.unwrap();
        udp.send_to(&target, b"limited").await.unwrap();
        assert_eq!(
            udp.recv_from().await.unwrap_err().kind(),
            io::ErrorKind::ResourceBusy
        );
        assert_eq!(h3.load_hint(), Some(127));
        let stats = flows.snapshot();
        assert_eq!(stats.rejected_user_limit, 2);
        assert_eq!(stats.admitted_flows, 1);
        assert_eq!(stats.active_flows, 1);
        assert_eq!(stats.total_dials, 1);

        let mut second = other.connect_tcp(&target, Exit::default()).await.unwrap();
        ping(&mut second).await;
        cable_quota_exceeded(&third, &target).await;
        assert_eq!(third.load_hint(), Some(255));
        assert_eq!(flows.snapshot().rejected_node_limit, 1);
        assert_eq!(flows.snapshot().total_dials, 2);

        second.shutdown().await.unwrap();
        while flows.snapshot().admitted_flows != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        registry
            .patch(
                1,
                2,
                vec![UserEntry {
                    max_connections: Some(2),
                    ..a
                }],
                &[],
            )
            .unwrap();
        ping(&mut first).await;
        let mut admitted_again = h3.connect_tcp(&target, Exit::default()).await.unwrap();
        ping(&mut admitted_again).await;
        let stats = flows.snapshot();
        assert_eq!(stats.active_flows, 2);
        assert_eq!(stats.pending_dials, 0);
        assert_eq!(stats.total_dials, 3);
    })
    .await
    .unwrap();
    echo_task.abort();
}

async fn cable_quota_exceeded(client: &dyn outbound::Outbound, target: &Target) {
    let Err(outbound::Error::Connect(error)) =
        client.connect_tcp_with_info(target, Exit::default()).await
    else {
        panic!("connection quota must be enforced before reporting success");
    };
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
}

#[tokio::test]
async fn dynamic_users_revoke_and_rotate_across_protocols() {
    let files = CertificateFiles::new();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                connection = echo.accept() => {
                    let (mut stream, _) = connection.unwrap();
                    tasks.spawn(async move {
                        let mut data = [0;512];
                        while let Ok(n) = stream.read(&mut data).await {
                            if n == 0 || stream.write_all(&data[..n]).await.is_err() { break; }
                        }
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_address = udp.local_addr().unwrap();
    let udp_echo = tokio::spawn(async move {
        let mut payload = [0; 1024];
        loop {
            let (length, peer) = udp.recv_from(&mut payload).await.unwrap();
            udp.send_to(&payload[..length], peer).await.unwrap();
        }
    });
    let udp_target = Target {
        host: udp_address.ip().to_string(),
        port: udp_address.port(),
    };
    let destination = Target {
        host: target.ip().to_string(),
        port: target.port(),
    };
    for (inbound_kind, kind, carrier) in [
        ("vless", "vless", "auto"),
        ("trojan", "trojan", "auto"),
        ("anytls", "anytls", "auto"),
        ("tuic", "tuic", "auto"),
        ("hysteria2", "hysteria2", "auto"),
        ("cage-wire", "cage-wire", "auto"),
        ("adaptive", "vless", "auto"),
        ("adaptive", "trojan", "auto"),
        ("adaptive", "tuic", "auto"),
        ("adaptive", "hysteria2", "auto"),
    ] {
        eprintln!("dynamic users: {inbound_kind}/{kind}/{carrier}");
        let (password, other_password, rotated_password) = if kind == "cage-wire" {
            ("41".repeat(32), "42".repeat(32), "43".repeat(32))
        } else {
            (
                PASSWORD.into(),
                "other-password".into(),
                "rotated-password".into(),
            )
        };
        let registry = DynamicUserRegistry::default();
        registry
            .sync(
                1,
                vec![
                    user("rotation-a", UUID, &password),
                    user("rotation-b", OTHER_UUID, &other_password),
                ],
            )
            .unwrap();
        let mut settings = serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"dynamic","type":inbound_kind,"listen":"127.0.0.1:0","tls":files.tls(),"users":[]}]});
        if kind == "cage-wire" {
            settings["inbounds"][0]["serviceId"] = "localhost".into();
        }
        let config: ProxyConfig = serde_json::from_value(settings).unwrap();
        let listener = protocol_listener::bind_with_user_registry(
            &config.inbounds[0],
            config.tweak.quic_transmit(),
            None,
            Some(registry.clone()),
            None,
        )
        .await
        .unwrap();
        let address = listener.local_addr().unwrap();
        let routing: ProxyConfig =
            serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"]})).unwrap();
        let live = LiveEngine::new(Arc::new(Engine::new(&routing).unwrap()), 0);
        let task = tokio::spawn(serve_protocol(
            listener,
            config.inbounds[0].clone(),
            live,
            Arc::new(vec![address]),
            None,
            Arc::new(flow_admission::FlowAdmission::new(config.max_inbound_flows)),
        ));
        let baseline = session::traffic::global().snapshot();
        let a = client(kind, carrier, address, UUID, &password);
        let b = client(kind, carrier, address, OTHER_UUID, &other_password);
        let mut first = tokio::time::timeout(
            Duration::from_secs(3),
            a.connect_tcp(&destination, Exit::default()),
        )
        .await
        .unwrap()
        .unwrap();
        let mut other = b.connect_tcp(&destination, Exit::default()).await.unwrap();
        ping(&mut first).await;
        ping(&mut other).await;
        // Open multiple streams to cover multiplexing over the same underlying connection.
        let mut second = a.connect_tcp(&destination, Exit::default()).await.unwrap();
        ping(&mut second).await;
        let udp_a = a.udp_session(Exit::default()).await.unwrap();
        let udp_b = b.udp_session(Exit::default()).await.unwrap();
        for datagrams in [&udp_a, &udp_b] {
            datagrams.send_to(&udp_target, b"udp-alive").await.unwrap();
            let (_, reply) = tokio::time::timeout(Duration::from_secs(2), datagrams.recv_from())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply, b"udp-alive");
        }
        let usage = session::traffic::global().snapshot();
        for (id, bytes) in [("rotation-a", 19), ("rotation-b", 14)] {
            let now = usage.iter().find(|row| row.user_id == id).unwrap();
            let previous = baseline.iter().find(|row| row.user_id == id);
            assert_eq!(
                now.rx_bytes - previous.map_or(0, |row| row.rx_bytes),
                bytes,
                "{inbound_kind}/{kind}/{carrier}: user {id} upload"
            );
            assert_eq!(
                now.tx_bytes - previous.map_or(0, |row| row.tx_bytes),
                bytes,
                "{inbound_kind}/{kind}/{carrier}: user {id} download"
            );
            assert_eq!(now.billed_bytes, now.rx_bytes + now.tx_bytes);
        }
        registry
            .patch(
                1,
                2,
                vec![inbound::UserEntry {
                    rate_limit: Some(outbound::rate_limit::RateLimit {
                        upload: 1,
                        download: 2,
                    }),
                    ..user("rotation-a", UUID, &password)
                }],
                &[],
            )
            .unwrap();
        second.write_all(&[0; 32768]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        registry
            .patch(2, 3, vec![], &["rotation-a".into()])
            .unwrap();
        // Some clients treat datagram association loss as reconnectable and do not surface an error from recv_from.
        let _ = tokio::time::timeout(
            Duration::from_millis(100),
            udp_a.send_to(&udp_target, b"revoked"),
        )
        .await;
        assert!(
            !matches!(
                tokio::time::timeout(Duration::from_millis(100), udp_a.recv_from()).await,
                Ok(Ok(_))
            ),
            "UDP traffic still forwarded after revocation"
        );
        udp_b.send_to(&udp_target, b"udp-other").await.unwrap();
        let (_, reply) = tokio::time::timeout(Duration::from_secs(2), udp_b.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"udp-other");
        disconnected(&mut first).await;
        disconnected(&mut second).await;
        ping(&mut other).await;
        // The old client may reuse its existing connection or reconnect; neither path may authenticate anymore.
        let denied = tokio::time::timeout(Duration::from_millis(300), async {
            if let Ok(mut stream) = a.connect_tcp(&destination, Exit::default()).await {
                if stream.write_all(b"x").await.is_ok() {
                    let mut byte = [0];
                    return matches!(stream.read(&mut byte).await, Ok(n) if n > 0);
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(!denied, "revoked identity can still open streams: {inbound_kind}/{kind}/{carrier}");
        registry
            .patch(3, 4, vec![user("rotation-a", UUID, &password)], &[])
            .unwrap();
        let restored = client(kind, carrier, address, UUID, &password);
        let mut current = restored
            .connect_tcp(&destination, Exit::default())
            .await
            .unwrap();
        ping(&mut current).await;
        // Keep UUID unchanged and rotate only the password; changing a VLESS user's flow must also invalidate prior authorization.
        let mut changed = user("rotation-a", UUID, &rotated_password);
        if kind == "vless" {
            changed.vless_vision = true;
        }
        registry.patch(4, 5, vec![changed], &[]).unwrap();
        disconnected(&mut current).await;
        ping(&mut other).await;
        registry.sync(6, vec![]).unwrap();
        disconnected(&mut other).await;
        task.abort();
    }
    echo_task.abort();
    udp_echo.abort();
}

#[tokio::test]
async fn static_user_identity_meters_tcp_udp_without_control_plane() {
    let files = CertificateFiles::new();
    for kind in ["vless", "trojan", "tuic", "hysteria2", "adaptive"] {
        let id = format!("static-meter/{kind}");
        let uuid = if matches!(kind, "trojan" | "hysteria2") {
            ""
        } else {
            UUID
        };
        let mut user =
            serde_json::json!({"id":id,"rateLimit":{"upload":"8mbps","download":2000000}});
        if !uuid.is_empty() {
            user["uuid"] = uuid.into();
        }
        if kind != "vless" {
            user["password"] = PASSWORD.into();
        }
        let mut config:ProxyConfig=serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"local","type":kind,"listen":"127.0.0.1:0","tls":files.tls(),"users":[user]}]})).unwrap();
        let (address, task) = start(&mut config).await;
        let client_kind = if kind == "adaptive" { "tuic" } else { kind };
        let node = match client_kind {
            "vless" | "tuic" => client_node(client_kind, address, true, false, "native"),
            "trojan" => trojan_node(address, "tcp"),
            "hysteria2" => hysteria2_node(address, false),
            _ => unreachable!(),
        };
        tokio::time::timeout(Duration::from_secs(5), exercise(node))
            .await
            .unwrap();
        let usage = session::traffic::global().snapshot();
        let row = usage.iter().find(|row| row.user_id == id).unwrap();
        assert_eq!(row.rx_bytes, 65537 + 5000, "{kind}: upload");
        assert_eq!(
            row.tx_bytes,
            b"reply-after-fin".len() as u64 + 5000,
            "{kind}: download"
        );
        assert_eq!(row.billed_bytes, row.rx_bytes + row.tx_bytes);
        task.abort();
    }
}
