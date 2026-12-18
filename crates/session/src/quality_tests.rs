use observation::QualityIdentity;
fn identity() -> QualityIdentity {
    QualityIdentity {
        id: "a".into(),
        revision: "v1".into(),
        name: "a".into(),
        protocol: "socks5".into(),
        core_version: "test".into(),
    }
}
#[test]
fn immutable_connection_identity_separates_configuration_changes() {
    let manager = crate::SessionManager::default();
    let first = manager.create_active(
        flow::Transport::Tcp,
        crate::ConnectionMeta {
            quality: Some(identity()),
            ..crate::ConnectionMeta::default()
        },
        "a",
        true,
    );
    let mut changed = identity();
    changed.revision = "v2".into();
    let second = manager.create_active(
        flow::Transport::Tcp,
        crate::ConnectionMeta {
            quality: Some(changed),
            ..crate::ConnectionMeta::default()
        },
        "a",
        true,
    );
    manager.mark_connected(first.id);
    manager.mark_connected(second.id);
    first.record_download(100, &manager);
    second.record_download(50, &manager);
    manager.close_active(first.id, "Closed");
    manager.close_active(first.id, "Closed");
    let sample = manager.quality.sample(1.0);
    assert_eq!(sample.len(), 2);
    assert_eq!(
        sample
            .iter()
            .find(|(key, _)| key.identity.revision == "v1")
            .unwrap()
            .1
            .download_bytes,
        100
    );
    assert_eq!(
        sample
            .iter()
            .find(|(key, _)| key.identity.revision == "v1")
            .unwrap()
            .1
            .normal_closed,
        1
    );
    assert_eq!(
        sample
            .iter()
            .find(|(key, _)| key.identity.revision == "v2")
            .unwrap()
            .1
            .download_bytes,
        50
    );
}

#[test]
fn confirmed_wire_open_failure_does_not_mark_proxy_transport_unavailable() {
    let manager = crate::SessionManager::default();
    let meta = || crate::ConnectionMeta {
        quality: Some(QualityIdentity { protocol: "cage-wire".into(), ..identity() }),
        ..crate::ConnectionMeta::default()
    };
    let remote = manager.create_active(flow::Transport::Tcp, meta(), "a", true);
    remote.timing.link_start("cage-wire");
    remote.timing.link_connected();
    remote.timing.link_event(outbound::link::Event::Accepted);
    remote.timing.link_event(outbound::link::Event::failure(
        "connect", &std::io::ErrorKind::ConnectionRefused.into(),
    ));
    manager.fail_active(remote.id, "Target refused", "refused");

    let carrier = manager.create_active(flow::Transport::Tcp, meta(), "a", true);
    carrier.timing.link_start("cage-wire");
    carrier.timing.link_lost(&std::io::ErrorKind::ConnectionRefused.into());
    manager.fail_active(carrier.id, "Node connection failed", "refused");

    let sample = manager.quality.sample(1.0);
    let stats = &sample[0].1;
    assert_eq!(stats.attempts, 2);
    assert_eq!(stats.connect_failed, 1);
    assert_eq!(stats.remote_connect_failed, 1);
    assert_eq!(stats.connected, 0);
    let failures = manager.quality.failures();
    assert!(failures.iter().any(|item| item.category == "remote:refused"));
    assert!(failures.iter().any(|item| item.category == "error"));
}
