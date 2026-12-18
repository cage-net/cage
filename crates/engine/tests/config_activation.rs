use engine::{Engine, FakeIp, LiveEngine, ProxyConfig};
use std::{net::IpAddr, sync::Arc};

#[cfg(target_os = "macos")]
fn udp_segments() -> usize {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    outbound::quic::wrap_socket(socket, None)
        .unwrap()
        .max_transmit_segments()
}

#[tokio::test]
async fn candidate_configuration_changes_shared_settings_only_after_publication() {
    let config = |range: &str, apple_batch| -> ProxyConfig {
        serde_json::from_value(serde_json::json!({"dns":{"hijack":["udp:53","tcp:53"],"fakeIp":{"enabled":true,"ipv4Range":range},"upstreams":[{"name":"dns","type":"udp","server":"127.0.0.1","port":9}]},"tweak":{"quic":{"appleBatch":apple_batch}}}))
        .unwrap()
    };
    let active_address: IpAddr = "240.0.6.10".parse().unwrap();
    let candidate_address: IpAddr = "240.0.7.10".parse().unwrap();
    let active = config("240.0.6.0/24", true);
    let candidate = config("240.0.7.0/24", false);
    let live = LiveEngine::new(Arc::new(Engine::new(&active).unwrap()), 1);
    #[cfg(target_os = "macos")]
    let active_segments = udp_segments();

    candidate.validate().unwrap();
    candidate.validate_packet_tunnel().unwrap();
    let prepared = Arc::new(Engine::new(&candidate).unwrap());
    let pending = LiveEngine::prepare(prepared, 2);
    assert!(FakeIp::global().contains(active_address));
    assert!(!FakeIp::global().contains(candidate_address));
    #[cfg(target_os = "macos")]
    assert_eq!(udp_segments(), active_segments);

    let pending = pending.snapshot();
    live.publish(pending.engine, pending.revision);
    assert_eq!(live.snapshot().revision, 2);
    assert!(!FakeIp::global().contains(active_address));
    assert!(FakeIp::global().contains(candidate_address));
    #[cfg(target_os = "macos")]
    assert_eq!(udp_segments(), 1);
}
