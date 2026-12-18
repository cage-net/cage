//! Outbound configuration uses the shared payload rate limiter implementation while forwarding host network-change notifications to the inner transport.
use outbound::{
    BoxStream, Connecting, ConnectingWithInfo, Datagrams, Exit, Outbound, Target, UdpConnecting,
};
use std::sync::Arc;

pub(crate) struct Limited {
    limited: outbound::rate_limit::Limited,
    inner: Arc<dyn Outbound>,
}

impl Limited {
    pub(crate) fn new(inner: Arc<dyn Outbound>, limit: outbound::rate_limit::RateLimit) -> Self {
        Self {
            limited: outbound::rate_limit::Limited::new(inner.clone(), limit),
            inner,
        }
    }
}

impl Outbound for Limited {
    fn selected_outbound(&self) -> Option<Arc<dyn Outbound>> {
        self.limited.selected_outbound()
    }

    fn selected_outbound_for(&self, host: &str) -> Option<Arc<dyn Outbound>> {
        self.limited.selected_outbound_for(host)
    }

    fn request_guard(&self) -> Option<outbound::bandwidth::RequestGuard> {
        self.limited.request_guard()
    }

    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        self.limited.connect_tcp(target, exit)
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.limited.connect_tcp_with_info(target, exit)
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial_upload: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.limited
            .connect_tcp_with_initial(target, exit, initial_upload)
    }

    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        self.limited.connect_udp_target(target, exit)
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        self.limited.udp_session(exit)
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        self.limited.udp_session_with_info(exit)
    }

    fn notify_network_change<'a>(
        &'a self,
        exit: Exit,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.inner.notify_network_change(exit)
    }
}
#[cfg(test)]
mod tests {
    use outbound::{BoxStream, Connecting, Exit, Outbound, Target};
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::{Duration, Instant},
    };
    fn target() -> Target {
        Target {
            host: "test.invalid".into(),
            port: 80,
        }
    }
    struct SocksDialer;
    impl Outbound for SocksDialer {
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> Connecting<'a> {
            Box::pin(async {
                let (client, mut server) = tokio::io::duplex(65536);
                tokio::spawn(async move {
                    let request = socks5::server::accept(&mut server).await.unwrap();
                    assert_eq!(request.target, target());
                    socks5::server::reply(&mut server, socks5::server::Reply::Succeeded, None)
                        .await
                        .unwrap();
                    let (mut read, mut write) = tokio::io::split(server);
                    tokio::io::copy(&mut read, &mut write).await.unwrap();
                    write.shutdown().await.unwrap();
                });
                Ok(Box::new(client) as BoxStream)
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn configured_node_wraps_payload_but_not_its_own_handshake() {
        for (upload, limited) in [
            (serde_json::json!(0), false),
            (serde_json::json!(10000), true),
            (serde_json::json!("80kbps"), true),
        ] {
            let node: crate::ProxyNode = serde_json::from_value(serde_json::json!({
                "name":"test", "type":"socks5", "server":"proxy.invalid", "port":1080,
                "rateLimit":{"upload":upload}
            }))
            .unwrap();
            crate::config::validate_proxy(&node).unwrap();
            let outbound = crate::outbounds::build_proxy_outbound(&node, Some(Arc::new(SocksDialer)), &crate::Tweak::default(), None, None)
                .unwrap();
            let start = Instant::now();
            let mut stream = outbound
                .connect_tcp(&target(), Exit::default())
                .await
                .unwrap();
            assert_eq!(start.elapsed(), Duration::ZERO);
            stream.write_all(&[42; 3000]).await.unwrap();
            if !limited {
                assert_eq!(start.elapsed(), Duration::ZERO);
            } else {
                assert!(start.elapsed() >= Duration::from_millis(280));
                assert!(start.elapsed() < Duration::from_millis(310));
            }
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, [42; 3000]);
        }
    }

    #[tokio::test]
    async fn notify_network_change_propagates_across_engine_outbound_wrappers() {
        struct RecordingOutbound(std::sync::Mutex<Vec<Exit>>);
        impl Outbound for RecordingOutbound {
            fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> Connecting<'a> {
                unreachable!()
            }
            fn notify_network_change<'a>(
                &'a self,
                exit: Exit,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
                Box::pin(async move {
                    self.0.lock().unwrap().push(exit);
                })
            }
        }

        let inner = Arc::new(RecordingOutbound(std::sync::Mutex::new(Vec::new())));
        let restricted = crate::target_family::restrict(inner.clone(), crate::TargetFamily::Ipv4);
        let limited: Arc<dyn Outbound> = Arc::new(super::Limited::new(
            restricted,
            outbound::rate_limit::RateLimit {
                upload: 10_000,
                download: 10_000,
            },
        ));
        let filtered = crate::stun_filter::wrap(
            limited,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let expected = Exit::bound(Some(7));
        filtered.notify_network_change(expected).await;
        assert_eq!(*inner.0.lock().unwrap(), vec![expected]);
    }
}
