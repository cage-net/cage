//! Drops plaintext UDP STUN payloads before they enter direct or proxy outbounds, independent of destination port.
use outbound::{
    BoxStream, Connected, Connecting, ConnectingWithInfo, Datagrams, Exit, Io, Outbound, Target,
    UdpConnecting,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Validates the full STUN header and attribute boundaries to avoid false positives on other protocols from the magic cookie alone.
fn is_stun(packet: &[u8]) -> bool {
    if packet.len() < 20 || packet[0] & 0xc0 != 0 || packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return false;
    }
    let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if !length.is_multiple_of(4) || packet.len() != 20 + length {
        return false;
    }
    let mut offset = 20;
    while offset < packet.len() {
        if packet.len() - offset < 4 {
            return false;
        }
        let size = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4 + size.div_ceil(4) * 4;
        if offset > packet.len() {
            return false;
        }
    }
    true
}

pub(crate) fn wrap(inner: Arc<dyn Outbound>, enabled: Arc<AtomicBool>) -> Arc<dyn Outbound> {
    // Keep the wrapper even when disabled so existing sessions can enable protection later.
    Arc::new(Filter { inner, enabled })
}

struct Filter {
    inner: Arc<dyn Outbound>,
    enabled: Arc<AtomicBool>,
}

impl Outbound for Filter {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        self.inner.connect_tcp(target, exit)
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.inner.connect_tcp_with_info(target, exit)
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.inner.connect_tcp_with_initial(target, exit, initial)
    }

    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let mut connected = self.inner.connect_udp_target(target, exit).await?;
            connected.io = Box::new(FilteredDatagrams {
                inner: connected.io,
                enabled: self.enabled.clone(),
            });
            Ok(connected)
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { Ok(self.udp_session_with_info(exit).await?.io) })
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let Connected { io, info } = self.inner.udp_session_with_info(exit).await?;
            Ok(Connected {
                io: Box::new(FilteredDatagrams {
                    inner: io,
                    enabled: self.enabled.clone(),
                }) as Box<dyn Datagrams>,
                info,
            })
        })
    }

    fn notify_network_change<'a>(
        &'a self,
        exit: Exit,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.inner.notify_network_change(exit)
    }
}

struct FilteredDatagrams {
    inner: Box<dyn Datagrams>,
    enabled: Arc<AtomicBool>,
}

impl Datagrams for FilteredDatagrams {
    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        self.inner.shutdown_send()
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        if self.enabled.load(Ordering::Acquire) && is_stun(payload) {
            return Box::pin(async { Ok(()) });
        }
        self.inner.send_to(target, payload)
    }

    fn supports_send_batch(&self, port: u16) -> bool {
        !self.enabled.load(Ordering::Acquire) && self.inner.supports_send_batch(port)
    }

    fn send_batch<'a>(&'a self, target: &'a Target, payloads: &'a [&'a [u8]]) -> Io<'a, usize> {
        if self.enabled.load(Ordering::Acquire) {
            return Box::pin(async move {
                let Some(payload) = payloads.first() else {
                    return Ok(0);
                };
                self.send_to(target, payload).await?;
                Ok(1)
            });
        }
        self.inner.send_batch(target, payloads)
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        self.inner.recv_from()
    }

    fn mtu(&self) -> Option<usize> {
        self.inner.mtu()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> Vec<u8> {
        let mut packet = vec![0; 20];
        packet[1] = 1;
        packet[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        packet
    }

    #[test]
    fn validates_stun_header_and_padded_attributes() {
        let packet = binding();
        assert!(is_stun(&packet));
        for index in [0, 2, 3, 4] {
            let mut invalid = packet.clone();
            invalid[index] = 0xff;
            assert!(!is_stun(&invalid));
        }
        assert!(!is_stun(&packet[..19]));
        assert!(!is_stun(b"ordinary UDP payload"));
        let mut attribute = packet.clone();
        attribute[3] = 8;
        attribute.extend_from_slice(&[0, 6, 0, 1, b'a', 0, 0, 0]);
        assert!(is_stun(&attribute));
        attribute[23] = 5;
        assert!(!is_stun(&attribute));
        attribute[23] = 1;
        attribute.push(0);
        assert!(!is_stun(&attribute));
    }

    #[tokio::test]
    async fn live_reload_filters_existing_and_new_sessions_without_restart() {
        use crate::{Engine, LiveEngine};
        use tokio::{
            net::UdpSocket,
            time::{Duration, timeout},
        };
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let config = |enabled| {
                crate::fixtures::parse(serde_json::json!({"privacy":{"blockStun":enabled}}))
                    .unwrap()
            };
            let initial = config(false);
            let enabled = config(true);
            assert!(!crate::requires_restart(&initial, &enabled));
            let live = LiveEngine::new(Arc::new(Engine::new(&initial).unwrap()), 1);
            let old = live.snapshot();
            let socket = UdpSocket::bind(address).await.unwrap();
            let local = socket.local_addr().unwrap();
            let target = Target {
                host: local.ip().to_string(),
                port: local.port(),
            };
            let session = old
                .engine
                .direct()
                .udp_session(Exit::default())
                .await
                .unwrap();
            drop(old);
            let packet = binding();
            let mut buffer = [0; 128];
            session.send_to(&target, &packet).await.unwrap();
            let (_, peer) = timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            live.publish(Arc::new(Engine::new(&enabled).unwrap()), 2);
            let current = live.snapshot();
            let fresh = current
                .engine
                .direct()
                .udp_session(Exit::default())
                .await
                .unwrap();
            drop(current);
            for channel in [&session, &fresh] {
                channel.send_to(&target, &packet).await.unwrap();
                channel.send_to(&target, b"ordinary").await.unwrap();
                let (size, _) = timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buffer[..size], b"ordinary");
            }
            assert!(
                timeout(Duration::from_millis(30), socket.recv_from(&mut buffer))
                    .await
                    .is_err()
            );
            socket.send_to(b"reply", peer).await.unwrap();
            assert_eq!(
                timeout(Duration::from_secs(1), session.recv_from())
                    .await
                    .unwrap()
                    .unwrap()
                    .1,
                b"reply"
            );
            // After republishing, all older generations still in use must resume forwarding.
            live.publish(Arc::new(Engine::new(&initial).unwrap()), 3);
            for channel in [&session, &fresh] {
                channel.send_to(&target, &packet).await.unwrap();
                let (size, _) = timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buffer[..size], packet);
            }
        }
    }

    #[test]
    fn platform_override_controls_filter_and_defaults_to_off() {
        use crate::{Engine, ProxyConfig};
        let mut config: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(
            !Engine::new(&config)
                .unwrap()
                .block_stun
                .load(Ordering::Acquire)
        );
        config.platforms.insert(
            std::env::consts::OS.into(),
            serde_json::json!({"privacy":{"blockStun":true}}),
        );
        assert!(
            Engine::new(&config)
                .unwrap()
                .block_stun
                .load(Ordering::Acquire)
        );
        config.privacy.block_stun = true;
        config.platforms.insert(
            std::env::consts::OS.into(),
            serde_json::json!({"privacy":{"blockStun":false}}),
        );
        assert!(
            !Engine::new(&config)
                .unwrap()
                .block_stun
                .load(Ordering::Acquire)
        );
        config.platforms.insert(
            std::env::consts::OS.into(),
            serde_json::json!({"privacy":{}}),
        );
        assert!(
            Engine::new(&config)
                .unwrap()
                .block_stun
                .load(Ordering::Acquire)
        );
        config.platforms.insert(
            std::env::consts::OS.into(),
            serde_json::json!({"blockStun":false}),
        );
        assert!(config.effective().is_err());
        assert!(crate::fixtures::parse(serde_json::json!({"privacy":{"unknown":true}})).is_err());
    }
}
