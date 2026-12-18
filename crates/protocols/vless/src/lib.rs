//! VLESS client and server over TCP, TLS, or WebSocket, supporting TCP and UDP relay. Both outbound and inbound support XTLS Vision over TCP + TLS; Mux is planned.

mod codec;
#[cfg(test)]
#[path = "../../socks5/tests/support/mod.rs"]
mod dialer_testing;
pub mod server;
mod stream;
#[cfg(test)]
mod testing;
mod udp;
pub mod uri;
mod vision;

pub const VISION: &str = "xtls-rprx-vision";

pub use codec::CodecError;
pub use outbound::parse_uuid;
pub use stream::VlessStream;
// Keep existing Rust configuration exports; definitions live in the shared transport crate.
pub use transport::{Tls, Transport};

#[cfg(test)]
use outbound::Datagrams;
use outbound::{BoxStream, Connecting, Error, Exit, Outbound, Target, UdpConnecting};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct Config {
    pub server: Target,
    pub uuid: [u8; 16],
    pub flow: Option<String>,
    /// Disables TLS when `None`.
    pub tls: Option<Tls>,
    pub transport: Transport,
}

pub struct Vless {
    shared: Arc<Shared>,
}

/// Shared authentication and transport client across TCP and UDP sessions.
pub(crate) struct Shared {
    uuid: [u8; 16],
    vision: bool,
    transport: Arc<transport::Client>,
    prewarm: Option<transport::prewarm::Pool>,
}

impl Vless {
    /// Prewarming applies only to TCP + TLS; dials on demand when unset.
    pub fn with_prewarm(mut self, config: transport::prewarm::Prewarm) -> Result<Self, String> {
        let shared = Arc::get_mut(&mut self.shared).ok_or("VLESS client is already in use")?;
        shared.prewarm = Some(transport::prewarm::Pool::new(
            shared.transport.clone(),
            config,
            shared.vision,
        )?);
        Ok(self)
    }

    pub fn new(config: Config) -> Result<Self, String> {
        Self::with_dialer(config, None)
    }

    pub fn with_dialer(config: Config, dialer: Option<Arc<dyn Outbound>>) -> Result<Self, String> {
        Self::with_node_resolver(config, dialer, None)
    }

    pub fn with_node_resolver(
        mut config: Config,
        dialer: Option<Arc<dyn Outbound>>,
        node_resolver: Option<transport::NodeResolver>,
    ) -> Result<Self, String> {
        let vision = match config.flow.as_deref() {
            None | Some("") => false,
            Some(VISION) if config.tls.is_some() && matches!(config.transport, Transport::Tcp) => {
                true
            }
            Some(VISION) => return Err("Vision requires TCP + TLS".into()),
            Some(_) => return Err("unsupported VLESS flow".into()),
        };
        if vision && let Some(tls) = &mut config.tls {
            if tls.ech.is_some() {
                return Err("VLESS Vision does not support ECH".into());
            }
            tls.client_fingerprint = None;
        }
        let transport =
            transport::Client::with_node_resolver(
                config.server, config.tls, config.transport, dialer, node_resolver,
            )?;
        Ok(Self {
            shared: Arc::new(Shared {
                uuid: config.uuid,
                vision,
                transport: Arc::new(transport),
                prewarm: None,
            }),
        })
    }
}

impl Shared {
    /// Wrap the VLESS request header around a logical stream from the shared transport.
    async fn open(&self, request: Vec<u8>, exit: Exit) -> Result<BoxStream, Error> {
        let prepared = if let Some(pool) = &self.prewarm {
            pool.connect(exit).await?
        } else if self.vision {
            let (stream, control) = self.transport.connect_vision(exit).await?;
            transport::prewarm::Prepared {
                stream,
                vision: Some(control),
            }
        } else {
            transport::prewarm::Prepared {
                stream: self.transport.connect(exit).await?,
                vision: None,
            }
        };
        let stream = VlessStream::new(prepared.stream, request);
        if let Some(control) = prepared.vision {
            Ok(Box::new(vision::Vision::new(stream, self.uuid, control)))
        } else {
            Ok(Box::new(stream))
        }
    }
}

impl Outbound for Vless {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            let request = codec::request(self.shared.uuid, &target.host, target.port)
                .map_err(|_| Error::InvalidTarget)?;
            let request = if self.shared.vision {
                codec::with_vision(request)
            } else {
                request
            };
            self.shared.open(request, exit).await
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            Ok(Box::new(udp::VlessUdp::new(self.shared.clone(), exit))
                as Box<dyn outbound::Datagrams>)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Options, UUID, spawn};
    use std::io;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn config(port: u16, tls: Option<Tls>, transport: Transport) -> Config {
        Config {
            server: Target {
                host: "127.0.0.1".into(),
                port,
            },
            uuid: UUID,
            flow: None,
            tls,
            transport,
        }
    }

    fn insecure() -> Option<Tls> {
        Some(Tls {
            client_fingerprint: None,
            server_name: Some("localhost".into()),
            verify_name: None,
            alpn: Vec::new(),
            skip_cert_verify: true,
            ech: None,
        })
    }

    fn target(host: &str, port: u16) -> Target {
        Target {
            host: host.into(),
            port,
        }
    }

    async fn echoes(vless: &Vless, target: &Target) {
        let mut stream = vless
            .connect_tcp(target, Exit::default())
            .await
            .expect("connection should succeed");
        // Payload exceeds a single frame to exercise WebSocket framing.
        let data: Vec<u8> = (0..40_000).map(|index| (index % 253) as u8).collect();
        let write = data.clone();
        let (mut read, mut write_half) = tokio::io::split(stream);
        let writer = tokio::spawn(async move {
            write_half.write_all(&write).await.unwrap();
            write_half
        });
        let mut echoed = vec![0u8; data.len()];
        read.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, data);
        let mut write_half = writer.await.unwrap();
        write_half.shutdown().await.unwrap();
        let mut rest = Vec::new();
        read.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        stream = read.unsplit(write_half);
        drop(stream);
    }

    #[tokio::test]
    async fn dialer_carries_tls_websocket_and_udp() {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for websocket in [false, true] {
                let (port, _) = spawn(Options {
                    tls: true,
                    websocket,
                })
                .await;
                let (upstream, seen) = crate::dialer_testing::proxy().await;
                let transport = if websocket {
                    Transport::WebSocket {
                        path: "/tunnel".into(),
                        host: None,
                    }
                } else {
                    Transport::Tcp
                };
                let config = config(port, insecure(), transport);
                let server = config.server.clone();
                let vless =
                    Vless::with_dialer(config, Some(Arc::new(socks5::Client::new(upstream))))
                        .unwrap();
                echoes(&vless, &target("example.com", 443)).await;
                let session = vless.udp_session(Exit::default()).await.unwrap();
                let target = target("127.0.0.1", 8080);
                session.send_to(&target, b"udp").await.unwrap();
                assert_eq!(
                    session.recv_from().await.unwrap(),
                    (target, b"udp".to_vec())
                );
                assert_eq!(*seen.lock().unwrap(), vec![server.clone(), server]);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn relays_over_plain_tcp_tls_and_websocket() {
        let cases = [
            (
                Options {
                    tls: false,
                    websocket: false,
                },
                None,
                Transport::Tcp,
            ),
            (
                Options {
                    tls: true,
                    websocket: false,
                },
                insecure(),
                Transport::Tcp,
            ),
            (
                Options {
                    tls: false,
                    websocket: true,
                },
                None,
                Transport::WebSocket {
                    path: "/tunnel".into(),
                    host: Some("cdn.example".into()),
                },
            ),
            (
                Options {
                    tls: true,
                    websocket: true,
                },
                insecure(),
                Transport::WebSocket {
                    path: "/tunnel".into(),
                    host: None,
                },
            ),
        ];
        for (index, (options, tls, transport)) in cases.into_iter().enumerate() {
            let websocket = matches!(transport, Transport::WebSocket { .. });
            let (port, seen) = spawn(options).await;
            let vless = Vless::new(config(port, tls, transport)).unwrap();
            echoes(&vless, &target("example.com", 443)).await;
            echoes(&vless, &target("10.1.2.3", 8080)).await;
            assert_eq!(
                *seen.targets.lock().unwrap(),
                ["example.com:443", "10.1.2.3:8080"],
                "case {index}"
            );
            if websocket {
                let expected_host = if index == 2 {
                    "cdn.example"
                } else {
                    "localhost"
                };
                let upgrades = seen.websocket.lock().unwrap();
                assert_eq!(upgrades.len(), 2);
                assert!(
                    upgrades
                        .iter()
                        .all(|(host, path)| host == expected_host && path == "/tunnel"),
                    "{upgrades:?}"
                );
            }
        }
    }

    async fn receive(session: &dyn Datagrams) -> (Target, Vec<u8>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), session.recv_from())
            .await
            .expect("timed out waiting for return datagram")
            .unwrap()
    }

    #[tokio::test]
    async fn relays_udp_over_plain_tcp_tls_and_websocket() {
        let cases = [
            (
                Options {
                    tls: false,
                    websocket: false,
                },
                None,
                Transport::Tcp,
            ),
            (
                Options {
                    tls: true,
                    websocket: false,
                },
                insecure(),
                Transport::Tcp,
            ),
            (
                Options {
                    tls: false,
                    websocket: true,
                },
                None,
                Transport::WebSocket {
                    path: "/u".into(),
                    host: None,
                },
            ),
            (
                Options {
                    tls: true,
                    websocket: true,
                },
                insecure(),
                Transport::WebSocket {
                    path: "/u".into(),
                    host: None,
                },
            ),
        ];
        for (index, (options, tls, transport)) in cases.into_iter().enumerate() {
            let (port, seen) = spawn(options).await;
            let vless = Vless::new(config(port, tls, transport)).unwrap();
            let session = vless.udp_session(Exit::default()).await.ok().unwrap();
            let large: Vec<u8> = (0..40_000).map(|index| (index % 253) as u8).collect();
            session
                .send_to(&target("example.com", 53), b"ping")
                .await
                .unwrap();
            assert_eq!(
                receive(&*session).await,
                (target("example.com", 53), b"ping".to_vec()),
                "case {index}"
            );
            session
                .send_to(&target("10.1.2.3", 443), &large)
                .await
                .unwrap();
            assert_eq!(
                receive(&*session).await,
                (target("10.1.2.3", 443), large),
                "case {index}"
            );
            // Reuse the connection for the same destination.
            session
                .send_to(&target("example.com", 53), b"again")
                .await
                .unwrap();
            assert_eq!(
                receive(&*session).await,
                (target("example.com", 53), b"again".to_vec()),
                "case {index}"
            );
            assert_eq!(
                *seen.udp_targets.lock().unwrap(),
                ["example.com:53", "10.1.2.3:443"],
                "case {index}"
            );
            assert!(seen.targets.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn vision_relays_udp_443_and_other_ports() {
        let (port, seen) = spawn(Options {
            tls: true,
            websocket: false,
        })
        .await;
        let mut settings = config(port, insecure(), Transport::Tcp);
        settings.flow = Some(VISION.into());
        settings.tls.as_mut().unwrap().client_fingerprint = Some("firefox".into());
        let vless = Vless::new(settings).unwrap();
        let session = vless.udp_session(Exit::default()).await.unwrap();
        let payload: Vec<u8> = (0..40_000).map(|index| (index % 253) as u8).collect();
        for destination in [target("example.com", 53), target("10.1.2.3", 443)] {
            for packet in [b"first".as_slice(), payload.as_slice(), b"again".as_slice()] {
                session.send_to(&destination, packet).await.unwrap();
                assert_eq!(
                    receive(&*session).await,
                    (destination.clone(), packet.to_vec())
                );
            }
        }
        assert_eq!(
            *seen.udp_targets.lock().unwrap(),
            ["example.com:53", "10.1.2.3:443"]
        );
        assert!(seen.targets.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn dropping_udp_session_closes_all_destination_connections() {
        for (tls, websocket) in [(false, false), (true, false), (false, true), (true, true)] {
            let (port, seen) = spawn(Options { tls, websocket }).await;
            let transport = if websocket {
                Transport::WebSocket {
                    path: "/udp".into(),
                    host: None,
                }
            } else {
                Transport::Tcp
            };
            let vless =
                Vless::new(config(port, if tls { insecure() } else { None }, transport)).unwrap();
            let session = vless.udp_session(Exit::default()).await.unwrap();
            for port in [53, 443] {
                let target = target("127.0.0.1", port);
                session.send_to(&target, b"packet").await.unwrap();
                assert_eq!(receive(&*session).await, (target, b"packet".to_vec()));
            }
            drop(session);
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                while seen.udp_closed.load(std::sync::atomic::Ordering::Relaxed) != 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("dropping the UDP session should close all destination connections");
        }
    }

    #[tokio::test]
    async fn udp_drops_oversized_datagrams_and_keeps_the_session() {
        let (port, _) = spawn(Options {
            tls: false,
            websocket: false,
        })
        .await;
        let vless = Vless::new(config(port, None, Transport::Tcp)).unwrap();
        let session = vless.udp_session(Exit::default()).await.ok().unwrap();
        session
            .send_to(&target("a.io", 1), &vec![0u8; 70_000])
            .await
            .unwrap();
        session.send_to(&target("a.io", 1), &[]).await.unwrap();
        session.send_to(&target("a.io", 1), b"ok").await.unwrap();
        assert_eq!(receive(&*session).await.1, Vec::<u8>::new());
        assert_eq!(receive(&*session).await.1, b"ok");
    }

    #[tokio::test]
    async fn udp_fails_when_the_server_rejects_the_uuid() {
        let (port, _) = spawn(Options {
            tls: false,
            websocket: false,
        })
        .await;
        let mut wrong = config(port, None, Transport::Tcp);
        wrong.uuid = [1; 16];
        let vless = Vless::new(wrong).unwrap();
        let session = vless.udp_session(Exit::default()).await.ok().unwrap();
        session.send_to(&target("a.io", 1), b"x").await.unwrap();
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(5), session.recv_from()).await;
        assert!(
            matches!(result, Ok(Err(_))),
            "session should fail when rejected instead of hanging"
        );
    }

    #[tokio::test]
    async fn udp_reports_an_unreachable_server_on_first_send() {
        let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = unused.local_addr().unwrap().port();
        drop(unused);
        let vless = Vless::new(config(port, None, Transport::Tcp)).unwrap();
        let session = vless.udp_session(Exit::default()).await.ok().unwrap();
        assert!(session.send_to(&target("a.io", 1), b"x").await.is_err());
    }

    #[tokio::test]
    async fn wrong_uuid_is_closed_without_a_response() {
        let (port, seen) = spawn(Options {
            tls: false,
            websocket: false,
        })
        .await;
        let mut wrong = config(port, None, Transport::Tcp);
        wrong.uuid = [1; 16];
        let vless = Vless::new(wrong).unwrap();
        let mut stream = vless
            .connect_tcp(&target("example.com", 443), Exit::default())
            .await
            .ok()
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        let error = stream.read_exact(&mut reply).await.unwrap_err();
        // If the server closes with unread data remaining, the peer observes a connection reset.
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ),
            "{error:?}"
        );
        assert!(seen.targets.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn certificate_is_verified_unless_skipped() {
        let (port, _) = spawn(Options {
            tls: true,
            websocket: false,
        })
        .await;
        let strict = Some(Tls {
            client_fingerprint: None,
            server_name: Some("localhost".into()),
            verify_name: None,
            alpn: Vec::new(),
            skip_cert_verify: false,
            ech: None,
        });
        let vless = Vless::new(config(port, strict, Transport::Tcp)).unwrap();
        let result = vless
            .connect_tcp(&target("example.com", 443), Exit::default())
            .await;
        assert!(
            matches!(result, Err(Error::Protocol(_))),
            "self-signed certificate should be rejected"
        );
    }

    #[tokio::test]
    async fn reports_unreachable_servers_and_invalid_targets() {
        let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = unused.local_addr().unwrap().port();
        drop(unused);
        let vless = Vless::new(config(port, None, Transport::Tcp)).unwrap();
        assert!(matches!(
            vless
                .connect_tcp(&target("a.com", 80), Exit::default())
                .await,
            Err(Error::Connect(_))
        ));
        for invalid in [
            target("", 80),
            target("a.com", 0),
            target(&"a".repeat(256), 80),
        ] {
            assert!(matches!(
                vless.connect_tcp(&invalid, Exit::default()).await,
                Err(Error::InvalidTarget)
            ));
        }
    }

    #[test]
    fn validates_websocket_settings() {
        let websocket = |path: &str, host: Option<&str>| {
            Vless::new(config(
                1,
                None,
                Transport::WebSocket {
                    path: path.into(),
                    host: host.map(str::to_owned),
                },
            ))
            .is_ok()
        };
        assert!(websocket("/", None) && websocket("/a/b?ed=2048", Some("h.example")));
        assert!(!websocket("a", None) && !websocket("", None));
        assert!(!websocket("/a b", None) && !websocket("/a\r\nX: y", None));
        assert!(!websocket("/", Some("h\r\nX: y")) && !websocket("/", Some("")));
    }
}

#[cfg(test)]
mod vision_interop;

#[cfg(test)]
mod prewarm_interop;
