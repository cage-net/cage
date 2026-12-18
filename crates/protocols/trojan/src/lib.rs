//! Trojan TCP and UDP client and server, reusing the shared TLS / WebSocket / gRPC transports.
mod codec;
pub mod server;
mod stream;
mod udp;
pub mod uri;

use outbound::{BoxStream, Connecting, Error, Exit, Outbound, Target, UdpConnecting};
use sha2::{Digest, Sha224};
use std::sync::Arc;
pub use transport::{Tls, Transport};

#[derive(Debug, Clone)]
pub struct Config {
    pub server: Target,
    pub password: String,
    pub tls: Tls,
    pub transport: Transport,
}

pub struct Trojan {
    transport: transport::Client,
    password: [u8; 56],
}

pub fn password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut result = [0; 56];
    for (byte, pair) in digest.iter().zip(result.chunks_exact_mut(2)) {
        pair[0] = b"0123456789abcdef"[(byte >> 4) as usize];
        pair[1] = b"0123456789abcdef"[(byte & 15) as usize];
    }
    result
}

impl Trojan {
    pub fn new(config: Config) -> Result<Self, String> {
        Self::with_dialer(config, None)
    }

    pub fn with_dialer(config: Config, dialer: Option<Arc<dyn Outbound>>) -> Result<Self, String> {
        Self::with_node_resolver(config, dialer, None)
    }

    pub fn with_node_resolver(
        config: Config,
        dialer: Option<Arc<dyn Outbound>>,
        node_resolver: Option<transport::NodeResolver>,
    ) -> Result<Self, String> {
        if config.password.is_empty() {
            return Err("password cannot be empty".into());
        }
        Ok(Self {
            password: password_hash(&config.password),
            transport: transport::Client::with_node_resolver(
                config.server,
                Some(config.tls),
                config.transport,
                dialer,
                node_resolver,
            )?,
        })
    }

    async fn open(&self, command: u8, target: &Target, exit: Exit) -> Result<BoxStream, Error> {
        let request =
            codec::request(&self.password, command, target).map_err(|_| Error::InvalidTarget)?;
        let stream = self.transport.connect(exit).await?;
        Ok(Box::new(stream::TrojanStream::new(stream, request)))
    }
}

impl Outbound for Trojan {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move { self.open(1, target, exit).await })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            let stream = self
                .open(
                    3,
                    &Target {
                        host: "0.0.0.0".into(),
                        port: 0,
                    },
                    exit,
                )
                .await?;
            Ok(Box::new(udp::Udp::new(stream)) as Box<dyn outbound::Datagrams>)
        })
    }
}

#[cfg(test)]
mod tests;
