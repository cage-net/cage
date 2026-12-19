//! Shared ECH discovery and authenticated retry. Configuration is validated before any ClientHello is sent.

#[cfg(all(test, feature = "internal-boringssl"))]
pub(crate) mod tests;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
#[cfg(feature = "internal-boringssl")]
use btls::{error::ErrorStack, ssl::SslRef};
#[cfg(feature = "internal-boringssl")]
use btls_sys as ffi;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
};

pub use crate::ech_server::{Certificate, ServerCertificate, ServerConfig, TcpAcceptor};
pub use crate::ech_config::ServerKey;
use crate::ech_config::{dns_name, read_config, supported_config, vector};

pub struct ClientConfig {
    bootstrap: Arc<ConfigList>,
    last_retry: RwLock<Option<(SocketAddr, Arc<ConfigList>)>>,
}

struct ConfigList {
    wire: Vec<u8>,
    #[cfg(not(feature = "internal-boringssl"))]
    config: tokio_rustls::rustls::client::EchConfig,
    public_name: String,
}

pub(crate) fn validate_alpn(alpn: &[Vec<u8>]) -> Result<(), String> {
    if alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
        return Err("ALPN protocol names must contain 1 to 255 bytes".into());
    }
    Ok(())
}

impl ClientConfig {
    pub fn from_base64(encoded: &str, server_name: &str) -> Result<Self, String> {
        Self::from_wire(&decode(encoded)?, server_name)
    }

    pub fn from_base64_unchecked(encoded: &str) -> Result<Self, String> {
        let list = ConfigList::parse(&decode(encoded)?)?;
        Ok(Self {
            bootstrap: Arc::new(list),
            last_retry: RwLock::new(None),
        })
    }

    pub fn from_wire(wire: &[u8], server_name: &str) -> Result<Self, String> {
        let list = ConfigList::parse(wire)?;
        list.check_name(server_name)?;
        Ok(Self {
            bootstrap: Arc::new(list),
            last_retry: RwLock::new(None),
        })
    }

    pub fn check_name(&self, server_name: &str) -> Result<(), String> {
        self.bootstrap.check_name(server_name)
    }

    pub fn attempt(&self, address: Option<SocketAddr>) -> Attempt {
        let current = self.last_retry.read().unwrap();
        let list = current
            .as_ref()
            .filter(|(peer, _)| Some(*peer) == address)
            .map_or(&self.bootstrap, |(_, list)| list);
        Attempt::new(list.clone(), address)
    }

    // Only install a retry configuration that actually worked. Concurrent older handshakes
    // cannot replace a newer configuration for the same address.
    pub fn remember(&self, initial: &Attempt, successful: &Attempt) {
        let Some(address) = successful
            .address
            .filter(|address| Some(*address) == initial.address)
        else {
            return;
        };
        let mut current = self.last_retry.write().unwrap();
        if let Some((peer, list)) = &*current
            && *peer == address
            && !Arc::ptr_eq(list, &initial.list)
        {
            return;
        }
        *current = Some((address, successful.list.clone()));
    }
}

#[derive(Clone)]
pub struct Attempt {
    address: Option<SocketAddr>,
    list: Arc<ConfigList>,
    retry: Arc<Mutex<Option<Vec<u8>>>>,
}

impl Attempt {
    fn new(list: Arc<ConfigList>, address: Option<SocketAddr>) -> Self {
        Self {
            address,
            list,
            retry: Arc::new(Mutex::new(None)),
        }
    }

    pub fn retry(&self) -> Option<Self> {
        let address = self.address?;
        self.retry
            .lock()
            .unwrap()
            .take()
            .and_then(|wire| ConfigList::parse(&wire).ok())
            .filter(|list| list.wire != self.list.wire)
            .map(|list| Self::new(Arc::new(list), Some(address)))
    }

    #[cfg(not(feature = "internal-boringssl"))]
    pub(crate) fn rustls_config(
        &self,
        server_name: &str,
        verify_name: Option<&str>,
        alpn: &[Vec<u8>],
    ) -> Result<tokio_rustls::rustls::ClientConfig, String> {
        self.list.check_name(server_name)?;
        let mut config =
            tls::ech_client_config(alpn, server_name, verify_name, self.list.config.clone())?;
        config.ech_retry_configs = Some(self.retry.clone());
        Ok(config)
    }

    #[cfg(feature = "internal-boringssl")]
    pub(crate) fn apply(&self, ssl: &mut SslRef, server_name: &str) -> Result<(), String> {
        self.list.check_name(server_name)?;
        ssl.set_ech_config_list(&self.list.wire)
            .map_err(|error| error.to_string())
    }

    #[cfg(feature = "internal-boringssl")]
    pub(crate) fn rejected(&self, ssl: &SslRef, error: &ErrorStack) {
        // BoringSSL has verified the certificate for public_name when it reports this reason.
        if !error.errors().iter().any(|error| {
            error.library_code() == ffi::ERR_LIB_SSL.0 as i32
                && error.reason_code() == ffi::SSL_R_ECH_REJECTED as i32
        }) {
            return;
        }
        *self.retry.lock().unwrap() = ssl.get_ech_retry_configs().map(|wire| wire.to_vec());
    }
}

impl ConfigList {
    fn parse(wire: &[u8]) -> Result<Self, String> {
        let mut input = wire;
        let Some(mut configs) = vector(&mut input, 2).filter(|_| input.is_empty()) else {
            return Err("invalid ECH config list".into());
        };
        // The pinned BoringSSL can silently send the inner SNI when the supplied list
        // has no usable entry. Pass only a configuration we know it can select.
        while !configs.is_empty() {
            let start = configs;
            let Some((version, body)) = read_config(&mut configs) else {
                return Err("invalid ECH config list".into());
            };
            if let Some((_, name)) = supported_config(version, body) {
                let chosen = &start[..start.len() - configs.len()];
                let mut wire = Vec::with_capacity(2 + chosen.len());
                wire.extend_from_slice(&(chosen.len() as u16).to_be_bytes());
                wire.extend_from_slice(chosen);
                #[cfg(not(feature = "internal-boringssl"))]
                let config = {
                    use tokio_rustls::rustls::{client::EchConfig, crypto::aws_lc_rs::hpke};
                    let Ok(config) =
                        EchConfig::new(wire.as_slice().into(), hpke::ALL_SUPPORTED_SUITES)
                    else {
                        continue;
                    };
                    config
                };
                return Ok(Self {
                    wire,
                    #[cfg(not(feature = "internal-boringssl"))]
                    config,
                    public_name: name.to_owned(),
                });
            }
        }
        Err("no supported configuration in ECH config list".into())
    }

    fn check_name(&self, inner: &str) -> Result<(), String> {
        if !dns_name(inner)
            || self
                .public_name
                .eq_ignore_ascii_case(inner.trim_end_matches('.'))
        {
            return Err("ECH requires distinct public name and server name".into());
        }
        Ok(())
    }
}

fn decode(encoded: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .map_err(|_| "ECH configuration must be Base64-encoded".into())
}

#[cfg(feature = "internal-test-roots")]
mod test_support {
    use super::*;

    /// Generate an X25519 ECHConfig for integration tests without requiring BoringSSL.
    pub fn marshal_test_config(
        id: u8,
        secret: &[u8; 32],
        public_name: &str,
        max_name_len: usize,
    ) -> Vec<u8> {
        let public = x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mut body = vec![id, 0, 32, 0, 32];
        body.extend(public);
        body.extend([0, 12, 0, 1, 0, 1, 0, 1, 0, 2, 0, 1, 0, 3]);
        body.push(u8::try_from(max_name_len).unwrap());
        body.push(u8::try_from(public_name.len()).unwrap());
        body.extend(public_name.as_bytes());
        body.extend([0, 0]);
        let mut config = vec![0xfe, 0x0d];
        config.extend((body.len() as u16).to_be_bytes());
        config.extend(body);
        config
    }

    /// Encodes a single ECHConfig as a Base64 `ECHConfigList`.
    pub fn encode_test_config_list(config: &[u8]) -> String {
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(config);
        STANDARD.encode(list)
    }
}

#[cfg(all(feature = "internal-test-roots", feature = "internal-boringssl"))]
pub use crate::boringssl::register_test_root_der;
#[cfg(feature = "internal-test-roots")]
pub use test_support::{encode_test_config_list, marshal_test_config};
#[cfg(all(feature = "internal-test-roots", not(feature = "internal-boringssl")))]
pub use tls::register_test_root_der;
