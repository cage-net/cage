//! Shared-mode ECH for inbound TCP and QUIC, independent of client fingerprints.
use std::sync::Arc;
use tokio_rustls::rustls::{
    self,
    client::verify_server_name,
    crypto::aws_lc_rs::hpke,
    server::{ClientHello, ParsedCertificate, ResolvesServerCert, ech::EchKeys},
    sign::CertifiedKey,
};

pub use crate::ech_config::ServerKey;
use crate::server::TlsAcceptor;

#[derive(Debug, Clone)]
pub struct Certificate(Arc<CertifiedKey>);

impl Certificate {
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self, String> {
        tls::parse_certified_key(cert, key).map(Self)
    }
}

fn covers(cert: &CertifiedKey, name: &str) -> bool {
    let Some(leaf) = cert.cert.first() else {
        return false;
    };
    let (Ok(cert), Ok(name)) = (ParsedCertificate::try_from(leaf), tls::server_name(name)) else {
        return false;
    };
    verify_server_name(&cert, &name).is_ok()
}

#[derive(Debug, Clone)]
pub enum ServerCertificate {
    Static(Certificate),
    Dynamic(Arc<tls::DynamicCertResolver>),
}

#[derive(Clone)]
struct Resolver {
    rules: Vec<(String, bool)>,
    public_alpn: Option<Vec<Vec<u8>>>,
    by_sni: Vec<(String, Vec<Vec<u8>>)>,
    public_name: String,
    public: Certificate,
    inner: ServerCertificate,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchResolver")
            .field("public_name", &self.public_name)
            .finish_non_exhaustive()
    }
}

impl Resolver {
    fn use_public(&self, name: &str, accepted: bool) -> bool {
        crate::server::match_sni_pattern(&self.public_name, name)
            || (!accepted
                && self
                    .rules
                    .iter()
                    .find(|(pattern, _)| crate::server::match_sni_pattern(pattern, name))
                    .is_some_and(|(_, required)| *required))
    }
}

impl rustls::server::ech::ResolvesServerAlpn for Resolver {
    fn protocols(&self, name: &str, accepted: bool) -> Option<&[Vec<u8>]> {
        let public = self.use_public(name, accepted);
        let selected = if public { &self.public_name } else { name };
        self.by_sni
            .iter()
            .find(|(pattern, _)| crate::server::match_sni_pattern(pattern, selected))
            .map(|(_, protocols)| protocols.as_slice())
            .or_else(|| {
                if public {
                    self.public_alpn.as_deref()
                } else {
                    None
                }
            })
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let Some(name) = hello
            .server_name()
            .filter(|s| !self.use_public(s, hello.ech_accepted()))
        else {
            return Some(self.public.0.clone());
        };
        let name = name.to_owned();
        let candidate = match &self.inner {
            ServerCertificate::Static(cert) => Some(cert.0.clone()),
            ServerCertificate::Dynamic(source) => source.resolve(hello),
        };
        Some(
            candidate
                .filter(|key| covers(key, &name))
                .unwrap_or_else(|| self.public.0.clone()),
        )
    }
}

#[derive(Clone)]
pub struct ServerConfig {
    keys: Arc<Vec<EchKeys>>,
    resolver: Arc<Resolver>,
}

impl ServerConfig {
    pub fn new(
        entries: &[ServerKey<'_>],
        public: Certificate,
        inner: ServerCertificate,
    ) -> Result<Self, String> {
        let public_name = crate::ech_config::validate_keys(entries)?;
        if !covers(&public.0, &public_name) {
            return Err("public certificate does not match ECH public name".into());
        }
        let keys = entries
            .iter()
            .map(|entry| {
                EchKeys::new(
                    entry.config,
                    entry.private_key,
                    hpke::ALL_SUPPORTED_SUITES,
                    entry.retry,
                )
                .map_err(|e| format!("invalid ECH configuration or private key: {e}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            keys: Arc::new(keys),
            resolver: Arc::new(Resolver {
                public_name: public_name.to_ascii_lowercase(),
                rules: Vec::new(),
                public_alpn: None,
                by_sni: Vec::new(),
                public,
                inner,
            }),
        })
    }

    /// Exact patterns must precede wildcard patterns.
    pub fn set_ingress_policy(
        &mut self,
        rules: Vec<(String, bool)>,
        public_alpn: Option<Vec<Vec<u8>>>,
    ) {
        let resolver = Arc::make_mut(&mut self.resolver);
        resolver.rules = rules;
        resolver.public_alpn = public_alpn;
    }

    fn into_config(
        mut self,
        alpn: &[Vec<u8>],
        by_sni: &[(String, Vec<Vec<u8>>)],
        tls13_only: bool,
    ) -> Result<rustls::ServerConfig, String> {
        for protocol in alpn.iter().chain(by_sni.iter().flat_map(|(_, list)| list)) {
            if protocol.is_empty() || protocol.len() > 255 {
                return Err("ALPN protocol names must contain 1 to 255 bytes".into());
            }
        }
        Arc::make_mut(&mut self.resolver).by_sni = by_sni.to_vec();
        let mut config =
            tls::server_config_with_resolver(self.resolver.clone(), alpn, tls13_only, false)?;
        config.ech_alpn = Some(self.resolver);
        config.with_ech_keys(self.keys).map_err(|e| e.to_string())
    }

    pub fn into_tcp(
        self,
        alpn: &[Vec<u8>],
        by_sni: &[(String, Vec<Vec<u8>>)],
        tls13_only: bool,
    ) -> Result<TlsAcceptor, String> {
        let config = self.into_config(alpn, by_sni, tls13_only)?;
        Ok(TlsAcceptor::from_rustls_with_alpn_by_sni(
            Arc::new(config),
            by_sni,
        ))
    }

    pub fn quic_config(
        &self,
        alpn: &[Vec<u8>],
    ) -> Result<quinn::crypto::rustls::QuicServerConfig, String> {
        self.clone().into_quic(alpn)
    }

    pub fn into_quic(
        self,
        alpn: &[Vec<u8>],
    ) -> Result<quinn::crypto::rustls::QuicServerConfig, String> {
        if alpn.is_empty() {
            return Err("QUIC server requires ALPN".into());
        }
        quinn::crypto::rustls::QuicServerConfig::try_from(self.into_config(alpn, &[], true)?)
            .map_err(|e| e.to_string())
    }
}

/// TCP ECH listener for callers that consume a TLS connection and optional exporter.
#[derive(Clone)]
pub struct TcpAcceptor(TlsAcceptor);

impl TcpAcceptor {
    pub fn new(config: &ServerConfig, alpn: &[Vec<u8>]) -> Result<Self, String> {
        TlsAcceptor::from_ech(config, alpn).map(Self)
    }

    pub async fn accept(
        &self,
        stream: outbound::BoxStream,
        exporter: Option<&str>,
    ) -> std::io::Result<crate::TlsConnection> {
        self.0
            .accept(stream)
            .await?
            .into_connection(exporter.map(str::as_bytes))
    }
}

#[cfg(test)]
mod tests;
