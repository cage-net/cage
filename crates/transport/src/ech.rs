//! ECH on the BoringSSL path. Configuration is validated before any ClientHello is sent.

#[cfg(test)]
pub(crate) mod tests;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use btls::{
    error::ErrorStack,
    hpke::HpkeKey,
    pkey::{PKey, Private},
    ssl::{
        AlpnError, NameType, SelectCertError, Ssl, SslContext, SslContextBuilder, SslMethod,
        SslRef, SslVersion,
    },
    x509::X509,
};
use btls_sys as ffi;
use foreign_types::ForeignType;
use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    pin::Pin,
    ptr::NonNull,
    sync::{Arc, Mutex, RwLock},
};

const ECH_VERSION: u16 = 0xfe0d;
const X25519_HKDF_SHA256: u16 = 0x0020;

pub struct ClientConfig {
    bootstrap: Arc<ConfigList>,
    last_retry: RwLock<Option<(SocketAddr, Arc<ConfigList>)>>,
}

struct ConfigList {
    wire: Vec<u8>,
    public_name: String,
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
    retry: Arc<Mutex<Option<Arc<ConfigList>>>>,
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
            .map(|list| Self::new(list, Some(address)))
    }

    pub(crate) fn apply(&self, ssl: &mut SslRef, server_name: &str) -> Result<(), String> {
        self.list.check_name(server_name)?;
        ssl.set_ech_config_list(&self.list.wire)
            .map_err(|error| error.to_string())
    }

    pub(crate) fn rejected(&self, ssl: &SslRef, error: &ErrorStack) {
        // BoringSSL has verified the certificate for public_name when it reports this reason.
        if !error.errors().iter().any(|error| {
            error.library_code() == ffi::ERR_LIB_SSL.0 as i32
                && error.reason_code() == ffi::SSL_R_ECH_REJECTED as i32
        }) {
            return;
        }
        if let Some(list) = ssl
            .get_ech_retry_configs()
            .and_then(|wire| ConfigList::parse(wire).ok())
            .filter(|list| list.wire != self.list.wire)
        {
            *self.retry.lock().unwrap() = Some(Arc::new(list));
        }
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
                return Ok(Self {
                    wire,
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

fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = input.split_at_checked(len)?;
    *input = tail;
    Some(head)
}

fn vector<'a>(input: &mut &'a [u8], len_size: usize) -> Option<&'a [u8]> {
    let len = match take(input, len_size)? {
        [len] => usize::from(*len),
        [high, low] => usize::from(u16::from_be_bytes([*high, *low])),
        _ => return None,
    };
    take(input, len)
}

fn read_config<'a>(input: &mut &'a [u8]) -> Option<(u16, &'a [u8])> {
    let version = u16::from_be_bytes(take(input, 2)?.try_into().ok()?);
    Some((version, vector(input, 2)?))
}

fn supported_config(version: u16, mut body: &[u8]) -> Option<(u8, &str)> {
    if version != ECH_VERSION {
        return None;
    }
    let id = take(&mut body, 1)?[0];
    if take(&mut body, 2)? != X25519_HKDF_SHA256.to_be_bytes() || vector(&mut body, 2)?.len() != 32
    {
        return None;
    }
    let suites = vector(&mut body, 2)?;
    if !suites.len().is_multiple_of(4)
        || !suites
            .chunks_exact(4)
            .any(|suite| matches!(suite, [0, 1, 0, 1..=3]))
    {
        return None;
    }
    take(&mut body, 1)?; // maximum_name_length
    let name = std::str::from_utf8(vector(&mut body, 1)?).ok()?;
    if !dns_name(name) || name.ends_with('.') {
        return None;
    }
    let mut extensions = vector(&mut body, 2)?;
    while !extensions.is_empty() {
        let (kind, _) = read_config(&mut extensions)?;
        if kind & 0x8000 != 0 {
            return None;
        }
    }
    body.is_empty().then_some((id, name))
}

fn dns_name(name: &str) -> bool {
    // Match the LDH and last-label rules BoringSSL applies before selecting an ECH config.
    let name = name.trim_end_matches('.');
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= 253
        && !last.is_empty()
        && !last.bytes().all(|byte| byte.is_ascii_digit())
        && !last.get(..2).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("0x")
                && last.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit)
        })
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub struct ServerKey<'a> {
    /// A serialized ECHConfig, without the ECHConfigList length prefix.
    pub config: &'a [u8],
    /// Raw X25519 private key.
    pub private_key: &'a [u8],
    pub retry: bool,
}

pub struct Certificate {
    chain: Vec<X509>,
    key: PKey<Private>,
}

impl Certificate {
    pub fn from_pem(certificate: &[u8], private_key: &[u8]) -> Result<Self, String> {
        let chain = X509::stack_from_pem(certificate).map_err(|error| error.to_string())?;
        let key = PKey::private_key_from_pem(private_key).map_err(|error| error.to_string())?;
        let leaf = chain.first().ok_or("TLS certificate chain is empty")?;
        if !leaf
            .public_key()
            .map_err(|error| error.to_string())?
            .public_eq(&key)
        {
            return Err("TLS certificate and private key do not match".into());
        }
        Ok(Self { chain, key })
    }

    fn from_material(material: &tls::CertificateMaterial) -> Result<Self, ErrorStack> {
        let chain = material
            .chain()
            .iter()
            .map(|certificate| X509::from_der(certificate.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        let key = PKey::private_key_from_der(material.private_key().secret_der())?;
        Ok(Self { chain, key })
    }

    fn matches_name(&self, name: &str) -> bool {
        // The leaf and name remain valid for the duration of the check.
        if name.parse::<std::net::IpAddr>().is_ok() {
            let Ok(cstr) = std::ffi::CString::new(name) else {
                return false;
            };
            return unsafe { ffi::X509_check_ip_asc(self.chain[0].as_ptr(), cstr.as_ptr(), 0) == 1 };
        }
        unsafe {
            ffi::X509_check_host(
                self.chain[0].as_ptr(),
                name.as_ptr().cast(),
                name.len(),
                ffi::X509_CHECK_FLAG_NEVER_CHECK_SUBJECT as u32,
                std::ptr::null_mut(),
            ) == 1
        }
    }

    fn install(&self, ssl: &mut SslRef) -> Result<(), ErrorStack> {
        ssl.set_certificate(&self.chain[0])?;
        ssl.set_private_key(&self.key)?;
        for certificate in &self.chain[1..] {
            ssl.add_chain_cert(certificate)?;
        }
        Ok(())
    }
}

pub enum ServerCertificate {
    Static(Certificate),
    Dynamic(Arc<tls::DynamicCertResolver>),
}

enum CertificateSource {
    Static(Arc<Certificate>),
    Dynamic {
        resolver: Arc<tls::DynamicCertResolver>,
        current: Mutex<Option<(Arc<tls::CertificateMaterial>, Arc<Certificate>)>>,
    },
}

impl CertificateSource {
    fn current(&self) -> Option<Arc<Certificate>> {
        match self {
            Self::Static(certificate) => Some(certificate.clone()),
            Self::Dynamic { resolver, current } => {
                let mut current = current.lock().unwrap();
                let material = resolver.material()?;
                if let Some((previous, certificate)) = &*current
                    && Arc::ptr_eq(previous, &material)
                {
                    return Some(certificate.clone());
                }
                let certificate = Arc::new(Certificate::from_material(&material).ok()?);
                *current = Some((material, certificate.clone()));
                Some(certificate)
            }
        }
    }
}

#[derive(Default)]
struct HandshakePolicy {
    rules: Vec<(String, bool)>,
    public_alpn: Option<Vec<Vec<u8>>>,
}

impl HandshakePolicy {
    fn protected(&self, name: &str, accepted: bool) -> bool {
        !accepted && self.rules.iter()
            .find(|(pattern, _)| crate::server::match_sni_pattern(pattern, name))
            .is_some_and(|(_, required)| *required)
    }
}

pub struct ServerConfig {
    policy: Arc<HandshakePolicy>,
    keys: ServerKeys,
    public_name: String,
    public_certificate: Arc<Certificate>,
    certificate: Arc<CertificateSource>,
}

impl ServerConfig {
    pub fn new(
        keys: &[ServerKey<'_>],
        public_certificate: Certificate,
        certificate: ServerCertificate,
    ) -> Result<Self, String> {
        let mut names = None::<String>;
        let mut ids = HashSet::new();
        ffi::init();
        let keys_handle = ServerKeys(
            NonNull::new(unsafe { ffi::SSL_ECH_KEYS_new() })
                .ok_or_else(|| ErrorStack::get().to_string())?,
        );
        for entry in keys {
            let mut rest = entry.config;
            let (id, name) = read_config(&mut rest)
                .filter(|_| rest.is_empty())
                .and_then(|(version, body)| supported_config(version, body))
                .ok_or("invalid server ECH configuration")?;
            if !ids.insert(id) {
                return Err("duplicate server ECH configuration ID".into());
            }
            if !names
                .get_or_insert_with(|| name.to_owned())
                .eq_ignore_ascii_case(name)
            {
                return Err("all ECH keys must share the same public name".into());
            }
            // Despite the method name, btls 0.5.6 initializes an X25519 HPKE key.
            let key =
                HpkeKey::dhkem_p256_sha256(entry.private_key).map_err(|error| error.to_string())?;
            // BoringSSL copies the config and private key before this call returns.
            let added = unsafe {
                ffi::SSL_ECH_KEYS_add(
                    keys_handle.0.as_ptr(),
                    i32::from(entry.retry),
                    entry.config.as_ptr(),
                    entry.config.len(),
                    key.as_ptr(),
                )
            };
            if added != 1 {
                return Err(ErrorStack::get().to_string());
            }
        }
        if !keys.iter().any(|entry| entry.retry) {
            return Err("at least one ECH retry key must be specified".into());
        }
        let certificate = match certificate {
            ServerCertificate::Static(certificate) => {
                CertificateSource::Static(Arc::new(certificate))
            }
            ServerCertificate::Dynamic(resolver) => CertificateSource::Dynamic {
                resolver,
                current: Mutex::new(None),
            },
        };
        let public_name = names.ok_or("missing ECH keys")?;
        if !public_certificate.matches_name(&public_name) {
            return Err("public certificate does not match ECH public name".into());
        }
        Ok(Self {
            policy: Arc::default(),
            keys: keys_handle,
            public_name,
            public_certificate: Arc::new(public_certificate),
            certificate: Arc::new(certificate),
        })
    }

    /// Exact patterns must precede wildcard patterns.
    pub fn set_ingress_policy(&mut self, rules: Vec<(String, bool)>, public_alpn: Option<Vec<Vec<u8>>>) {
        self.policy = Arc::new(HandshakePolicy { rules, public_alpn });
    }

    pub(crate) fn context(
        &self,
        alpn: &[Vec<u8>],
        quic: bool,
        tls13_only: bool,
    ) -> Result<SslContext, String> {
        self.context_with_alpn_by_sni(alpn, &[], quic, tls13_only)
    }

    pub(crate) fn context_with_alpn_by_sni(
        &self,
        alpn: &[Vec<u8>],
        alpn_by_sni: &[(String, Vec<Vec<u8>>)],
        quic: bool,
        tls13_only: bool,
    ) -> Result<SslContext, String> {
        let supported: Vec<Vec<u8>> = alpn.to_vec();
        let by_sni: Vec<(String, Vec<Vec<u8>>)> = alpn_by_sni.to_vec();
        for protocol in supported
            .iter()
            .chain(by_sni.iter().flat_map(|(_, list)| list.iter()))
        {
            let len = u8::try_from(protocol.len()).map_err(|_| "ALPN protocol name is too long")?;
            if len == 0 {
                return Err("ALPN protocol name cannot be empty".into());
            }
        }
        if quic && supported.is_empty() {
            return Err("QUIC server must specify ALPN".into());
        }
        let build = || -> Result<SslContext, ErrorStack> {
            let mut context = SslContextBuilder::new(SslMethod::tls())?;
            context.set_min_proto_version(Some(if quic || tls13_only {
                SslVersion::TLS1_3
            } else {
                SslVersion::TLS1_2
            }))?;
            context.set_max_proto_version(Some(SslVersion::TLS1_3))?;
            context.set_curves_list(crate::boringssl::DEFAULT_GROUPS)?;
            // SSL_CTX takes a reference to the immutable key set.
            if unsafe { ffi::SSL_CTX_set1_ech_keys(context.as_ptr(), self.keys.0.as_ptr()) } != 1 {
                return Err(ErrorStack::get());
            }
            if !supported.is_empty() || !by_sni.is_empty() {
                let policy = self.policy.clone();
                let public = self.public_name.to_ascii_lowercase();
                context.set_alpn_select_callback(move |ssl, offered| {
                    let name = ssl.servername(NameType::HOST_NAME);
                    let public_handshake = name.is_some_and(|name| {
                        crate::server::match_sni_pattern(&public, name)
                            || policy.protected(name, ssl.ech_accepted())
                    });
                    let selected = if public_handshake { Some(public.as_str()) } else { name };
                    let list = selected.and_then(|sni| {
                        by_sni.iter()
                            .find(|(pattern, _)| crate::server::match_sni_pattern(pattern, sni))
                            .map(|(_, protos)| protos.as_slice())
                    }).or_else(|| {
                        if public_handshake { policy.public_alpn.as_deref() } else { None }
                    }).unwrap_or(&supported);
                    if list.is_empty() {
                        return Err(AlpnError::NOACK);
                    }
                    select_alpn(list, offered).ok_or(if quic {
                        AlpnError::ALERT_FATAL
                    } else {
                        AlpnError::NOACK
                    })
                });
            }
            let policy = self.policy.clone();
            let public_name = self.public_name.to_ascii_lowercase();
            let public_certificate = self.public_certificate.clone();
            let certificate = self.certificate.clone();
            context.set_select_certificate_callback(move |mut hello| {
                let certificate = hello
                    .servername(NameType::HOST_NAME)
                    .filter(|name| !crate::server::match_sni_pattern(&public_name, name)
                        && !policy.protected(name, hello.ssl().ech_accepted()))
                    .and_then(|name| {
                        certificate
                            .current()
                            .filter(|certificate| certificate.matches_name(name))
                    })
                    .unwrap_or_else(|| public_certificate.clone());
                certificate
                    .install(hello.ssl_mut())
                    .map_err(|_| SelectCertError::ERROR)
            });
            Ok(context.build())
        };
        build().map_err(|error| error.to_string())
    }
}

fn select_alpn<'a>(supported: &[Vec<u8>], offered: &'a [u8]) -> Option<&'a [u8]> {
    for candidate in supported {
        let mut cursor = offered;
        while let Some((&len, rest)) = cursor.split_first() {
            let len = usize::from(len);
            let (entry, tail) = rest.split_at_checked(len)?;
            if entry == candidate.as_slice() {
                return Some(entry);
            }
            cursor = tail;
        }
    }
    None
}

struct ServerKeys(NonNull<ffi::SSL_ECH_KEYS>);

// The key list is exclusively built in ServerConfig::new and then shared read-only
// between contexts. BoringSSL manages context references atomically.
unsafe impl Send for ServerKeys {}
unsafe impl Sync for ServerKeys {}

impl Drop for ServerKeys {
    fn drop(&mut self) {
        unsafe { ffi::SSL_ECH_KEYS_free(self.0.as_ptr()) }
    }
}

#[derive(Clone)]
pub struct TcpAcceptor(SslContext);

impl TcpAcceptor {
    pub fn new(config: &ServerConfig, alpn: &[Vec<u8>]) -> Result<Self, String> {
        Self::with_versions(config, alpn, false)
    }

    pub(crate) fn with_versions(
        config: &ServerConfig, alpn: &[Vec<u8>], tls13_only: bool,
    ) -> Result<Self, String> {
        config.context(alpn, false, tls13_only).map(Self)
    }

    pub(crate) fn with_versions_and_alpn_by_sni(
        config: &ServerConfig,
        alpn: &[Vec<u8>],
        alpn_by_sni: &[(String, Vec<Vec<u8>>)],
        tls13_only: bool,
    ) -> Result<Self, String> {
        config
            .context_with_alpn_by_sni(alpn, alpn_by_sni, false, tls13_only)
            .map(Self)
    }

    pub(crate) async fn accept_stream(
        &self,
        stream: outbound::BoxStream,
    ) -> io::Result<tokio_btls::SslStream<outbound::BoxStream>> {
        let ssl = Ssl::new(&self.0).map_err(io::Error::other)?;
        let mut stream = tokio_btls::SslStream::new(ssl, stream).map_err(io::Error::other)?;
        Pin::new(&mut stream)
            .accept()
            .await
            .map_err(io::Error::other)?;
        Ok(stream)
    }

    pub async fn accept(
        &self,
        stream: outbound::BoxStream,
        exporter: Option<&str>,
    ) -> io::Result<crate::TlsConnection> {
        let stream = self.accept_stream(stream).await?;
        let ssl = stream.ssl();
        let alpn = ssl.selected_alpn_protocol().map(<[u8]>::to_vec);
        let server_name = ssl.servername(NameType::HOST_NAME).map(str::to_owned);
        let ech_accepted = ssl.ech_accepted();
        let binding = exporter
            .filter(|_| ssl.version2() == Some(SslVersion::TLS1_3))
            .map(|label| {
                let mut output = [0; 32];
                crate::boringssl::export_keying_material(ssl, &mut output, label.as_bytes(), None)?;
                Ok::<_, io::Error>(output)
            })
            .transpose()?;
        Ok(crate::TlsConnection {
            stream: Box::new(stream),
            alpn,
            server_name,
            ech_accepted,
            binding,
        })
    }
}

#[cfg(feature = "internal-test-roots")]
mod test_support {
    use super::*;

    /// Generates a single BoringSSL-encoded ECHConfig (without the ECHConfigList length prefix) for integration tests.
    pub fn marshal_test_config(
        id: u8,
        secret: &[u8; 32],
        public_name: &str,
        max_name_len: usize,
    ) -> Vec<u8> {
        ffi::init();
        let hpke = HpkeKey::dhkem_p256_sha256(secret).expect("valid X25519 key");
        let mut data = std::ptr::null_mut();
        let mut len = 0;
        let name = std::ffi::CString::new(public_name).expect("valid public name");
        unsafe {
            assert_eq!(
                ffi::SSL_marshal_ech_config(
                    &mut data,
                    &mut len,
                    id,
                    hpke.as_ptr(),
                    name.as_ptr(),
                    max_name_len,
                ),
                1
            );
            let config = std::slice::from_raw_parts(data, len).to_vec();
            ffi::OPENSSL_free(data.cast());
            config
        }
    }

    /// Encodes a single ECHConfig as a Base64 `ECHConfigList`.
    pub fn encode_test_config_list(config: &[u8]) -> String {
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(config);
        STANDARD.encode(list)
    }
}

#[cfg(feature = "internal-test-roots")]
pub use crate::boringssl::register_test_root_der;
#[cfg(feature = "internal-test-roots")]
pub use test_support::{encode_test_config_list, marshal_test_config};
