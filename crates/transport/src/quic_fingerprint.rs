//! BoringSSL TLS over QUIC. Quinn owns packet I/O and loss recovery.
mod keys;

use self::keys::Secret;
use crate::FingerprintProfile;
#[cfg(feature = "ech")]
use crate::ech;
use crate::fingerprint::{Connector, prepare_ssl};
use btls::{
    error::ErrorStack,
    ex_data::Index,
    ssl::{
        NameType, Ssl, SslConnector, SslRef, SslSession, SslSessionCacheMode, SslVersion,
    },
};
#[cfg(feature = "ech")]
use btls::ssl::SslContext;
use btls_sys as ffi;
use foreign_types::{ForeignType, ForeignTypeRef};
use quinn_proto::{
    ConnectError, ConnectionId, Side, TransportError, TransportErrorCode,
    crypto::{self, ExportKeyingMaterialError, KeyPair, Keys, PacketKey, UnsupportedVersion},
    transport_parameters::TransportParameters,
};
use std::{
    any::Any,
    collections::VecDeque,
    ptr, slice,
    sync::{Arc, Mutex, OnceLock},
};
use tokio_rustls::rustls::{self, pki_types::CertificateDer, quic::Version};

type Level = ffi::ssl_encryption_level_t;
const INITIAL: Level = Level::ssl_encryption_initial;
const EARLY_DATA: Level = Level::ssl_encryption_early_data;
const HANDSHAKE: Level = Level::ssl_encryption_handshake;
const APPLICATION: Level = Level::ssl_encryption_application;

static STATE_INDEX: OnceLock<Result<Index<Ssl, State>, ErrorStack>> = OnceLock::new();

#[derive(Clone)]
pub struct ClientConfig {
    connector: SslConnector,
    skip_cert_verify: bool,
    verify_name: Option<String>,
    tickets: Option<Arc<Mutex<VecDeque<Ticket>>>>,
    index: Index<Ssl, State>,
    profile: Option<FingerprintProfile>,
    #[cfg(feature = "ech")]
    ech: Option<ech::Attempt>,
}

struct Ticket {
    key: (String, u32),
    session: SslSession,
    params: TransportParameters,
}

/// Negotiated TLS application protocol for this backend.
pub struct HandshakeData {
    pub protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
    pub ech_accepted: bool,
}

impl ClientConfig {
    #[cfg(feature = "tls-fingerprint")]
    pub fn new(alpn: &[Vec<u8>], skip_cert_verify: bool) -> Result<Self, String> {
        Self::with_early_data(alpn, skip_cert_verify, false)
    }

    #[cfg(feature = "ech")]
    pub fn for_ech(
        alpn: &[Vec<u8>],
        fingerprint: Option<&str>,
        verify_name: Option<&str>,
    ) -> Result<Self, String> {
        #[cfg(feature = "tls-fingerprint")]
        let profile = fingerprint
            .map(str::parse)
            .transpose()
            .map_err(|_| "invalid TLS fingerprint")?;
        #[cfg(not(feature = "tls-fingerprint"))]
        let profile = {
            let _ = fingerprint;
            None
        };
        Self::build(alpn, false, false, profile, verify_name)
    }

    #[cfg(feature = "ech")]
    pub fn with_ech_attempt(mut self, ech: ech::Attempt) -> Self {
        self.ech = Some(ech);
        self
    }

    #[cfg(feature = "tls-fingerprint")]
    pub fn with_early_data(
        alpn: &[Vec<u8>],
        skip_cert_verify: bool,
        enable_early_data: bool,
    ) -> Result<Self, String> {
        Self::build(alpn, skip_cert_verify, enable_early_data, None, None)
    }

    #[cfg(all(test, feature = "tls-fingerprint"))]
    pub(crate) fn with_profile(
        alpn: &[Vec<u8>],
        skip_cert_verify: bool,
        enable_early_data: bool,
        profile: FingerprintProfile,
    ) -> Result<Self, String> {
        Self::with_profile_and_verify_name(alpn, skip_cert_verify, enable_early_data, profile, None)
    }

    #[cfg(feature = "tls-fingerprint")]
    pub(crate) fn with_profile_and_verify_name(
        alpn: &[Vec<u8>],
        skip_cert_verify: bool,
        enable_early_data: bool,
        profile: FingerprintProfile,
        verify_name: Option<&str>,
    ) -> Result<Self, String> {
        if enable_early_data && !profile.supports_early_data() {
            return Err("selected TLS fingerprint does not support QUIC 0-RTT".into());
        }
        Self::build(alpn, skip_cert_verify, enable_early_data, Some(profile), verify_name)
    }

    fn build(
        alpn: &[Vec<u8>],
        skip_cert_verify: bool,
        enable_early_data: bool,
        profile: Option<FingerprintProfile>,
        verify_name: Option<&str>,
    ) -> Result<Self, String> {
        if let Some(name) = verify_name {
            tls::server_name(name)?;
        }
        let mut connector =
            Connector::settings(profile, alpn, skip_cert_verify, SslVersion::TLS1_3, true)
                .map_err(|error| error.to_string())?;
        let index = state_index()?;
        let tickets = enable_early_data.then(|| {
            let tickets = Arc::new(Mutex::new(VecDeque::new()));
            let cache = tickets.clone();
            connector.set_session_cache_mode(
                SslSessionCacheMode::CLIENT | SslSessionCacheMode::NO_INTERNAL_STORE,
            );
            connector.set_new_session_callback(move |ssl, session| {
                let Some(key) = ssl
                    .ex_data(index)
                    .and_then(|state| state.ticket_key.clone())
                else {
                    return;
                };
                let Ok(Some(params)) = peer_params(ssl, Side::Client) else {
                    return;
                };
                let mut cache = cache.lock().unwrap();
                if cache.len() >= 32 {
                    cache.pop_front();
                }
                cache.push_back(Ticket {
                    key,
                    session,
                    params,
                });
            });
            tickets
        });
        Ok(Self {
            connector: connector.build(),
            skip_cert_verify,
            verify_name: verify_name.map(|name| tls::normalize_server_name(name).to_owned()),
            tickets,
            index,
            profile,
            #[cfg(feature = "ech")]
            ech: None,
        })
    }
}

impl crypto::ClientConfig for ClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let tls_version = tls_version(version).map_err(|_| ConnectError::UnsupportedVersion)?;
        tls::server_name(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;
        #[cfg_attr(not(feature = "ech"), allow(unused_mut))]
        let mut ssl = prepare_ssl(
            &self.connector,
            self.profile,
            server_name,
            self.verify_name.as_deref(),
            self.skip_cert_verify,
            false,
        )
        .map_err(|error| ConnectError::CryptoConfig(error.to_string()))?;
        #[cfg(feature = "ech")]
        if let Some(ech) = &self.ech {
            if self.skip_cert_verify || self.tickets.is_some() {
                return Err(ConnectError::CryptoConfig(
                    "ECH requires certificate verification and 0-RTT disabled".into(),
                ));
            }
            ech.apply(&mut ssl, server_name)
                .map_err(ConnectError::CryptoConfig)?;
        }
        let key = (server_name.to_owned(), version);
        let ticket = self.tickets.as_ref().and_then(|tickets| {
            let mut cache = tickets.lock().unwrap();
            let index = cache.iter().rposition(|ticket| ticket.key == key)?;
            cache.remove(index)
        });
        let mut session = Session::new(ssl, self.index, tls_version, Side::Client, params)
            .map_err(|error| ConnectError::CryptoConfig(error.to_string()))?;
        #[cfg(feature = "ech")]
        {
            session.ech = self.ech.clone();
        }
        if self.tickets.is_some() {
            session.ssl.ex_data_mut(self.index).unwrap().ticket_key = Some(key);
        }
        if let Some(ticket) = ticket {
            unsafe {
                // This ticket was issued for the same server, QUIC version,
                // verification policy and SSL context.
                session
                    .ssl
                    .set_session(&ticket.session)
                    .map_err(|error| ConnectError::CryptoConfig(error.to_string()))?;
                ffi::SSL_set_early_data_enabled(session.ssl.as_ptr(), 1);
            }
            session.early_params = Some(ticket.params);
        }
        session
            .advance()
            .map_err(|error| ConnectError::CryptoConfig(error.to_string()))?;
        Ok(Box::new(session))
    }
}

fn state_index() -> Result<Index<Ssl, State>, String> {
    STATE_INDEX
        .get_or_init(Ssl::new_ex_index)
        .as_ref()
        .copied()
        .map_err(ToString::to_string)
}

fn tls_version(version: u32) -> Result<Version, UnsupportedVersion> {
    match version {
        1 => Ok(Version::V1),
        quinn_proto::QUIC_V2 => Ok(Version::V2),
        _ => Err(UnsupportedVersion),
    }
}

#[cfg(feature = "ech")]
pub struct ServerConfig {
    context: SslContext,
    index: Index<Ssl, State>,
}

#[cfg(feature = "ech")]
impl ServerConfig {
    pub fn with_ech(ech: &ech::ServerConfig, alpn: &[Vec<u8>]) -> Result<Self, String> {
        let context = ech.context(alpn, true, true)?;
        Ok(Self {
            context,
            index: state_index()?,
        })
    }
}

#[cfg(feature = "ech")]
impl crypto::ServerConfig for ServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        Ok(initial_keys(tls_version(version)?, dst_cid, Side::Server))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        crypto::rustls::retry_tag(tls_version(version).unwrap(), orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let ssl = Ssl::new(&self.context).expect("allocate BoringSSL QUIC session");
        Box::new(
            Session::new(
                ssl,
                self.index,
                tls_version(version).unwrap(),
                Side::Server,
                params,
            )
            .expect("install BoringSSL QUIC transport parameters"),
        )
    }
}

#[derive(Default)]
struct PendingKeys {
    local: Option<Secret>,
    remote: Option<Secret>,
}

impl PendingKeys {
    fn take(&mut self) -> Option<KeyPair<Secret>> {
        if self.local.is_none() || self.remote.is_none() {
            return None;
        }
        Some(KeyPair {
            local: self.local.take()?,
            remote: self.remote.take()?,
        })
    }
}

struct State {
    version: Version,
    ticket_key: Option<(String, u32)>,
    initial: Vec<u8>,
    handshake: Vec<u8>,
    application: Vec<u8>,
    handshake_keys: PendingKeys,
    application_keys: PendingKeys,
    early_secret: Option<Secret>,
    alert: Option<u8>,
}

struct Session {
    ssl: Ssl,
    index: Index<Ssl, State>,
    version: Version,
    side: Side,
    #[cfg(feature = "ech")]
    ech: Option<ech::Attempt>,
    early_params: Option<TransportParameters>,
    write_level: Level,
    got_handshake_data: bool,
    application_secrets: Option<KeyPair<Secret>>,
}

impl Session {
    fn new(
        mut ssl: Ssl,
        index: Index<Ssl, State>,
        version: Version,
        side: Side,
        params: &TransportParameters,
    ) -> Result<Self, ErrorStack> {
        ssl.set_ex_data(
            index,
            State {
                version,
                ticket_key: None,
                initial: Vec::new(),
                handshake: Vec::new(),
                application: Vec::new(),
                handshake_keys: PendingKeys::default(),
                application_keys: PendingKeys::default(),
                early_secret: None,
                alert: None,
            },
        );
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let raw = ssl.as_ptr();
        // The method table is static. BoringSSL copies the transport parameters.
        unsafe {
            if ffi::SSL_set_quic_method(raw, &METHOD) != 1
                || ffi::SSL_set_quic_transport_params(raw, encoded.as_ptr(), encoded.len()) != 1
            {
                return Err(ErrorStack::get());
            }
            match side {
                Side::Client => ffi::SSL_set_connect_state(raw),
                Side::Server => ffi::SSL_set_accept_state(raw),
            }
        }
        Ok(Self {
            ssl,
            index,
            version,
            side,
            #[cfg(feature = "ech")]
            ech: None,
            early_params: None,
            write_level: INITIAL,
            got_handshake_data: false,
            application_secrets: None,
        })
    }

    fn error(&self) -> TransportError {
        let error = ErrorStack::get();
        #[cfg(feature = "ech")]
        if let Some(ech) = &self.ech {
            ech.rejected(&self.ssl, &error);
        }
        let alert = self.ssl.ex_data(self.index).and_then(|state| state.alert);
        TransportError {
            code: alert.map_or(
                TransportErrorCode::PROTOCOL_VIOLATION,
                TransportErrorCode::crypto,
            ),
            frame: None,
            reason: error.to_string(),
        }
    }

    fn advance(&mut self) -> Result<(), TransportError> {
        let raw = self.ssl.as_ptr();
        // SSL callbacks are synchronous and access only the state owned by this SSL.
        loop {
            let status = unsafe { ffi::SSL_do_handshake(raw) };
            if status == 1 {
                #[cfg(feature = "ech")]
                if self.ech.is_some() && !self.ssl.ech_accepted() {
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(ffi::SSL_AD_ECH_REQUIRED as u8),
                        frame: None,
                        reason: "server did not accept ECH".into(),
                    });
                }
                return Ok(());
            }
            match unsafe { ffi::SSL_get_error(raw, status) } {
                ffi::SSL_ERROR_WANT_READ => return Ok(()),
                ffi::SSL_ERROR_EARLY_DATA_REJECTED => {
                    // BoringSSL permits this only immediately after this error.
                    unsafe { ffi::SSL_reset_early_data_reject(raw) };
                }
                _ => return Err(self.error()),
            }
        }
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, id: &ConnectionId, side: Side) -> Keys {
        initial_keys(self.version, id, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.got_handshake_data.then(|| {
            Box::new(HandshakeData {
                protocol: self.ssl.selected_alpn_protocol().map(<[u8]>::to_vec),
                server_name: self.ssl.servername(NameType::HOST_NAME).map(str::to_owned),
                ech_accepted: self.ssl.ech_accepted(),
            }) as Box<dyn Any>
        })
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let certificates = self
            .ssl
            .peer_cert_chain()?
            .iter()
            .map(|certificate| certificate.to_der().map(CertificateDer::from))
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        Some(Box::new(certificates))
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn PacketKey>)> {
        self.early_params?;
        let secret = self.ssl.ex_data(self.index)?.early_secret.as_ref()?;
        Some((secret.header(), secret.packet()))
    }
    fn early_data_accepted(&self) -> Option<bool> {
        Some(unsafe { ffi::SSL_early_data_accepted(self.ssl.as_ptr()) != 0 })
    }

    fn is_handshaking(&self) -> bool {
        // The SSL object outlives this call.
        unsafe { ffi::SSL_is_init_finished(self.ssl.as_ptr()) == 0 }
    }

    fn read_handshake(&mut self, buffer: &[u8]) -> Result<bool, TransportError> {
        let raw = self.ssl.as_ptr();
        // For a client, Quinn advances the receive packet space when it takes
        // the next keys in write_handshake. Preserve that level even if an
        // earlier CRYPTO frame made BoringSSL expect the next one already.
        // BoringSSL copies the input and checks it against its read level.
        unsafe {
            if ffi::SSL_provide_quic_data(raw, self.write_level, buffer.as_ptr(), buffer.len()) != 1
            {
                return Err(self.error());
            }
            if !self.is_handshaking() {
                return if ffi::SSL_process_quic_post_handshake(raw) == 1 {
                    Ok(false)
                } else {
                    Err(self.error())
                };
            }
        }
        self.advance()?;
        if !self.got_handshake_data
            && (self.ssl.selected_alpn_protocol().is_some() || !self.is_handshaking())
        {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let params = peer_params(&self.ssl, self.side)?;
        Ok(params.or_else(|| {
            if self.is_handshaking() {
                self.early_params
            } else {
                None
            }
        }))
    }

    fn write_handshake(&mut self, output: &mut Vec<u8>) -> Option<Keys> {
        let state = self.ssl.ex_data_mut(self.index)?;
        let secrets = match self.write_level {
            INITIAL => {
                output.append(&mut state.initial);
                let secrets = state.handshake_keys.take()?;
                self.write_level = HANDSHAKE;
                secrets
            }
            HANDSHAKE => {
                output.append(&mut state.handshake);
                let secrets = state.application_keys.take()?;
                self.write_level = APPLICATION;
                secrets
            }
            APPLICATION => {
                output.append(&mut state.application);
                return None;
            }
            _ => return None,
        };
        let keys = Keys {
            header: KeyPair {
                local: secrets.local.header(),
                remote: secrets.remote.header(),
            },
            packet: KeyPair {
                local: secrets.local.packet(),
                remote: secrets.remote.packet(),
            },
        };
        if self.write_level == APPLICATION {
            self.application_secrets = Some(secrets);
        }
        Some(keys)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let secrets = self.application_secrets.as_mut()?;
        Some(KeyPair {
            local: secrets.local.next_packet(),
            remote: secrets.remote.next_packet(),
        })
    }

    fn is_valid_retry(&self, id: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        crypto::rustls::is_valid_retry(self.version, id, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        // The buffers remain valid for the duration of the call, and BoringSSL
        // writes at most output.len() bytes.
        let status = unsafe {
            ffi::SSL_export_keying_material(
                self.ssl.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
                label.as_ptr().cast(),
                label.len(),
                context.as_ptr(),
                context.len(),
                1,
            )
        };
        if status != 1 {
            return Err(ExportKeyingMaterialError);
        }
        Ok(())
    }
}

fn initial_keys(version: Version, id: &ConnectionId, side: Side) -> Keys {
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .quic_suite()
        .unwrap();
    let keys = suite.keys(id, side.into(), version);
    Keys {
        header: KeyPair {
            local: Box::new(keys.local.header),
            remote: Box::new(keys.remote.header),
        },
        packet: KeyPair {
            local: Box::new(keys.local.packet),
            remote: Box::new(keys.remote.packet),
        },
    }
}

fn peer_params(ssl: &SslRef, side: Side) -> Result<Option<TransportParameters>, TransportError> {
    let mut data = ptr::null();
    let mut length = 0;
    // BoringSSL owns the bytes, which are consumed before this call returns.
    unsafe { ffi::SSL_get_peer_quic_transport_params(ssl.as_ptr(), &mut data, &mut length) };
    if data.is_null() {
        return Ok(None);
    }
    let mut encoded = unsafe { slice::from_raw_parts(data, length) };
    TransportParameters::read(side, &mut encoded)
        .map(Some)
        .map_err(Into::into)
}

static METHOD: ffi::SSL_QUIC_METHOD = ffi::SSL_QUIC_METHOD {
    set_read_secret: Some(set_read_secret),
    set_write_secret: Some(set_write_secret),
    add_handshake_data: Some(add_handshake_data),
    flush_flight: Some(flush_flight),
    send_alert: Some(send_alert),
};

/// Called only by BoringSSL while it has exclusive access to this SSL session.
unsafe fn with_state(raw: *mut ffi::SSL, callback: impl FnOnce(&mut State) -> bool) -> i32 {
    let Some(Ok(index)) = STATE_INDEX.get() else {
        return 0;
    };
    let state = unsafe {
        ffi::SSL_get_ex_data(raw, index.as_raw())
            .cast::<State>()
            .as_mut()
    };
    i32::from(state.is_some_and(callback))
}

unsafe extern "C" fn set_read_secret(
    raw: *mut ffi::SSL,
    level: Level,
    cipher: *const ffi::SSL_CIPHER,
    secret: *const u8,
    length: usize,
) -> i32 {
    unsafe { set_secret(raw, level, cipher, secret, length, false) }
}

unsafe extern "C" fn set_write_secret(
    raw: *mut ffi::SSL,
    level: Level,
    cipher: *const ffi::SSL_CIPHER,
    secret: *const u8,
    length: usize,
) -> i32 {
    unsafe { set_secret(raw, level, cipher, secret, length, true) }
}

unsafe fn set_secret(
    raw: *mut ffi::SSL,
    level: Level,
    cipher: *const ffi::SSL_CIPHER,
    secret: *const u8,
    length: usize,
    local: bool,
) -> i32 {
    // BoringSSL supplies a valid cipher and secret for the duration of the callback.
    unsafe {
        with_state(raw, |state| {
            let cipher = ffi::SSL_CIPHER_get_protocol_id(cipher);
            let Some(secret) =
                Secret::new(state.version, cipher, slice::from_raw_parts(secret, length))
            else {
                return false;
            };
            if level == EARLY_DATA && local {
                state.early_secret = Some(secret);
                return true;
            }
            let keys = match level {
                HANDSHAKE => &mut state.handshake_keys,
                APPLICATION => &mut state.application_keys,
                _ => return false,
            };
            let destination = if local {
                &mut keys.local
            } else {
                &mut keys.remote
            };
            *destination = Some(secret);
            true
        })
    }
}

unsafe extern "C" fn add_handshake_data(
    raw: *mut ffi::SSL,
    level: Level,
    data: *const u8,
    length: usize,
) -> i32 {
    unsafe {
        with_state(raw, |state| {
            let output = match level {
                INITIAL => &mut state.initial,
                HANDSHAKE => &mut state.handshake,
                APPLICATION => &mut state.application,
                _ => return false,
            };
            output.extend_from_slice(slice::from_raw_parts(data, length));
            true
        })
    }
}

unsafe extern "C" fn flush_flight(_: *mut ffi::SSL) -> i32 {
    1
}

unsafe extern "C" fn send_alert(raw: *mut ffi::SSL, _: Level, alert: u8) -> i32 {
    unsafe {
        with_state(raw, |state| {
            state.alert = Some(alert);
            true
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "tls-fingerprint")]
    use crate::fingerprint_profile::{ChromiumProfile, FirefoxProfile, SafariProfile, VERSIONED_PROFILES};
    use quinn_proto::crypto::ClientConfig as _;

    #[cfg(feature = "ech")]
    #[tokio::test]
    async fn quinn_ech_server_retry_and_exporter() {
        use crate::ech::tests::{EXPORTER, Fixture, INNER, assert_default_outer_hello};

        let mut fixture = Fixture::new();
        fixture.server.set_ingress_policy(vec![(INNER.into(), true)], None);
        let server = ServerConfig::with_ech(&fixture.server, &[b"h3".to_vec()]).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(server)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut tls = ClientConfig::for_ech(&[b"h3".to_vec()], None, None).unwrap();
        let mut connector = Connector::settings(
            tls.profile,
            &[b"h3".to_vec()],
            false,
            SslVersion::TLS1_3,
            true,
        )
        .unwrap();
        let mut store = btls::x509::store::X509StoreBuilder::new().unwrap();
        store.add_cert(fixture.root.clone()).unwrap();
        connector.set_cert_store(store.build());
        tls.connector = connector.build();

        for version in [1, quinn::QUIC_V2] {
            let attempt = fixture.stale_client.attempt(Some(server.local_addr().unwrap()));
            let crypto = Arc::new(tls.clone().with_ech_attempt(attempt.clone()));
            let params =
                TransportParameters::read(Side::Server, &mut &[0x04, 0x02, 0x41, 0x00][..])
                    .unwrap();
            let mut session = crypto
                .clone()
                .start_session(version, INNER, &params)
                .unwrap();
            let mut hello = Vec::new();
            session.write_handshake(&mut hello);
            assert_default_outer_hello(&hello);

            let connect = |crypto| {
                let mut config = quinn::ClientConfig::new(crypto);
                config.version(version);
                client
                    .connect_with(config, server.local_addr().unwrap(), INNER)
                    .unwrap()
            };
            let accept = || async {
                let incoming = server.accept().await.unwrap();
                assert!(!incoming.remote_address_validated());
                incoming.retry().unwrap();
                let incoming = server.accept().await.unwrap();
                assert!(incoming.remote_address_validated());
                incoming.await
            };
            let (failure, server_result) =
                tokio::time::timeout(std::time::Duration::from_secs(3), async {
                    tokio::join!(connect(crypto), accept())
                })
                .await
                .unwrap();
            let error = failure.err().expect("expired ECH configuration must fail");
            let retry = attempt.retry().unwrap_or_else(|| {
                panic!(
                    "verified QUIC ECH retry configuration: {error}; server: {:?}",
                    server_result.err()
                )
            });
            let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                tokio::join!(
                    connect(Arc::new(tls.clone().with_ech_attempt(retry))),
                    accept()
                )
            })
            .await
            .unwrap();
            let client = client.unwrap();
            let server = server.unwrap();
            let mut bindings = Vec::new();
            for connection in [client, server] {
                let data = connection
                    .handshake_data()
                    .unwrap()
                    .downcast::<HandshakeData>()
                    .unwrap();
                assert!(data.ech_accepted);
                assert_eq!(data.server_name.as_deref(), Some(INNER));
                assert_eq!(data.protocol.as_deref(), Some(b"h3".as_slice()));
                let mut binding = [0; 32];
                connection
                    .export_keying_material(&mut binding, EXPORTER.as_bytes(), b"")
                    .unwrap();
                bindings.push(binding);
            }
            assert_eq!(bindings[0], bindings[1]);
        }
    }

    #[cfg(feature = "tls-fingerprint")]
    #[test]
    fn ja4_of_quic_client_hello_by_profile() {
        for (profile, expected) in [
            ("chrome", "q13d0312h3_55b375c5d22e_8315106c3588"),
            ("firefox", "q13d0313h3_55b375c5d22e_6beff6cbba42"),
            ("safari", "q13d0311h3_55b375c5d22e_f2a83c8e78ae"),
            ("okhttp", "q13d0309h3_55b375c5d22e_4ce4eef9a847"),
        ] {
            let config = Arc::new(
                ClientConfig::with_profile(
                    &[b"h3".to_vec()],
                    true,
                    false,
                    profile.parse().unwrap(),
                )
                .unwrap(),
            );
            let mut wire_params: &[u8] = &[0x04, 0x02, 0x41, 0x00];
            let params = TransportParameters::read(Side::Server, &mut wire_params).unwrap();
            for version in [1, quinn_proto::QUIC_V2] {
                let mut session = config
                    .clone()
                    .start_session(version, "localhost", &params)
                    .unwrap_or_else(|error| panic!("{profile}: {error}"));
                let mut hello = Vec::new();
                assert!(session.write_handshake(&mut hello).is_none());
                assert_eq!(
                    inspect::ja4::quic(&hello).as_deref(),
                    Some(expected),
                    "{profile} over QUIC {version:x}"
                );
            }
        }
    }

    #[cfg(feature = "tls-fingerprint")]
    #[test]
    fn versioned_profiles_emit_quic_client_hellos() {
        use ChromiumProfile::*;
        use FirefoxProfile::*;
        use SafariProfile::*;

        let mut wire_params: &[u8] = &[0x04, 0x02, 0x41, 0x00];
        let params = TransportParameters::read(Side::Server, &mut wire_params).unwrap();
        for &(profile, names) in VERSIONED_PROFILES {
            let expected = match profile {
                FingerprintProfile::Chromium(V100 | V106) => "q13d0311h3_55b375c5d22e_90c5d9571b0c",
                FingerprintProfile::Chromium(_) => "q13d0312h3_55b375c5d22e_8315106c3588",
                FingerprintProfile::Firefox(Ff109) => "q13d0310h3_55b375c5d22e_c84a8aa2cb28",
                FingerprintProfile::Firefox(Ff128) => "q13d0310h3_55b375c5d22e_2ec0e592fd0a",
                FingerprintProfile::Firefox(Ff133 | Android135) => {
                    "q13d0312h3_55b375c5d22e_01afb187b7d1"
                }
                FingerprintProfile::Firefox(Private135) => "q13d0312h3_55b375c5d22e_e8fd7f189018",
                FingerprintProfile::Firefox(Ff135 | Ff150 | LegacyFirefox) => {
                    "q13d0313h3_55b375c5d22e_6beff6cbba42"
                }
                FingerprintProfile::Safari(Safari15 | Safari16) => {
                    "q13d0311h3_55b375c5d22e_0e9637bee5d3"
                }
                FingerprintProfile::Safari(Safari18 | Safari26 | LegacySafari) => {
                    "q13d0311h3_55b375c5d22e_f2a83c8e78ae"
                }
                FingerprintProfile::OkHttp(_) => "q13d0309h3_55b375c5d22e_4ce4eef9a847",
            };
            let config = Arc::new(
                ClientConfig::with_profile(&[b"h3".to_vec()], true, false, profile)
                    .unwrap_or_else(|error| panic!("{}: {error}", names[0])),
            );
            for version in [1, quinn_proto::QUIC_V2] {
                let mut session = config
                    .clone()
                    .start_session(version, "localhost", &params)
                    .unwrap_or_else(|error| panic!("{}: {error}", names[0]));
                let mut hello = Vec::new();
                assert!(session.write_handshake(&mut hello).is_none());
                assert_eq!(
                    inspect::ja4::quic(&hello).as_deref(),
                    Some(expected),
                    "{} over QUIC {version:x}",
                    names[0]
                );
            }
        }
    }

    #[cfg(feature = "tls-fingerprint")]
    #[test]
    fn rejects_early_data_for_profiles_without_psk_dhe() {
        for name in ["firefox_128", "firefox_private_135", "firefox_private_136"] {
            let profile = name.parse().unwrap();
            assert!(matches!(
                ClientConfig::with_profile(&[b"h3".to_vec()], true, true, profile),
                Err(error) if error.contains("QUIC 0-RTT")
            ));
        }
    }

    #[cfg(feature = "tls-fingerprint")]
    #[test]
    fn quic_client_hello_keeps_p256_only_for_explicit_chrome() {
        let alpn = [b"h3".to_vec()];
        check_hello(ClientConfig::new(&alpn, true).unwrap(), &[0x11, 0xec, 0, 29, 0, 24]);
        let chrome = ClientConfig::with_profile(&alpn, true, false, "chrome".parse().unwrap()).unwrap();
        check_hello(chrome, &[0x11, 0xec, 0, 29, 0, 23, 0, 24]);
    }

    #[cfg(feature = "tls-fingerprint")]
    fn check_hello(config: ClientConfig, expected_groups: &[u8]) {
        let config = Arc::new(config);
        let mut wire_params: &[u8] = &[0x04, 0x02, 0x41, 0x00]; // initial_max_data = 256
        let params = TransportParameters::read(Side::Server, &mut wire_params).unwrap();
        let mut session = config.start_session(1, "localhost", &params).unwrap();
        let mut hello = Vec::new();
        assert!(session.write_handshake(&mut hello).is_none());
        assert_eq!(hello[0], 1);
        let mut data = &hello[39 + usize::from(hello[38])..];
        let ciphers = vector(&mut data);
        assert!(is_grease(&ciphers[..2]));
        assert_eq!(&ciphers[2..], &[0x13, 1, 0x13, 2, 0x13, 3]);
        data = &data[1 + usize::from(data[0])..]; // Legacy compression.
        let mut extensions = vector(&mut data);
        let mut quic = false;
        let mut groups = false;
        let mut h3 = false;
        while !extensions.is_empty() {
            let id = u16::from_be_bytes(extensions[..2].try_into().unwrap());
            extensions = &extensions[2..];
            let mut value = vector(&mut extensions);
            match id {
                57 => {
                    assert_eq!(
                        TransportParameters::read(Side::Server, &mut value).unwrap(),
                        params
                    );
                    quic = true;
                }
                10 => {
                    assert!(is_grease(&value[2..4]));
                    assert_eq!(&value[4..], expected_groups);
                    groups = true;
                }
                16 => {
                    assert_eq!(value, &[0, 3, 2, b'h', b'3']);
                    h3 = true;
                }
                _ => {}
            }
        }
        assert!(quic && groups && h3);
    }

    #[cfg(feature = "tls-fingerprint")]
    fn vector<'a>(data: &mut &'a [u8]) -> &'a [u8] {
        let length = u16::from_be_bytes(data[..2].try_into().unwrap()) as usize;
        let (value, rest) = data[2..].split_at(length);
        *data = rest;
        value
    }

    #[cfg(feature = "tls-fingerprint")]
    fn is_grease(bytes: &[u8]) -> bool {
        bytes[0] == bytes[1] && bytes[0] & 0x0f == 0x0a
    }
}
