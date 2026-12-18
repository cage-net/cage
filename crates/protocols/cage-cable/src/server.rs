//! Cage Cable server: listens on the same port for TCP (H2, WSS, and HTTP/1.1 fallback) and UDP (native HTTP/3 + H3 fallback).
//!
//! Immediately enters standard `h2` / `::h3::server::Connection` after handshake and sends SETTINGS proactively,
//! with zero pre-auth raw-stream buffering and zero proprietary error codes; auth failures fall back with credential isolation.

use crate::FlowChannels;
use crate::auth::{
    self, CdnReplayArbiter, ClaimOutcome, MemoryReplayArbiter, Mode, UserKeyEntry, UserKeys,
    VerifiedAuth,
};
use crate::crypto::{self, Direction, NONCE_LEN, RecordOpener, RecordSealer};
use crate::datagram::{self, UDP_MAX_SOJOURN, next_command};
use crate::fallback;
use crate::grpc::{
    BatchReceiver, DatagramRoute, DirectRawReader, H2Receiver, H2Sender, H3ServerReceiver,
    H3ServerSender, ReadData, RecvItem, ServerBatchSender,
};
use crate::proto::{
    Event, FlowMode, OpenPolicy, OpenRequest, PreparedData, StatusCode as CableStatus,
};
use crate::state::{Phase, Role, SharedStreamState, StreamState};
use crate::timing::StreamTimer;
use bytes::{Buf, Bytes};
use cage_proto::auth_header::AuthDecision;
use cage_proto::flow::ResolvedFamily;
use http::{HeaderValue, Method, Response, StatusCode, Version};
use inbound::{
    Accepted, Completion, DatagramAcceptor, DatagramContext, DatagramIngress, Kind, Outcome,
    Request, Responder,
};
use outbound::{BoxStream, Datagrams, Io, Target};
use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

mod admission;
#[cfg(test)]
mod tests;
pub(crate) use admission::FallbackGuard;
use admission::{Carrier, Permit, Stage};
pub use admission::{ConnectionAdmission, ConnectionStats, DEFAULT_MAX_CONNECTIONS, FallbackStats};

/// TLS 1.3 exporter label required for Cage Cable Direct authentication.
pub const EXPORTER_LABEL: &[u8] = crypto::EXPORTER_LABEL;

#[derive(Clone, Debug)]
pub struct User {
    pub uuid: [u8; 16],
    pub psk: [u8; crypto::PSK_LEN],
    pub previous_psk: Option<[u8; crypto::PSK_LEN]>,
}

const CARRIER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const ADMISSION_REPORT_INTERVAL: Duration = Duration::from_secs(30);

/// Allowed server access modes: enable `direct` or `cdn` individually, or both on the same port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerAccess {
    pub direct: bool,
    pub cdn: bool,
}

impl ServerAccess {
    pub const DIRECT: Self = Self {
        direct: true,
        cdn: false,
    };
    pub const CDN: Self = Self {
        direct: false,
        cdn: true,
    };
    pub const DIRECT_AND_CDN: Self = Self {
        direct: true,
        cdn: true,
    };
}

impl Default for ServerAccess {
    fn default() -> Self {
        Self::DIRECT
    }
}

impl From<Mode> for ServerAccess {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Direct => Self::DIRECT,
            Mode::Cdn => Self::CDN,
        }
    }
}

#[derive(Default)]
pub struct ServerFeedback {
    draining: std::sync::atomic::AtomicBool,
}
impl ServerFeedback {
    pub fn set_draining(&self) {
        self.draining
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub fn is_draining(&self) -> bool {
        self.draining.load(std::sync::atomic::Ordering::Acquire)
    }

    fn response_flags(&self, resolved_family: ResolvedFamily) -> u16 {
        let family = u16::from(resolved_family.to_bits());
        if self.is_draining() {
            family | crate::proto::RESP_DRAINING
        } else {
            family
        }
    }
}

#[derive(Clone)]
pub struct ServerConfig {
    pub service_id: String,
    pub access: ServerAccess,
    pub path: String,
    pub auth_header: String,
    pub proof_header: String,
    pub fallback: Option<String>,
    pub alt_svc: Option<String>,
    /// Permit AES-GCM for authenticated inner records.
    pub allow_inner_aes_gcm: bool,
    pub allow_udp_multi_target: bool,
    pub h2: config_model::CageCableH2Config,
    pub record_size_kib: u32,
    pub feedback: Arc<ServerFeedback>,
    /// Overall deadline for target resolution and dialing (covers both empty and full pre-dial queues without false 5s kills during Opening, §6.3).
    pub dial_timeout: Duration,
    /// Whether to allow negotiating unreliable HTTP/3 Datagrams (RFC 9297) for UDP over Direct H3 (default true).
    pub h3_datagram: bool,
    /// Downlink UDP queue expiration and sojourn-time telemetry (§6.2.1).
    pub udp_stats: Arc<crate::UdpQueueStats>,
    /// Whether to flush HTTP 200 response headers immediately after validating the first `OPEN` (default `false`; coalesced with the first downlink result batch to eliminate fixed-length pre-dial headers and target RTT side channels).
    pub eager_response_headers: bool,
    /// Multiple listen addresses may share a single connection admission budget; if omitted, a default budget is created for the single listener.
    pub admission: Option<Arc<ConnectionAdmission>>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            service_id: "localhost".into(),
            access: ServerAccess::DIRECT,
            path: crate::DEFAULT_PATH.into(),
            auth_header: crate::DEFAULT_AUTH_HEADER.into(),
            proof_header: crate::DEFAULT_PROOF_HEADER.into(),
            fallback: None,
            alt_svc: None,
            allow_inner_aes_gcm: true,
            allow_udp_multi_target: true,
            h2: Default::default(),
            record_size_kib: 64,
            feedback: Arc::default(),
            dial_timeout: crate::DEFAULT_DIAL_TIMEOUT,
            h3_datagram: true,
            udp_stats: Arc::new(crate::UdpQueueStats::default()),
            eager_response_headers: false,
            admission: None,
        }
    }
}

impl ServerConfig {
    /// Validate path and header names before route takeover. Mixed Direct + CDN access shares the same route.
    pub fn valid_route_headers(&self, carrier: crate::Carrier) -> bool {
        crate::valid_path(&self.path)
            && crate::valid_auth_header(&self.auth_header, carrier)
            && (!self.access.direct || crate::valid_proof_header(&self.proof_header))
    }

    pub fn validate(&self) -> io::Result<()> {
        self.validate_service_id()?;
        if !crate::valid_path(&self.path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Cage Cable HTTP path",
            ));
        }
        Ok(())
    }

    fn validate_service_id(&self) -> io::Result<()> {
        crate::validate_service_id(&self.service_id)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
    }

    fn admission(&self) -> &Arc<ConnectionAdmission> {
        self.admission.as_ref().expect("listener admission initialized")
    }
}

/// Process-wide replay arbiter table shared by `service_id`. Retains strong references so replays are still rejected even if all listeners are rebuilt.
pub fn shared_replay_arbiter(service_id: &str) -> Arc<dyn CdnReplayArbiter> {
    static SHARED: OnceLock<StdMutex<HashMap<String, Arc<MemoryReplayArbiter>>>> = OnceLock::new();
    SHARED
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .entry(service_id.to_owned())
        .or_default()
        .clone()
}

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// CDN hashes are service constants, with distinct domains for HTTP and WSS.
struct ServiceConfig {
    config: ServerConfig,
    cdn_http: Option<crypto::Key>,
    cdn_ws: Option<crypto::Key>,
}

impl ServiceConfig {
    fn new(config: ServerConfig) -> Self {
        let cdn = |ws| {
            if config.access.cdn {
                crypto::cdn_hash(&config.service_id, &config.path, ws).ok()
            } else {
                None
            }
        };
        Self {
            cdn_http: cdn(false),
            cdn_ws: cdn(true),
            config,
        }
    }

    fn direct(&self, exporter: Option<crypto::Key>, ws: bool) -> Option<DirectContext> {
        let exporter = exporter.filter(|_| self.access.direct)?;
        let hash = crypto::direct_hash(&self.service_id, &exporter, ws).ok()?;
        Some(DirectContext { exporter, hash })
    }
}

impl std::ops::Deref for ServiceConfig {
    type Target = ServerConfig;
    fn deref(&self) -> &ServerConfig {
        &self.config
    }
}

#[derive(Clone, Copy)]
struct DirectContext {
    exporter: crypto::Key,
    hash: crypto::Key,
}

/// One per shared TLS or QUIC connection. Only configured services can populate the cache.
pub struct DirectSession {
    exporter: crypto::Key,
    hashes: StdMutex<HashMap<String, crypto::Key>>,
}

impl DirectSession {
    pub fn new(exporter: crypto::Key) -> Self {
        Self {
            exporter,
            hashes: StdMutex::new(HashMap::new()),
        }
    }

    fn context(&self, config: &ServiceConfig) -> Option<DirectContext> {
        if !config.access.direct {
            return None;
        }
        let mut hashes = self.hashes.lock().unwrap();
        if let Some(&hash) = hashes.get(&config.service_id) {
            return Some(DirectContext {
                exporter: self.exporter,
                hash,
            });
        }
        let context = config.direct(Some(self.exporter), false)?;
        hashes.insert(config.service_id.clone(), context.hash);
        Some(context)
    }
}

pub struct Listener {
    tcp: TcpListener,
    endpoint: Option<quinn::Endpoint>,
    tls: Option<transport::server::TlsAcceptor>,
    config: Arc<ServerConfig>,
    users: Arc<inbound::users::UserSource<UserKeys>>,
    arbiter: Arc<dyn CdnReplayArbiter>,
}

/// Listener-less Cage Cable handler reused by `ingress` (supports connection-level as well as HTTP/1.1, HTTP/2, and HTTP/3 request-level handoff).
#[derive(Clone)]
pub struct Handler {
    config: Arc<ServiceConfig>,
    users: Arc<inbound::users::UserSource<UserKeys>>,
    arbiter: Arc<dyn CdnReplayArbiter>,
}

/// Outcome of attempting to serve a routed HTTP request on a shared `ingress` listener.
#[derive(Debug)]
pub enum IngressOutcome<R> {
    /// Stage 1 (`AuthDecision::Unrecognized`): request did not match a valid Cage Cable
    /// credential and is returned untouched so `ingress` can continue matching subsequent
    /// routes or forward to `ingress.fallback`.
    Unrecognized(R),
    /// Stage 2 (answered locally with unified `404 Not Found`) or Stage 3 (protocol takeover completed).
    Handled,
}

/// Owned by one shared HTTP/2 connection, including its idle intervals.
#[derive(Default)]
pub struct H2Routes(StdMutex<HashMap<usize, Permit>>);

impl H2Routes {
    fn admit(&self, admission: &Arc<ConnectionAdmission>, local: SocketAddr) -> bool {
        // Each retained permit owns its admission Arc, keeping this identity live.
        let mut routes = self.0.lock().unwrap();
        if let std::collections::hash_map::Entry::Vacant(slot) =
            routes.entry(Arc::as_ptr(admission) as usize)
        {
            let Some(mut permit) = admission.admit(Carrier::Tcp, local) else {
                return false;
            };
            permit.set_stage(Stage::Active);
            slot.insert(permit);
        }
        true
    }
}

/// Pre-authenticated HTTP/1.1 WebSocket Upgrade state produced by [`Handler::classify_http1_request`].
pub struct AuthenticatedWs {
    verified: VerifiedAuth,
    ws_key: String,
    protection: crate::ws::Protection,
    auth: inbound::users::Authentication,
}

/// Only a reserved upgrade can commit a 101 and the server proof.
pub struct AdmittedWs {
    authenticated: AuthenticatedWs,
    _permit: Permit,
}

impl AdmittedWs {
    /// Build the `101 Switching Protocols` response headers (including Direct `ServerProof` when applicable).
    pub fn response<B>(&self, empty_body: B) -> http::Response<B> {
        let accept = crate::ws::compute_accept_key(&self.authenticated.ws_key);
        let mut builder = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .version(Version::HTTP_11)
            .header(http::header::UPGRADE, "websocket")
            .header(http::header::CONNECTION, "Upgrade")
            .header("sec-websocket-accept", accept);
        if let Some(tag) = &self.authenticated.verified.server_proof {
            builder = builder.header(self.protection_header(), auth::proof_header(tag));
        }
        builder.body(empty_body).expect("valid 101 response")
    }

    fn protection_header(&self) -> &str {
        self.authenticated.protection
            .direct_header_name()
            .unwrap_or(auth::PROOF_HEADER)
    }
}

fn static_keys(users: Vec<User>) -> UserKeys {
    UserKeys::new(users.into_iter().map(|user| {
        let current = UserKeyEntry::from_psk(user.uuid, &user.psk);
        let previous = user
            .previous_psk
            .as_ref()
            .map(|psk| UserKeyEntry::from_psk(user.uuid, psk));
        (current, previous)
    }))
}

fn registry_keys(snapshot: &inbound::users::UserRegistrySnapshot) -> UserKeys {
    UserKeys::new(snapshot.by_uuid.values().filter_map(|user| {
        let current = crate::parse_psk(&user.password).ok()?;
        let previous = match user.previous_password.as_deref() {
            Some(psk) => Some(UserKeyEntry::from_psk(
                user.uuid,
                &crate::parse_psk(psk).ok()?,
            )),
            None => None,
        };
        Some((UserKeyEntry::from_psk(user.uuid, &current), previous))
    }))
}

impl Handler {
    pub fn try_new(users: Vec<User>, config: ServerConfig) -> io::Result<Self> {
        config.validate()?;
        Ok(Self::new(users, config))
    }

    pub fn new(users: Vec<User>, mut config: ServerConfig) -> Self {
        let user_entries = static_keys(users);
        config.admission.get_or_insert_with(|| {
            Arc::new(ConnectionAdmission::new(
                DEFAULT_MAX_CONNECTIONS,
                config.access.direct,
            ))
        });
        let arbiter = shared_replay_arbiter(&config.service_id);
        Self {
            config: Arc::new(ServiceConfig::new(config)),
            users: Arc::new(inbound::users::UserSource::new(user_entries)),
            arbiter,
        }
    }

    pub fn with_replay_arbiter(mut self, arbiter: Arc<dyn CdnReplayArbiter>) -> Self {
        self.arbiter = arbiter;
        self
    }

    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        let source = inbound::users::UserSource::new(UserKeys::new([]))
            .with_registry(registry, registry_keys);
        self.users = Arc::new(source);
        self
    }

    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Connection-level handoff: handle an entire TLS-terminated connection (H2 or HTTP/1.1 WSS).
    pub async fn serve_tls_session(
        &self,
        session: transport::server::TlsSession,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let Some(mut permit) = self.config.admission().admit(Carrier::Tcp, local) else {
            return;
        };
        let exporter = if self.config.access.direct {
            match session.export_tls13_binding(crypto::EXPORTER_LABEL) {
                Ok(binding) => binding,
                Err(_) => return,
            }
        } else {
            None
        };
        let alpn = session.alpn().map(<[u8]>::to_vec);
        let stream = session.into_stream();
        match alpn.as_deref() {
            Some(b"h2") => {
                serve_h2_connection(
                    stream,
                    exporter,
                    peer,
                    local,
                    self.config.clone(),
                    self.users.clone(),
                    self.arbiter.clone(),
                    accepted,
                    &mut permit,
                )
                .await;
            }
            Some(b"http/1.1") | None => {
                handle_http1_or_ws(
                    stream,
                    exporter,
                    peer,
                    local,
                    self.config.clone(),
                    self.users.clone(),
                    self.arbiter.clone(),
                    accepted,
                    &mut permit,
                )
                .await;
            }
            Some(_) => {}
        }
    }

    /// Shared `ingress` HTTP/2 handoff: returns `IngressOutcome::Unrecognized((request, response))`
    /// untouched on Stage 1, or directly handles Stage 2 (local `404`) and Stage 3 (Cable takeover).
    #[allow(clippy::too_many_arguments)]
    pub async fn try_serve_h2_request(
        &self,
        request: http::Request<h2::RecvStream>,
        response: h2::server::SendResponse<Bytes>,
        exporter: Option<[u8; crypto::EXPORTER_LEN]>,
        routes: &H2Routes,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) -> IngressOutcome<(
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    )> {
        let session = exporter.map(DirectSession::new);
        self.try_serve_h2_request_in_session(
            request,
            response,
            session.as_ref(),
            routes,
            peer,
            local,
            accepted,
        )
        .await
    }

    /// Reuse the session across all routed requests on the same HTTP/2 connection.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_serve_h2_request_in_session(
        &self,
        request: http::Request<h2::RecvStream>,
        response: h2::server::SendResponse<Bytes>,
        session: Option<&DirectSession>,
        routes: &H2Routes,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) -> IngressOutcome<(
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    )> {
        let (users, auth) = self.users.connection();
        let stream_id = u64::from(response.stream_id().as_u32());
        match classify_grpc_request(
            request.method(),
            request.uri(),
            request.headers(),
            session.and_then(|s| s.context(&self.config)),
            stream_id,
            &self.config,
            &users,
            self.arbiter.as_ref(),
        ) {
            AuthDecision::Unrecognized => IngressOutcome::Unrecognized((request, response)),
            AuthDecision::RecognizedInvalid => {
                send_local_h2_not_found(request, response);
                IngressOutcome::Handled
            }
            AuthDecision::Accepted(verified) => {
                if !routes.admit(self.config.admission(), local) {
                    let mut response = response;
                    response.send_reset(h2::Reason::CANCEL);
                    return IngressOutcome::Handled;
                }
                let accepted = auth.sender(accepted);
                let config = self.config.clone();
                auth.run(async move {
                    serve_authenticated_h2(
                        request, response, verified, peer, local, config, accepted,
                    )
                    .await;
                })
                .await;
                IngressOutcome::Handled
            }
        }
    }

    /// HTTP/2 request-level handoff: handle a single routed Cable request on a shared H2 connection
    /// (falling back to `self.config.fallback` on Stage 1).
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_h2_request(
        &self,
        request: http::Request<h2::RecvStream>,
        response: h2::server::SendResponse<Bytes>,
        exporter: Option<[u8; crypto::EXPORTER_LEN]>,
        routes: &H2Routes,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        if let IngressOutcome::Unrecognized((request, response)) = self
            .try_serve_h2_request(request, response, exporter, routes, peer, local, accepted)
            .await
        {
            let _request = self.config.admission().fallback();
            fallback::serve_h2(
                request,
                response,
                self.config.fallback.clone(),
                self.config.alt_svc.clone(),
            )
            .await;
        }
    }

    /// Connection-level handoff: run the native H3 handler on a QUIC connection after handshake.
    pub async fn serve_quic_session(
        &self,
        connection: quinn::Connection,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let Some(mut permit) = self.config.admission().admit(Carrier::Quic, local) else {
            return;
        };
        serve_h3_connection(
            connection,
            local,
            self.config.clone(),
            self.users.clone(),
            self.arbiter.clone(),
            accepted,
            &mut permit,
        )
        .await;
    }

    pub fn h3_route(&self, local: SocketAddr) -> Option<Arc<H3Route>> {
        let mut permit = self.config.admission().admit(Carrier::Quic, local)?;
        permit.set_stage(Stage::Active);
        Some(Arc::new(H3Route { _permit: permit }))
    }

    /// Shared `ingress` HTTP/3 handoff: returns `IngressOutcome::Unrecognized((request, stream))`
    /// untouched on Stage 1, or directly handles Stage 2 (local `404`) and Stage 3 (Cable takeover).
    #[allow(clippy::too_many_arguments)]
    pub async fn try_serve_h3_request<S>(
        &self,
        request: http::Request<()>,
        stream: h3::server::RequestStream<S, Bytes>,
        session: &H3Session,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) -> IngressOutcome<(http::Request<()>, h3::server::RequestStream<S, Bytes>)>
    where
        S: h3::quic::BidiStream<Bytes> + Send + 'static,
        S::RecvStream: Send + Unpin + 'static,
        S::SendStream: Send + 'static,
    {
        self.try_serve_h3_request_with_admission(
            request,
            stream,
            session,
            peer,
            local,
            accepted,
            || true,
        )
        .await
    }

    /// Shared `ingress` HTTP/3 handoff with lazy QUIC connection admission so Stage 1 and Stage 2
    /// requests never consume a Cable connection slot on shared ports.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_serve_h3_request_with_admission<S, F>(
        &self,
        request: http::Request<()>,
        stream: h3::server::RequestStream<S, Bytes>,
        session: &H3Session,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
        admit_carrier: F,
    ) -> IngressOutcome<(http::Request<()>, h3::server::RequestStream<S, Bytes>)>
    where
        S: h3::quic::BidiStream<Bytes> + Send + 'static,
        S::RecvStream: Send + Unpin + 'static,
        S::SendStream: Send + 'static,
        F: FnOnce() -> bool,
    {
        let (users, auth) = self.users.connection();
        let stream_id = stream.id().into_inner();
        match classify_grpc_request(
            request.method(),
            request.uri(),
            request.headers(),
            session.direct.context(&self.config),
            stream_id,
            &self.config,
            &users,
            self.arbiter.as_ref(),
        ) {
            AuthDecision::Unrecognized => IngressOutcome::Unrecognized((request, stream)),
            AuthDecision::RecognizedInvalid => {
                send_local_h3_not_found(stream).await;
                IngressOutcome::Handled
            }
            AuthDecision::Accepted(verified) => {
                if !admit_carrier() {
                    let (mut send, mut recv) = stream.split();
                    send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                    return IngressOutcome::Handled;
                }
                let accepted = auth.sender(accepted);
                let config = self.config.clone();
                let quic_conn = session.connection.clone();
                let routes = session.routes.clone();
                auth.run(async move {
                    serve_authenticated_h3(
                        stream, verified, quic_conn, routes, peer, local, config, accepted,
                    )
                    .await;
                })
                .await;
                IngressOutcome::Handled
            }
        }
    }

    /// H3 request-level handoff; the shared ingress parses requests and receives QUIC DATAGRAMs.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_h3_request<S>(
        &self,
        request: http::Request<()>,
        stream: h3::server::RequestStream<S, Bytes>,
        session: H3Session,
        _route: Arc<H3Route>,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) where
        S: h3::quic::BidiStream<Bytes> + Send + 'static,
        S::RecvStream: Send + Unpin + 'static,
        S::SendStream: Send + 'static,
    {
        if let IngressOutcome::Unrecognized((request, stream)) = self
            .try_serve_h3_request(request, stream, &session, peer, local, accepted)
            .await
        {
            let _request = self.config.admission().fallback();
            fallback::serve_h3(request, stream, self.config.fallback.clone()).await;
        }
    }

    /// Shared `ingress` HTTP/1.1 zero-copy 3-stage classifier on an already-parsed HTTP/1.1 `Request`:
    /// - `AuthDecision::Unrecognized`: not a recognized Cable WSS request (caller continues route matching / fallback with untouched `request`);
    /// - `AuthDecision::RecognizedInvalid`: real Cable key recognized but failed post-tag or replay/stream validation (caller responds locally with unified `404` + `Connection: close`);
    /// - `AuthDecision::Accepted(AuthenticatedWs)`: reserve with [`Handler::admit_ws`] before upgrade via [`Handler::accept_http1_upgrade`] or [`Handler::serve_http1_upgraded`].
    pub fn classify_http1_request<B>(
        &self,
        request: &http::Request<B>,
        exporter: Option<[u8; crypto::EXPORTER_LEN]>,
    ) -> AuthDecision<AuthenticatedWs> {
        if !self.config.valid_route_headers(crate::Carrier::Ws)
            || request.method() != Method::GET
            || request
                .uri()
                .path_and_query()
                .is_none_or(|pq| pq.as_str() != self.config.path)
        {
            return AuthDecision::Unrecognized;
        }
        let Some(ws_key) = extract_ws_upgrade_key(request.headers()) else {
            return AuthDecision::Unrecognized;
        };
        let (users, auth) = self.users.connection();
        match verify_and_claim_request(
            request.headers(),
            self.config.direct(exporter, true),
            &self.config,
            &users,
            self.arbiter.as_ref(),
            true,
            1,
        ) {
            AuthDecision::Unrecognized => AuthDecision::Unrecognized,
            AuthDecision::RecognizedInvalid => AuthDecision::RecognizedInvalid,
            AuthDecision::Accepted(verified) => {
                let Ok(protection) = verified.ws_protection_with_header(&self.config.proof_header)
                else {
                    return AuthDecision::Unrecognized;
                };
                AuthDecision::Accepted(AuthenticatedWs {
                    verified,
                    ws_key,
                    protection,
                    auth,
                })
            }
        }
    }

    pub fn admit_ws(&self, authenticated: AuthenticatedWs, local: SocketAddr) -> Option<AdmittedWs> {
        let mut permit = self.config.admission().admit(Carrier::Tcp, local)?;
        permit.set_stage(Stage::Active);
        Some(AdmittedWs { authenticated, _permit: permit })
    }

    /// Build the `101 Switching Protocols` response and spawn the Cage Cable WSS flow task on Hyper's `OnUpgrade`.
    pub fn accept_http1_upgrade<B>(
        &self,
        empty_body: B,
        authenticated: AdmittedWs,
        on_upgrade: hyper::upgrade::OnUpgrade,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) -> http::Response<B> {
        let response = authenticated.response(empty_body);
        let handler_config = self.config.clone();
        tokio::spawn(outbound::tcp_tuning::inherit(async move {
            let Ok(Ok(upgraded)) = tokio::time::timeout(crate::TIMEOUT, on_upgrade).await else {
                return;
            };
            let AdmittedWs { authenticated, _permit } = authenticated;
            serve_upgraded_ws_flow(
                hyper_util::rt::TokioIo::new(upgraded),
                bytes::BytesMut::new(),
                authenticated,
                handler_config,
                peer,
                local,
                accepted,
            )
            .await;
        }));
        response
    }

    /// Run an already-upgraded Cage Cable WSS flow directly on `stream` (after the caller sent `AdmittedWs::response`).
    pub async fn serve_http1_upgraded<S>(
        &self,
        stream: S,
        leftover: bytes::BytesMut,
        authenticated: AdmittedWs,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let AdmittedWs { authenticated, _permit } = authenticated;
        serve_upgraded_ws_flow(
            stream,
            leftover,
            authenticated,
            self.config.clone(),
            peer,
            local,
            accepted,
        )
        .await;
    }

    /// Shared `ingress` raw HTTP/1.1 stream handoff: reads the HTTP/1.1 head and returns
    /// `IngressOutcome::Unrecognized(restored_stream)` with all pre-read bytes intact on Stage 1,
    /// or directly handles Stage 2 (local `404` + `Connection: close`) and Stage 3 (WSS takeover).
    pub async fn try_serve_http1_request(
        &self,
        mut stream: BoxStream,
        exporter: Option<[u8; crypto::EXPORTER_LEN]>,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) -> IngressOutcome<BoxStream> {
        let Ok(Ok((head, leftover))) =
            tokio::time::timeout(crate::TIMEOUT, crate::ws::read_http_head(&mut stream)).await
        else {
            return IngressOutcome::Handled;
        };
        match classify_raw_http1_ws(
            &head,
            exporter.as_ref(),
            &self.config,
            &self.users,
            self.arbiter.as_ref(),
        ) {
            AuthDecision::Unrecognized => {
                let mut prefix = bytes::BytesMut::with_capacity(head.len() + leftover.len());
                prefix.extend_from_slice(&head);
                prefix.extend_from_slice(&leftover);
                IngressOutcome::Unrecognized(Box::new(PrefixedStream {
                    prefix,
                    inner: stream,
                }))
            }
            AuthDecision::RecognizedInvalid => {
                send_local_http1_not_found(stream, leftover.len()).await;
                IngressOutcome::Handled
            }
            AuthDecision::Accepted(authenticated) => {
                let Some(mut permit) = self.config.admission().admit(Carrier::Tcp, local) else {
                    return IngressOutcome::Handled;
                };
                permit.set_stage(Stage::Active);
                accept_and_serve_ws_flow(
                    stream,
                    leftover,
                    authenticated,
                    self.config.clone(),
                    peer,
                    local,
                    accepted,
                )
                .await;
                IngressOutcome::Handled
            }
        }
    }

    /// HTTP/1.1 request-level handoff: handle WSS or fallback on an independent HTTP request stream.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_http1_request(
        &self,
        stream: BoxStream,
        exporter: Option<[u8; crypto::EXPORTER_LEN]>,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let Some(mut permit) = self.config.admission().admit(Carrier::Tcp, local) else {
            return;
        };
        handle_http1_or_ws(
            stream,
            exporter,
            peer,
            local,
            self.config.clone(),
            self.users.clone(),
            self.arbiter.clone(),
            accepted,
            &mut permit,
        )
        .await;
    }
}

impl Listener {
    /// Use a shared dynamic user registry for subsequent requests; revocations and rotations take effect immediately per request and terminate active flows for affected users.
    pub fn with_user_registry(mut self, registry: inbound::DynamicUserRegistry) -> Self {
        let updated = Arc::try_unwrap(self.users)
            .ok()
            .expect("Listener not yet started")
            .with_registry(registry, registry_keys);
        self.users = Arc::new(updated);
        self
    }

    pub fn new(
        tcp: TcpListener,
        endpoint: Option<quinn::Endpoint>,
        mut tls: rustls::ServerConfig,
        users: Vec<User>,
        config: ServerConfig,
    ) -> io::Result<Self> {
        config.validate()?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls.max_early_data_size = 0;
        Ok(Self::new_with_tls(
            tcp,
            endpoint,
            transport::server::TlsAcceptor::from_rustls(Arc::new(tls)),
            users,
            config,
        ))
    }

    #[cfg(feature = "ech")]
    pub fn new_ech(
        tcp: TcpListener,
        endpoint: Option<quinn::Endpoint>,
        tls: &transport::ech::ServerConfig,
        users: Vec<User>,
        config: ServerConfig,
    ) -> io::Result<Self> {
        config.validate()?;
        let acceptor =
            transport::server::TlsAcceptor::from_ech(tls, &[b"h2".to_vec(), b"http/1.1".to_vec()])
                .map_err(io::Error::other)?;
        Ok(Self::new_with_tls(tcp, endpoint, acceptor, users, config))
    }

    /// Build a server listener using the shared [`transport::server::TlsAcceptor`] (Rustls or ECH).
    pub fn new_with_tls(
        tcp: TcpListener,
        endpoint: Option<quinn::Endpoint>,
        tls: transport::server::TlsAcceptor,
        users: Vec<User>,
        config: ServerConfig,
    ) -> Self {
        let entries = static_keys(users);
        if config.fallback.is_none() {
            tracing::warn!("Cage Cable server has no fallback configured; configuring a real fallback site is strongly recommended in production");
        }
        let arbiter = shared_replay_arbiter(&config.service_id);
        Self {
            tcp,
            endpoint,
            tls: Some(tls),
            config: Arc::new(config),
            users: Arc::new(inbound::users::UserSource::new(entries)),
            arbiter,
        }
    }

    /// Create a cleartext origin listener without TLS (auto-detecting `h2c` prior-knowledge and cleartext HTTP/1.1 `ws`),
    /// intended solely behind TLS-terminating reverse proxies such as K8s / Traefik / Nginx:
    /// strictly requires CDN-only access with mandatory inner AEAD.
    pub fn new_cleartext(
        tcp: TcpListener,
        users: Vec<User>,
        config: ServerConfig,
    ) -> io::Result<Self> {
        config.validate()?;
        if config.access.direct || !config.access.cdn {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cleartext origin listener (h2c/ws) only supports CDN-only access; Direct mode is forbidden",
            ));
        }
        let entries = static_keys(users);
        let arbiter = shared_replay_arbiter(&config.service_id);
        Ok(Self {
            tcp,
            endpoint: None,
            tls: None,
            config: Arc::new(config),
            users: Arc::new(inbound::users::UserSource::new(entries)),
            arbiter,
        })
    }

    pub fn with_replay_arbiter(mut self, arbiter: Arc<dyn CdnReplayArbiter>) -> Self {
        self.arbiter = arbiter;
        self
    }
}

impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            self.config.validate()?;
            let local = self.tcp.local_addr()?;
            let mut config = self.config.as_ref().clone();
            let admission = config
                .admission
                .get_or_insert_with(|| {
                    Arc::new(ConnectionAdmission::new(
                        DEFAULT_MAX_CONNECTIONS,
                        self.endpoint.is_some(),
                    ))
                })
                .clone();
            let config = Arc::new(ServiceConfig::new(config));
            let mut tasks = JoinSet::new();
            let mut report = tokio::time::interval(ADMISSION_REPORT_INTERVAL);
            report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = report.tick() => {
                        admission.report(local, ADMISSION_REPORT_INTERVAL);
                    }
                    incoming = self.tcp.accept() => {
                        let (tcp, peer) = incoming?;
                        let Some(mut permit) = admission.admit(Carrier::Tcp, local) else {
                            continue;
                        };
                        let tls = self.tls.clone();
                        let config = config.clone();
                        let user_source = self.users.clone();
                        let arbiter = self.arbiter.clone();
                        let accepted = accepted.clone();
                        outbound::tcp_tuning::spawn(&mut tasks, async move {
                            let _ = outbound::configure_tcp(&tcp);
                            let Some(tls) = tls else {
                                handle_cleartext_tcp(
                                    tcp, peer, local, config, user_source, arbiter, accepted, &mut permit,
                                )
                                .await;
                                return;
                            };
                            let session = match tokio::time::timeout(
                                crate::TIMEOUT,
                                tls.accept(Box::new(tcp)),
                            )
                            .await
                            {
                                Ok(Ok(s)) => s,
                                _ => return,
                            };
                            let exporter = if config.access.direct {
                                match session.export_tls13_binding(crypto::EXPORTER_LABEL) {
                                    Ok(binding) => binding,
                                    Err(_) => return,
                                }
                            } else {
                                None
                            };
                            let alpn = session.alpn().map(<[u8]>::to_vec);
                            let stream = session.into_stream();
                            match alpn.as_deref() {
                                Some(b"h2") => {
                                    serve_h2_connection(
                                        stream,
                                        exporter,
                                        peer,
                                        local,
                                        config,
                                        user_source,
                                        arbiter,
                                        accepted,
                                        &mut permit,
                                    )
                                    .await;
                                }
                                Some(b"http/1.1") | None => {
                                    handle_http1_or_ws(
                                        stream, exporter, peer, local, config, user_source, arbiter, accepted, &mut permit,
                                    ).await;
                                }
                                Some(_) => {}
                            }
                        });
                    }
                    incoming = async {
                        match &self.endpoint {
                            Some(ep) => ep.accept().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let Some(incoming) = incoming else { break };
                        let Some(mut permit) = admission.admit(Carrier::Quic, local) else {
                            incoming.refuse();
                            continue;
                        };
                        let config = config.clone();
                        let user_source = self.users.clone();
                        let arbiter = self.arbiter.clone();
                        let accepted = accepted.clone();
                        outbound::tcp_tuning::spawn(&mut tasks, async move {
                            let Ok(Ok(connection)) =
                                tokio::time::timeout(crate::TIMEOUT, incoming.into_future()).await
                            else {
                                return;
                            };
                            serve_h3_connection(connection, local, config, user_source, arbiter, accepted, &mut permit).await;
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            Ok(())
        })
    }
}

async fn serve_h3_connection(
    connection: quinn::Connection,
    local: SocketAddr,
    config: Arc<ServiceConfig>,
    user_source: Arc<inbound::users::UserSource<UserKeys>>,
    arbiter: Arc<dyn CdnReplayArbiter>,
    accepted: mpsc::Sender<Accepted>,
    permit: &mut Permit,
) {
    let peer = connection.remote_address();
    let Ok(session) = H3Session::new(connection.clone()) else {
        return;
    };
    let direct = config.direct(Some(session.direct.exporter), false);
    let quic_conn = session.connection.clone();
    let dgram_routes = session.routes.clone();
    let mut dgram_tasks = JoinSet::new();
    if quic_conn.max_datagram_size().is_some() {
        dgram_tasks.spawn(async move {
            session.read_datagrams().await;
        });
    }
    let datagrams =
        config.access.direct && config.h3_datagram && quic_conn.max_datagram_size().is_some();
    let mut builder = h3::server::builder();
    builder.enable_datagram(datagrams);
    let Ok(Ok(mut h3_conn)) = tokio::time::timeout(
        crate::TIMEOUT,
        builder.build(h3_quinn::Connection::new(connection)),
    )
    .await
    else {
        return;
    };
    let mut flows = JoinSet::new();
    loop {
        let next = tokio::select! {
            biased;
            _ = quic_conn.closed() => return,
            next = next_carrier_request(h3_conn.accept(), &mut flows, permit) => next,
        };
        let resolver = match next {
            Some(Ok(Some(resolver))) => resolver,
            Some(Ok(None)) => break,
            Some(Err(_)) => return,
            None => {
                permit.set_stage(Stage::Closing);
                let _ = tokio::time::timeout(crate::TIMEOUT, h3_conn.shutdown(0)).await;
                return;
            }
        };
        let config = config.clone();
        let (users, auth) = user_source.connection();
        let arbiter = arbiter.clone();
        let accepted = auth.sender(accepted.clone());
        let quic_conn = quic_conn.clone();
        let dgram_routes = dgram_routes.clone();
        inbound::users::spawn(&mut flows, async move {
            auth.run(async move {
                let Ok(Ok((request, stream))) =
                    tokio::time::timeout(crate::TIMEOUT, resolver.resolve_request()).await
                else {
                    return;
                };
                handle_h3_request(
                    request,
                    stream,
                    quic_conn,
                    dgram_routes,
                    direct,
                    peer,
                    local,
                    config,
                    users,
                    arbiter,
                    accepted,
                )
                .await;
            })
            .await;
        });
    }
    permit.set_stage(Stage::Closing);
    tokio::select! {
        _ = quic_conn.closed() => {},
        _ = drain_carrier_flows(&mut flows) => {},
    }
}

async fn next_carrier_request<T>(
    incoming: impl Future<Output = T>,
    flows: &mut JoinSet<()>,
    permit: &mut Permit,
) -> Option<T> {
    tokio::pin!(incoming);
    let mut idle_since = tokio::time::Instant::now();
    loop {
        let idle = flows.is_empty();
        permit.set_stage(if idle { Stage::Idle } else { Stage::Active });
        tokio::select! {
            request = &mut incoming => return Some(request),
            _ = flows.join_next(), if !idle => idle_since = tokio::time::Instant::now(),
            _ = tokio::time::sleep_until(idle_since + CARRIER_IDLE_TIMEOUT), if idle => return None,
        }
    }
}

async fn drain_carrier_flows(flows: &mut JoinSet<()>) {
    let _ = tokio::time::timeout(crate::TIMEOUT, async {
        while flows.join_next().await.is_some() {}
    })
    .await;
}

/// Async stream wrapper with a pre-read prefix buffer for seamless Stage 1 handoff to `fallback::serve_tcp`.
struct PrefixedStream<S> {
    prefix: bytes::BytesMut,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = buf.remaining().min(self.prefix.len());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn split_http1_header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|byte| *byte == b':')?;
    Some((line[..colon].trim_ascii(), line[colon + 1..].trim_ascii()))
}

/// Handle a cleartext TCP connection (backend behind TLS-terminating Traefik / Nginx / Envoy):
/// auto-distinguish HTTP/2 prior-knowledge (`h2c`) from HTTP/1.1 (`ws` / fallback) via the first 24 bytes.
#[allow(clippy::too_many_arguments)]
async fn handle_cleartext_tcp(
    mut tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServiceConfig>,
    user_source: Arc<inbound::users::UserSource<UserKeys>>,
    arbiter: Arc<dyn CdnReplayArbiter>,
    accepted: mpsc::Sender<Accepted>,
    permit: &mut Permit,
) {
    use tokio::io::AsyncReadExt as _;
    let mut prefix = bytes::BytesMut::with_capacity(64);
    let mut tmp = [0u8; 64];
    let read_res = tokio::time::timeout(crate::TIMEOUT, async {
        while prefix.len() < H2_PREFACE.len() {
            let n = tcp.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            prefix.extend_from_slice(&tmp[..n]);
            // If the bytes read so far diverge from the HTTP/2 preface, classify as HTTP/1.1 immediately without waiting for 24 bytes.
            let check_len = prefix.len().min(H2_PREFACE.len());
            if &prefix[..check_len] != &H2_PREFACE[..check_len] {
                break;
            }
        }
        Ok::<(), io::Error>(())
    })
    .await;
    if !matches!(read_res, Ok(Ok(()))) || prefix.is_empty() {
        return;
    }
    let is_h2c = prefix.len() >= H2_PREFACE.len() && &prefix[..H2_PREFACE.len()] == H2_PREFACE;
    let stream = PrefixedStream {
        prefix,
        inner: tcp,
    };
    if is_h2c {
        serve_h2_connection(
            stream,
            None,
            peer,
            local,
            config,
            user_source,
            arbiter,
            accepted,
            permit,
        )
        .await;
    } else {
        handle_http1_or_ws(
            stream,
            None,
            peer,
            local,
            config,
            user_source,
            arbiter,
            accepted,
            permit,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_h2_connection<S>(
    stream: S,
    exporter: Option<[u8; crypto::EXPORTER_LEN]>,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServiceConfig>,
    user_source: Arc<inbound::users::UserSource<UserKeys>>,
    arbiter: Arc<dyn CdnReplayArbiter>,
    accepted: mpsc::Sender<Accepted>,
    permit: &mut Permit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(Ok(mut connection)) = tokio::time::timeout(
        crate::TIMEOUT,
        h2::server::Builder::new()
            .initial_window_size(crate::H2_STREAM_WINDOW)
            .initial_connection_window_size(crate::H2_CONNECTION_WINDOW)
            .max_concurrent_streams(crate::H2_SERVER_MAX_CONCURRENT_STREAMS)
            .max_frame_size(config.h2.max_frame_size_kib.clamp(16, 136) * 1024)
            .handshake::<_, Bytes>(stream),
    )
    .await
    else {
        return;
    };
    let direct = config.direct(exporter, false);
    let mut flows = JoinSet::new();
    loop {
        let next = next_carrier_request(connection.accept(), &mut flows, permit).await;
        let (request, response) = match next {
            Some(Some(Ok(request))) => request,
            Some(None) => break,
            Some(Some(Err(_))) => return,
            None => {
                permit.set_stage(Stage::Closing);
                connection.graceful_shutdown();
                let _ =
                    tokio::time::timeout(crate::TIMEOUT, poll_fn(|cx| connection.poll_closed(cx)))
                        .await;
                return;
            }
        };
        let config = config.clone();
        // Acquire the latest user view and bind an isolated auth.run task context per request
        // so rate limits, traffic accounting, and revocation apply accurately when multiple users share a CDN origin connection.
        let (users, auth) = user_source.connection();
        let arbiter = arbiter.clone();
        let accepted = auth.sender(accepted.clone());
        inbound::users::spawn(&mut flows, async move {
            auth.run(async move {
                handle_h2_request(
                    request, response, direct, peer, local, config, users, arbiter, accepted,
                )
                .await;
            })
            .await;
        });
    }
    permit.set_stage(Stage::Closing);
    drain_carrier_flows(&mut flows).await;
}

fn header_has_token(value: &[u8], expected: &[u8]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(expected))
}

fn extract_ws_upgrade_key(headers: &http::HeaderMap) -> Option<String> {
    let upgrade_ws = headers
        .get_all(http::header::UPGRADE)
        .iter()
        .any(|v| header_has_token(v.as_bytes(), b"websocket"));
    let conn_upgrade = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .any(|v| header_has_token(v.as_bytes(), b"upgrade"));
    let version_13 = headers
        .get_all("sec-websocket-version")
        .iter()
        .any(|v| v.as_bytes().trim_ascii() == b"13");
    let mut keys = headers.get_all("sec-websocket-key").iter();
    let ws_key = keys
        .next()
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)?;
    if keys.next().is_some() {
        return None;
    }
    (upgrade_ws && conn_upgrade && version_13).then_some(ws_key)
}

fn classify_raw_http1_ws(
    head: &[u8],
    exporter: Option<&[u8; crypto::EXPORTER_LEN]>,
    config: &ServiceConfig,
    user_source: &inbound::users::UserSource<UserKeys>,
    arbiter: &dyn CdnReplayArbiter,
) -> AuthDecision<AuthenticatedWs> {
    let mut lines = head.split(|byte| *byte == b'\n');
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(|byte| byte.is_ascii_whitespace());
    let matched = config.valid_route_headers(crate::Carrier::Ws)
        && parts.next() == Some(b"GET")
        && parts.next() == Some(config.path.as_bytes());
    if !matched {
        return AuthDecision::Unrecognized;
    }
    let parsed = (|| -> Option<(http::HeaderMap, String)> {
        let mut headers = http::HeaderMap::new();
        for line in lines {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            let (name, value) = split_http1_header(line)?;
            let name = http::header::HeaderName::from_bytes(name).ok()?;
            let value = HeaderValue::from_bytes(value).ok()?;
            headers.append(name, value);
        }
        let ws_key = extract_ws_upgrade_key(&headers)?;
        Some((headers, ws_key))
    })();
    let Some((headers, ws_key)) = parsed else {
        return AuthDecision::Unrecognized;
    };
    let (users, auth) = user_source.connection();
    match verify_and_claim_request(
        &headers,
        config.direct(exporter.copied(), true),
        config,
        &users,
        arbiter,
        true,
        1,
    ) {
        AuthDecision::Unrecognized => AuthDecision::Unrecognized,
        AuthDecision::RecognizedInvalid => AuthDecision::RecognizedInvalid,
        AuthDecision::Accepted(verified) => {
            let Ok(protection) = verified.ws_protection_with_header(&config.proof_header) else {
                return AuthDecision::Unrecognized;
            };
            AuthDecision::Accepted(AuthenticatedWs {
                verified,
                ws_key,
                protection,
                auth,
            })
        }
    }
}

async fn send_local_http1_not_found<S>(mut stream: S, leftover_len: usize)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let resp = cage_proto::auth_header::default_http1_response_bytes(StatusCode::NOT_FOUND);
    let _ = tokio::time::timeout(crate::TIMEOUT, async {
        stream.write_all(&resp).await?;
        stream.flush().await?;
        stream.shutdown().await
    })
    .await;
    let mut budget = (16 * 1024usize).saturating_sub(leftover_len);
    if budget > 0 {
        let mut sink = [0u8; 2048];
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while budget > 0 {
                let cap = sink.len().min(budget);
                match stream.read(&mut sink[..cap]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => budget -= n,
                }
            }
        })
        .await;
    }
}

async fn accept_and_serve_ws_flow<S>(
    stream: S,
    leftover: bytes::BytesMut,
    authenticated: AuthenticatedWs,
    config: Arc<ServiceConfig>,
    peer: SocketAddr,
    local: SocketAddr,
    accepted: mpsc::Sender<Accepted>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let AuthenticatedWs {
        verified,
        ws_key,
        protection,
        auth,
    } = authenticated;
    let Ok((sender, receiver)) =
        crate::ws::server_accept(stream, &ws_key, leftover, protection).await
    else {
        return;
    };
    run_ws_cable_flow(
        sender,
        receiver,
        verified.user_id,
        auth,
        config,
        peer,
        local,
        accepted,
    )
    .await;
}

async fn serve_upgraded_ws_flow<S>(
    stream: S,
    leftover: bytes::BytesMut,
    authenticated: AuthenticatedWs,
    config: Arc<ServiceConfig>,
    peer: SocketAddr,
    local: SocketAddr,
    accepted: mpsc::Sender<Accepted>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let AuthenticatedWs {
        verified,
        ws_key: _,
        protection,
        auth,
    } = authenticated;
    let Ok((sender, receiver)) = crate::ws::server_upgraded(stream, leftover, protection) else {
        return;
    };
    run_ws_cable_flow(
        sender,
        receiver,
        verified.user_id,
        auth,
        config,
        peer,
        local,
        accepted,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_cable_flow<S>(
    mut sender: crate::ws::WsSender<S>,
    mut receiver: crate::ws::WsReceiver<S>,
    user_id: [u8; 16],
    auth: inbound::users::Authentication,
    config: Arc<ServiceConfig>,
    peer: SocketAddr,
    local: SocketAddr,
    accepted: mpsc::Sender<Accepted>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    receiver.expect_initial_open(open_policy(&config));
    let (open_ev, state) =
        match read_initial_open(&mut receiver, StreamState::new(Role::Server)).await {
            Ok(open) => open,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                reject_open(&mut sender, &mut receiver, CableStatus::Unsupported).await;
                return;
            }
            Err(_) => {
                let _ = sender.finish_close_with_code(1002).await;
                return;
            }
        };
    let accepted = auth.sender(accepted);
    auth.run(async move {
        serve_cable_flow(
            open_ev,
            state,
            peer,
            local,
            config.dial_timeout,
            config.udp_stats.clone(),
            None,
            accepted,
            receiver,
            sender,
            user_id,
            config.record_size_kib,
            config.feedback.clone(),
        )
        .await;
    })
    .await;
}

/// Handle WSS/WS Upgrade or forward to the fallback site on an HTTP/1.1 connection.
#[allow(clippy::too_many_arguments)]
async fn handle_http1_or_ws<S>(
    mut stream: S,
    exporter: Option<[u8; crypto::EXPORTER_LEN]>,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServiceConfig>,
    user_source: Arc<inbound::users::UserSource<UserKeys>>,
    arbiter: Arc<dyn CdnReplayArbiter>,
    accepted: mpsc::Sender<Accepted>,
    permit: &mut Permit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(Ok((head, leftover))) =
        tokio::time::timeout(crate::TIMEOUT, crate::ws::read_http_head(&mut stream)).await
    else {
        return;
    };
    permit.set_stage(Stage::Active);

    match classify_raw_http1_ws(
        &head,
        exporter.as_ref(),
        &config,
        &user_source,
        arbiter.as_ref(),
    ) {
        AuthDecision::Unrecognized => {
            let mut prefix = bytes::BytesMut::with_capacity(head.len() + leftover.len());
            prefix.extend_from_slice(&head);
            prefix.extend_from_slice(&leftover);
            fallback::serve_tcp_with_stats(
                PrefixedStream {
                    prefix,
                    inner: stream,
                },
                config.fallback.as_deref(),
                Some(config.admission()),
            )
            .await;
        }
        AuthDecision::RecognizedInvalid => {
            send_local_http1_not_found(stream, leftover.len()).await;
        }
        AuthDecision::Accepted(authenticated) => {
            accept_and_serve_ws_flow(
                stream,
                leftover,
                authenticated,
                config,
                peer,
                local,
                accepted,
            )
            .await;
        }
    }
}

fn is_cable_route(
    method: &Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    config: &ServerConfig,
) -> bool {
    if !config.valid_route_headers(crate::Carrier::Auto)
        || method != Method::POST
        || uri
            .path_and_query()
            .is_none_or(|path| path.as_str() != config.path)
    {
        return false;
    }
    let mut types = headers.get_all(http::header::CONTENT_TYPE).iter();
    let Some(value) = types.next().and_then(|value| value.to_str().ok()) else {
        return false;
    };
    if types.next().is_some() {
        return false;
    }
    // Keep the ordinary client request allocation-free. Parse structured
    // suffixes and parameters without treating grpc-web as gRPC.
    let value = value.trim_ascii();
    value.eq_ignore_ascii_case("application/grpc")
        || value.parse::<mime::Mime>().is_ok_and(|media| {
            media.type_() == mime::APPLICATION
                && media.subtype() == "grpc"
                && media
                    .suffix()
                    .is_none_or(|suffix| !suffix.as_str().is_empty() && suffix != "*")
        })
}

fn verify_request_auth(
    headers: &http::HeaderMap,
    direct: Option<DirectContext>,
    config: &ServiceConfig,
    users: &UserKeys,
    ws: bool,
) -> AuthDecision<VerifiedAuth> {
    let Some(raw) = auth::extract_bearer(headers, &config.auth_header) else {
        return AuthDecision::Unrecognized;
    };
    let direct_decision = match direct {
        Some(ctx) => users.verify_direct_hash(&raw, ctx.hash, &ctx.exporter, ws),
        None => AuthDecision::Unrecognized,
    };
    let verified = match direct_decision {
        AuthDecision::Accepted(verified) => verified,
        // Mixed-endpoint short-circuit: if Direct recognized a real key, NEVER fall through to CDN!
        AuthDecision::RecognizedInvalid => return AuthDecision::RecognizedInvalid,
        AuthDecision::Unrecognized if config.access.cdn => {
            let Some(hash) = (if ws { config.cdn_ws } else { config.cdn_http }) else {
                return AuthDecision::Unrecognized;
            };
            match users.verify_cdn_hash(&raw, hash) {
                AuthDecision::Accepted(verified) => verified,
                AuthDecision::RecognizedInvalid => return AuthDecision::RecognizedInvalid,
                AuthDecision::Unrecognized => return AuthDecision::Unrecognized,
            }
        }
        AuthDecision::Unrecognized => return AuthDecision::Unrecognized,
    };
    if !config.allow_inner_aes_gcm && verified.meta.aes256_gcm {
        return AuthDecision::RecognizedInvalid;
    }
    AuthDecision::Accepted(verified)
}

fn verify_and_claim_request(
    headers: &http::HeaderMap,
    direct: Option<DirectContext>,
    config: &ServiceConfig,
    users: &UserKeys,
    arbiter: &dyn CdnReplayArbiter,
    ws: bool,
    direct_id: u64,
) -> AuthDecision<VerifiedAuth> {
    match verify_request_auth(headers, direct, config, users, ws) {
        AuthDecision::Unrecognized => AuthDecision::Unrecognized,
        AuthDecision::RecognizedInvalid => AuthDecision::RecognizedInvalid,
        AuthDecision::Accepted(verified) => {
            if claim_request(&verified, config, arbiter, direct_id) {
                AuthDecision::Accepted(verified)
            } else {
                AuthDecision::RecognizedInvalid
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_grpc_request(
    method: &Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    direct: Option<DirectContext>,
    stream_id: u64,
    config: &ServiceConfig,
    users: &UserKeys,
    arbiter: &dyn CdnReplayArbiter,
) -> AuthDecision<VerifiedAuth> {
    if !is_cable_route(method, uri, headers, config) {
        return AuthDecision::Unrecognized;
    }
    verify_and_claim_request(headers, direct, config, users, arbiter, false, stream_id)
}

impl VerifiedAuth {
    pub fn request_opener(&self) -> RecordOpener {
        let key = zeroize::Zeroizing::new(crypto::c2s_key_hash(
            &self.user_key,
            &self.client_nonce,
            &self.ctx_hash,
            self.binding,
            self.meta.ts_or_stream_id,
        ));
        RecordOpener::with_cipher(&key, Direction::ClientToServer, self.meta.cipher())
            .for_direct(self.meta.mode == Mode::Direct)
    }

    pub fn ws_protection(&self) -> io::Result<crate::ws::Protection> {
        self.ws_protection_with_header(auth::PROOF_HEADER)
    }

    pub fn ws_protection_with_header(&self, header: &str) -> io::Result<crate::ws::Protection> {
        match &self.server_proof {
            Some(tag) => {
                if !crate::valid_proof_header(header) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                Ok(crate::ws::Protection::direct_with_header(
                    header,
                    tag.clone(),
                ))
            }
            None => Ok(crate::ws::Protection::Cdn {
                sealer: self.cdn_response_sealer()?,
                opener: self.request_opener(),
            }),
        }
    }

    fn http_response(
        &self,
        mut builder: http::response::Builder,
        proof_header: &str,
    ) -> io::Result<(Response<()>, Option<RecordSealer>)> {
        let sealer = match &self.server_proof {
            Some(tag) => {
                if !crate::valid_proof_header(proof_header) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                builder = builder.header(proof_header, auth::proof_header(tag));
                None
            }
            None => Some(self.cdn_response_sealer()?),
        };
        Ok((builder.body(()).unwrap(), sealer))
    }

    pub fn cdn_response_sealer(&self) -> io::Result<RecordSealer> {
        if self.meta.mode != Mode::Cdn {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let key = zeroize::Zeroizing::new(crypto::s2c_key_hash(
            &self.user_key,
            &self.client_nonce,
            &nonce,
            &self.ctx_hash,
            self.binding,
            self.meta.ts_or_stream_id,
        ));
        Ok(RecordSealer::new_s2c_with_cipher(
            &key,
            nonce,
            self.meta.cipher(),
        ))
    }
}

fn send_local_h2_not_found(
    request: http::Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
) {
    let res = cage_proto::auth_header::default_http_response(
        StatusCode::NOT_FOUND,
        Version::HTTP_2,
        false,
        (),
    );
    let _ = response.send_response(res, true);
    drop(request);
}

async fn send_local_h3_not_found<S>(stream: h3::server::RequestStream<S, Bytes>)
where
    S: h3::quic::BidiStream<Bytes>,
{
    send_local_h3_status(stream, StatusCode::NOT_FOUND).await;
}

async fn send_local_h3_status<S>(stream: h3::server::RequestStream<S, Bytes>, status: StatusCode)
where
    S: h3::quic::BidiStream<Bytes>,
{
    let (mut send, mut recv) = stream.split();
    let res = cage_proto::auth_header::default_http_response(
        status,
        Version::HTTP_3,
        false,
        (),
    );
    if send.send_response(res).await.is_ok() {
        let _ = send.finish().await;
    }
    recv.stop_sending(h3::error::Code::H3_NO_ERROR);
}

#[allow(clippy::too_many_arguments)]
async fn handle_h2_request(
    request: http::Request<h2::RecvStream>,
    response: h2::server::SendResponse<Bytes>,
    direct: Option<DirectContext>,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServiceConfig>,
    users: Arc<UserKeys>,
    arbiter: Arc<dyn CdnReplayArbiter>,
    accepted: mpsc::Sender<Accepted>,
) {
    let stream_id = u64::from(response.stream_id().as_u32());
    match classify_grpc_request(
        request.method(),
        request.uri(),
        request.headers(),
        direct,
        stream_id,
        &config,
        &users,
        arbiter.as_ref(),
    ) {
        AuthDecision::Unrecognized => {
            let _request = config.admission().fallback();
            fallback::serve_h2(
                request,
                response,
                config.fallback.clone(),
                config.alt_svc.clone(),
            )
            .await;
        }
        AuthDecision::RecognizedInvalid => {
            send_local_h2_not_found(request, response);
        }
        AuthDecision::Accepted(verified) => {
            serve_authenticated_h2(
                request, response, verified, peer, local, config, accepted,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_authenticated_h2(
    request: http::Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    verified: VerifiedAuth,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServiceConfig>,
    accepted: mpsc::Sender<Accepted>,
) {
    let opener = Some(verified.request_opener());
    let mut receiver = H2Receiver::new(request.into_body(), opener, false);

    let opening = read_grpc_open(&mut receiver, &config, verified.meta.mode, Version::HTTP_2).await;
    if opening
        .as_ref()
        .is_err_and(|error| error.kind() != io::ErrorKind::Unsupported)
    {
        response.send_reset(h2::Reason::PROTOCOL_ERROR);
        return;
    }

    let mut res_builder = Response::builder()
        .status(StatusCode::OK)
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc");
    if verified.meta.mode == Mode::Direct
        && let Some(alt) = &config.alt_svc
    {
        res_builder = res_builder.header(http::header::ALT_SVC, alt.as_str());
    }
    let Ok((headers, sealer)) = verified.http_response(res_builder, &config.proof_header) else {
        return;
    };

    let mut sender = if config.eager_response_headers {
        let Ok(send_stream) = response.send_response(headers, false) else {
            return;
        };
        H2Sender::new(send_stream, sealer)
    } else {
        H2Sender::new_deferred(response, headers, sealer)
    };
    let Ok((open_ev, state)) = opening else {
        reject_open(&mut sender, &mut receiver, CableStatus::Unsupported).await;
        return;
    };
    serve_cable_flow(
        open_ev,
        state,
        peer,
        local,
        config.dial_timeout,
        config.udp_stats.clone(),
        None,
        accepted,
        receiver,
        sender,
        verified.user_id,
        config.record_size_kib,
        config.feedback.clone(),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_h3_request<S>(
    request: http::Request<()>,
    stream: h3::server::RequestStream<S, Bytes>,
    quic_conn: quinn::Connection,
    dgram_routes: ServerDgramRoutes,
    direct: Option<DirectContext>,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServiceConfig>,
    users: Arc<UserKeys>,
    arbiter: Arc<dyn CdnReplayArbiter>,
    accepted: mpsc::Sender<Accepted>,
) where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin + 'static,
    S::SendStream: Send + 'static,
{
    let stream_id = stream.id().into_inner();
    match classify_grpc_request(
        request.method(),
        request.uri(),
        request.headers(),
        direct,
        stream_id,
        &config,
        &users,
        arbiter.as_ref(),
    ) {
        AuthDecision::Unrecognized => {
            let _request = config.admission().fallback();
            fallback::serve_h3(request, stream, config.fallback.clone()).await;
        }
        AuthDecision::RecognizedInvalid => {
            send_local_h3_not_found(stream).await;
        }
        AuthDecision::Accepted(verified) => {
            serve_authenticated_h3(
                stream,
                verified,
                quic_conn,
                dgram_routes,
                peer,
                local,
                config,
                accepted,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_authenticated_h3<S>(
    stream: h3::server::RequestStream<S, Bytes>,
    verified: VerifiedAuth,
    quic_conn: quinn::Connection,
    dgram_routes: ServerDgramRoutes,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<ServiceConfig>,
    accepted: mpsc::Sender<Accepted>,
) where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin + 'static,
    S::SendStream: Send + 'static,
{
    let qsid = stream.id().into_inner() / 4;
    let (mut h3_send, h3_recv) = stream.split();
    let opener = Some(verified.request_opener());
    let mut receiver = H3ServerReceiver::new(h3_recv, opener);

    let opening = read_grpc_open(&mut receiver, &config, verified.meta.mode, Version::HTTP_3).await;
    if opening
        .as_ref()
        .is_err_and(|error| error.kind() != io::ErrorKind::Unsupported)
    {
        h3_send.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
        receiver.cancel_raw();
        return;
    }

    let res_builder = Response::builder()
        .status(StatusCode::OK)
        .version(Version::HTTP_3)
        .header("content-type", "application/grpc");
    let Ok((headers, sealer)) = verified.http_response(res_builder, &config.proof_header) else {
        return;
    };

    let settings_datagram = h3::ConnectionState::settings(&h3_send).enable_datagram();
    let mut sender = if config.eager_response_headers {
        if h3_send.send_response(headers).await.is_err() {
            return;
        }
        H3ServerSender::new(h3_send, sealer)
    } else {
        H3ServerSender::new_deferred(h3_send, headers, sealer)
    };
    let Ok((open_ev, state)) = opening else {
        reject_open(&mut sender, &mut receiver, CableStatus::Unsupported).await;
        return;
    };
    let enabled = open_ev.mode.is_udp()
        && verified.meta.mode == Mode::Direct
        && config.h3_datagram
        && settings_datagram
        && (open_ev.capabilities & crate::proto::CAP_H3_DATAGRAM) != 0;
    let h3_dgram = quic_conn.max_datagram_size().map(|_| H3DgramContext {
        enabled,
        connection: quic_conn,
        qsid,
        routes: dgram_routes,
    });

    serve_cable_flow(
        open_ev,
        state,
        peer,
        local,
        config.dial_timeout,
        config.udp_stats.clone(),
        h3_dgram,
        accepted,
        receiver,
        sender,
        verified.user_id,
        config.record_size_kib,
        config.feedback.clone(),
    )
    .await;
}

fn open_policy(config: &ServerConfig) -> OpenPolicy {
    OpenPolicy::new(config.allow_udp_multi_target)
}

/// The single writer commits the terminal message and exactly one trailer
/// block (or WSS Close) before the receive half can be retired.
async fn write_terminal<W: ServerBatchSender>(sender: &mut W, batch: &[Event]) -> bool {
    let result = tokio::time::timeout(crate::TIMEOUT, async {
        sender.send_batch(batch).await?;
        sender.finish_trailers().await
    }).await;
    if matches!(result, Ok(Ok(()))) {
        true
    } else {
        sender.cancel();
        false
    }
}

async fn reject_open<W: ServerBatchSender, R: BatchReceiver>(
    sender: &mut W,
    receiver: &mut R,
    code: CableStatus,
) {
    let batch = [Event::OpenError {
        code,
        no_target_attempt: true,
        load_hint: None,
        server_flags: if code == CableStatus::Draining {
            crate::proto::RESP_DRAINING
        } else {
            0
        },
    }];
    if write_terminal(sender, &batch).await {
        receiver.finish_terminal().await;
    }
}

type InitialOpen = (OpenRequest, StreamState);

fn claim_request(
    verified: &VerifiedAuth,
    config: &ServerConfig,
    arbiter: &dyn CdnReplayArbiter,
    direct_id: u64,
) -> bool {
    match verified.meta.mode {
        // The HTTP stack delivers each request stream once. H3 stream 0 is valid.
        Mode::Direct => verified.meta.ts_or_stream_id == direct_id,
        Mode::Cdn => {
            arbiter.claim(
                &config.service_id,
                verified.user_id,
                verified.client_nonce,
                verified.meta.ts_or_stream_id,
            ) == ClaimOutcome::Admitted
        }
    }
}

async fn read_grpc_open<R: BatchReceiver>(
    receiver: &mut R,
    config: &ServerConfig,
    mode: Mode,
    version: Version,
) -> io::Result<InitialOpen> {
    receiver.expect_initial_open(open_policy(config));
    read_initial_open(receiver, StreamState::for_http(Role::Server, mode, version)).await
}

async fn read_initial_open<R: BatchReceiver>(
    receiver: &mut R,
    mut state: StreamState,
) -> io::Result<InitialOpen> {
    let item = tokio::time::timeout(crate::TIMEOUT, receiver.next_batch())
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let RecvItem::Batch(events) = item else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "stream ended before receiving OPEN",
        ));
    };
    receiver.check_upload(&events, true)?;
    state.apply_inbound_batch(&events)?;
    let Some(Event::Open(open)) = events.into_iter().next() else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "initial batch missing OPEN"));
    };
    Ok((open, state))
}

type ServerDgramRoutes = Arc<StdMutex<HashMap<u64, DatagramRoute<ServerDgramRoute>>>>;
struct ServerDgramRoute {
    fault: tokio::sync::watch::Sender<bool>,
    state: Arc<SharedStreamState>,
    tx: mpsc::Sender<io::Result<Option<ReadData>>>,
    multi: bool,
}

/// Connection-level state for a shared H3 ingress; only one DATAGRAM receive loop is allowed per connection.
#[derive(Clone)]
pub struct H3Session {
    connection: quinn::Connection,
    routes: ServerDgramRoutes,
    direct: Arc<DirectSession>,
}

impl H3Session {
    pub fn new(connection: quinn::Connection) -> io::Result<Self> {
        let mut exporter = [0u8; crypto::EXPORTER_LEN];
        connection
            .export_keying_material(&mut exporter, crypto::EXPORTER_LABEL, b"")
            .map_err(|_| io::Error::other("QUIC TLS exporter unavailable"))?;
        Ok(Self {
            connection,
            routes: Arc::new(StdMutex::new(HashMap::new())),
            direct: Arc::new(DirectSession::new(exporter)),
        })
    }

    pub async fn read_datagrams(&self) {
        while let Ok(raw) = self.connection.read_datagram().await {
            let Ok((qsid, payload)) = crate::proto::decode_h3_datagram(raw) else {
                self.connection.close(
                    quinn::VarInt::from_u32(crate::proto::H3_DATAGRAM_ERROR),
                    b"invalid HTTP/3 Datagram",
                );
                break;
            };
            let mut routes = self.routes.lock().unwrap();
            let Some(route) = routes
                .get_mut(&qsid)
                .and_then(|route| route.resolve(&self.connection, qsid))
            else {
                continue;
            };
            if route.state.inspect(|state| state.remote_fin) {
                routes.remove(&qsid);
                continue;
            }
            if crate::proto::validate_packet(&payload, route.multi, false).is_err() {
                let _ = route.fault.send(true);
                routes.remove(&qsid);
            } else {
                let _ = route.tx.try_send(Ok(Some(payload.into())));
            }
        }
    }
}

pub struct H3Route {
    _permit: Permit,
}

struct H3DgramContext {
    enabled: bool,
    connection: quinn::Connection,
    qsid: u64,
    routes: ServerDgramRoutes,
}

struct ServerDgramRouteGuard {
    fault: crate::grpc::DatagramFault,
    routes: ServerDgramRoutes,
    qsid: u64,
}
impl Drop for ServerDgramRouteGuard {
    fn drop(&mut self) {
        self.routes.lock().unwrap().remove(&self.qsid);
    }
}

const DIAL_TIMEOUT_DETAIL: &str = "target resolution or dial exceeded overall deadline";

enum ServerWriteCmd {
    OpenOk {
        batch: Vec<Event>,
        initial_data: Option<Bytes>,
        datagram_grant: Option<tokio::sync::oneshot::Sender<()>>,
    },
    Batch(Vec<Event>),
    PreparedData(PreparedData, Option<Bytes>),
    /// Pre-encoded single DATA wire frame once Direct opening protection ends and shaping budget is exhausted (avoids an extra copy and Vec allocation).
    /// Raw-stream TCP bytes requiring no framing.
    RawData(Bytes),
    /// Downlink UDP datagram carrying its enqueue timestamp to check local sojourn expiry before writing to the reliable stream (§6.2.1).
    Datagram(Bytes, Instant),
    DatagramFin,
    FinishTrailers,
}

#[allow(clippy::too_many_arguments)]
async fn serve_cable_flow<R: BatchReceiver, W: ServerBatchSender>(
    open: OpenRequest,
    mut initial_state: StreamState,
    peer: SocketAddr,
    local: SocketAddr,
    dial_timeout: Duration,
    udp_stats: Arc<crate::UdpQueueStats>,
    h3_dgram: Option<H3DgramContext>,
    accepted: mpsc::Sender<Accepted>,
    mut receiver: R,
    mut sender: W,
    user_id: [u8; 16],
    record_size_kib: u32,
    feedback: Arc<ServerFeedback>,
) {
    // Authentication has claimed this request. Admit its sole OPEN.
    if inbound::users::authorize_uuid(&user_id).is_err() {
        reject_open(&mut sender, &mut receiver, CableStatus::AuthRevoked).await;
        return;
    }
    if feedback.is_draining() {
        reject_open(&mut sender, &mut receiver, CableStatus::Draining).await;
        return;
    }
    // The client can switch its upload after verifying the Direct proof,
    // including during a pending dial if the headers were sent eagerly.
    initial_state.proof_ready = initial_state.direct_http_proof();
    let raw_tcp = initial_state.uses_raw();
    let is_udp = open.mode.is_udp();
    let multi_udp = open.mode.is_multi_udp();
    let state = Arc::new(SharedStreamState::new(initial_state));
    let timer = Arc::new(StdMutex::new(StreamTimer::start()));
    let load_hint = Arc::new(std::sync::atomic::AtomicU32::new(u32::MAX));
    let shaping = Arc::new(StdMutex::new(crate::ShapingState::new(
        crate::ShapingConfig::default(),
    )));
    let (tx_w, mut rx_w) = open.mode.write_channel::<ServerWriteCmd>();
    let (tx_r, rx_r) = open.mode.read_channel::<io::Result<Option<ReadData>>>();
    let (abort_tx, mut abort_w) = crate::grpc::DatagramFault::channel();
    let mut abort_r = abort_w.clone();
    let (outbound_done_tx, mut outbound_done_r) = crate::grpc::DatagramFault::channel();
    let mut writer_done = outbound_done_r.clone();
    let (terminal_tx, mut terminal_rx) = tokio::sync::oneshot::channel();
    let framed_tcp = !raw_tcp && !is_udp;
    let mut fault = crate::grpc::DatagramFault::default();
    // Keep the rejection route alive through any transfer of the raw reader.
    let mut _unsupported = None;
    let h3_dgram_tx = h3_dgram.and_then(|ctx| {
        if !ctx.enabled {
            ctx.routes
                .lock()
                .unwrap()
                .insert(ctx.qsid, DatagramRoute::Unsupported(state.clone()));
            _unsupported = Some(ServerDgramRouteGuard {
                fault: Default::default(),
                routes: ctx.routes,
                qsid: ctx.qsid,
            });
            return None;
        }
        let (tx, rx) = crate::grpc::DatagramFault::channel();
        fault = rx.clone();
        Some((
            ctx,
            ServerDgramRoute {
                fault: tx,
                state: state.clone(),
                tx: tx_r.clone(),
                multi: multi_udp,
            },
            rx,
        ))
    });

    // Independent overall deadline for target resolution and dialing (covers empty and full pre-dial queues without 5s false kills, §6.3).
    let dial_deadline = tokio::time::Instant::now() + dial_timeout;
    let (timeout_tx, timeout_rx) = tokio::sync::oneshot::channel();
    let mut upload_marked = false;

    // Single writer task serializing all downlink events and trailers.
    let state_w = state.clone();
    // Cancel both pumps together with the flow on abnormal carrier closure or auth revocation.
    let mut pumps = JoinSet::new();
    let timer_w = timer.clone();
    let feedback_w = feedback.clone();
    let load_hint_w = load_hint.clone();
    let write_pump = move |reader: tokio::task::AbortHandle| async move {
        struct OutboundDone(tokio::sync::watch::Sender<bool>);
        impl Drop for OutboundDone {
            fn drop(&mut self) {
                let _ = self.0.send(true);
            }
        }
        async fn run_or_cancel<T>(
            abort_w: &mut crate::grpc::DatagramFault,
            fut: impl Future<Output = io::Result<T>>,
        ) -> Option<io::Result<T>> {
            tokio::select! {
                biased;
                _ = abort_w.wait() => None,
                res = fut => Some(res),
            }
        }

        let _outbound_done = OutboundDone(outbound_done_tx);
        let mut opening = Some(timeout_tx);
        let mut pending_cmd: Option<ServerWriteCmd> = None;
        loop {
            let cmd = if opening.is_some() {
                tokio::select! {
                    biased;
                    _ = abort_w.wait() => {
                        sender.cancel();
                        return;
                    }
                    res = tokio::time::timeout_at(
                        dial_deadline,
                        next_command(&mut pending_cmd, &mut rx_w),
                    ) => match res {
                        Ok(cmd) => {
                            if state_w.inspect(|s| s.phase != Phase::Opening) {
                                opening.take();
                            }
                            cmd
                        }
                        Err(_) => {
                            let signal = opening.take().unwrap();
                            // Resolve a concurrent OPEN_OK / rejection under the same
                            // state lock. Only the winner may submit its response.
                            let timeout = state_w.update(|state| {
                                if state.phase != Phase::Opening {
                                    return None;
                                }
                                let (summary, resolved_family) = {
                                    let timer = timer_w.lock().unwrap();
                                    (timer.snapshot(true), timer.resolved_family())
                                };
                                let batch = vec![
                                    Event::Timing(Box::new(summary)),
                                    Event::OpenError {
                                        code: CableStatus::TimedOut,
                                        no_target_attempt: false,
                                        load_hint: read_load_hint(&load_hint_w),
                                        server_flags: feedback_w.response_flags(resolved_family),
                                    },
                                ];
                                state.apply_outbound_batch(&batch).ok().map(|()| batch)
                            });
                            if let Some(batch) = timeout {
                                let _ = signal.send(());
                                if framed_tcp {
                                    if write_terminal(&mut sender, &batch).await {
                                        let _ = terminal_tx.send(());
                                    }
                                    return;
                                }
                                match run_or_cancel(&mut abort_w, sender.send_batch(&batch)).await {
                                    Some(Ok(())) => {
                                        if run_or_cancel(&mut abort_w, sender.finish_trailers())
                                            .await
                                            .is_none()
                                        {
                                            sender.cancel();
                                        }
                                    }
                                    Some(Err(_)) => {}
                                    None => sender.cancel(),
                                }
                                reader.abort();
                                return;
                            }
                            continue;
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = abort_w.wait() => {
                        sender.cancel();
                        return;
                    }
                    cmd = next_command(&mut pending_cmd, &mut rx_w) => cmd,
                }
            };
            let Some(cmd) = cmd else { break };
            match cmd {
                ServerWriteCmd::PreparedData(data, padding) => {
                    match run_or_cancel(&mut abort_w, sender.send_prepared_data(data, padding))
                        .await
                    {
                        Some(Ok(())) => {}
                        Some(Err(_)) => break,
                        None => {
                            sender.cancel();
                            return;
                        }
                    }
                }
                ServerWriteCmd::OpenOk {
                    batch,
                    initial_data,
                    datagram_grant,
                } => {
                    match run_or_cancel(
                        &mut abort_w,
                        sender.send_open_ok(&batch, initial_data, raw_tcp),
                    )
                    .await
                    {
                        Some(Ok(())) => {
                            if let Some(grant) = datagram_grant {
                                let _ = grant.send(());
                            }
                        }
                        Some(Err(_)) => break,
                        None => {
                            sender.cancel();
                            return;
                        }
                    }
                }
                ServerWriteCmd::Batch(events) => {
                    if framed_tcp && events.iter().any(|event| {
                        matches!(event, Event::OpenError { .. } | Event::Abort { .. })
                    }) {
                        if write_terminal(&mut sender, &events).await {
                            let _ = terminal_tx.send(());
                        }
                        return;
                    }
                    match run_or_cancel(&mut abort_w, sender.send_batch(&events)).await {
                        Some(Ok(())) => {}
                        Some(Err(_)) => break,
                        None => {
                            sender.cancel();
                            return;
                        }
                    }
                    if raw_tcp && matches!(events.last(), Some(Event::Fin)) {
                        // send_batch already sent the final trailers. The request
                        // direction keeps its own lifetime until EOF or cancellation.
                        break;
                    }
                }
                ServerWriteCmd::RawData(data) => {
                    match run_or_cancel(&mut abort_w, sender.send_raw_data(data)).await {
                        Some(Ok(())) => {}
                        Some(Err(_)) => break,
                        None => {
                            sender.cancel();
                            return;
                        }
                    }
                }
                ServerWriteCmd::Datagram(pkt, enqueued_at) => {
                    let sojourn = enqueued_at.elapsed();
                    if sojourn > UDP_MAX_SOJOURN {
                        udp_stats.record_downlink(sojourn, true);
                        continue;
                    }
                    udp_stats.record_downlink(sojourn, false);
                    let allow_batch = state_w.inspect(|s| s.phase == Phase::Established);
                    let (batch, _) = datagram::collect(
                        pkt,
                        multi_udp,
                        allow_batch,
                        &mut rx_w,
                        &mut pending_cmd,
                        |cmd| match cmd {
                            ServerWriteCmd::Datagram(bytes, at) => Some((bytes, *at)),
                            _ => None,
                        },
                        |elapsed, expired| udp_stats.record_downlink(elapsed, expired),
                    );
                    if state_w.apply_outbound_batch(&batch).is_err() {
                        break;
                    }
                    match run_or_cancel(&mut abort_w, sender.send_batch(&batch)).await {
                        Some(Ok(())) => {}
                        Some(Err(_)) => break,
                        None => {
                            sender.cancel();
                            return;
                        }
                    }
                }
                ServerWriteCmd::DatagramFin => {
                    // Queue the FIN behind all pending datagrams before changing the send state.
                    let batch = [Event::Fin];
                    if state_w.apply_outbound_batch(&batch).is_err() {
                        break;
                    }
                    match run_or_cancel(&mut abort_w, sender.send_batch(&batch)).await {
                        Some(Ok(())) => {}
                        Some(Err(_)) => break,
                        None => {
                            sender.cancel();
                            return;
                        }
                    }
                    if state_w.inspect(|st| st.remote_fin) {
                        if run_or_cancel(&mut abort_w, sender.finish_trailers())
                            .await
                            .is_none()
                        {
                            sender.cancel();
                        }
                        break;
                    }
                }
                ServerWriteCmd::FinishTrailers => {
                    if framed_tcp && state_w.inspect(|s| s.phase == Phase::Aborted) {
                        if matches!(tokio::time::timeout(crate::TIMEOUT, sender.finish_trailers()).await, Ok(Ok(()))) {
                            let _ = terminal_tx.send(());
                        } else {
                            sender.cancel();
                        }
                        return;
                    }
                    if run_or_cancel(&mut abort_w, sender.finish_trailers())
                        .await
                        .is_none()
                    {
                        sender.cancel();
                    }
                    break;
                }
            }
        }
    };

    // The reader task keeps draining subsequent peer events and validates transport EOF after FIN.
    let state_r = state.clone();
    let timer_r = timer.clone();
    let mut tx_w_r = Some(tx_w.clone());
    let established_notify = Arc::new(tokio::sync::Notify::new());
    let established_r = established_notify.clone();
    let raw_slot = raw_tcp.then(|| Arc::new(StdMutex::new(ServerRawSlot::default())));
    let raw_owner = raw_slot
        .as_ref()
        .map(|slot| ServerRawOwner(Arc::downgrade(slot)));
    let (raw_handoff, raw_finished) = match &raw_slot {
        Some(slot) => {
            let (done, finished) = tokio::sync::oneshot::channel();
            (Some((Arc::downgrade(slot), done)), Some(finished))
        }
        None => (None, None),
    };

    let abort_r_tx = abort_tx.clone();
    let read_task = pumps.spawn(async move {
        let mut transport = Some(receiver);
        let terminal_state = state_r.clone();
        let read = async {
            let receiver = transport.as_mut().unwrap();
            let mut opening = true;
            let fault: Option<io::Error> = 'read: loop {
                let next_res = if raw_tcp {
                    loop {
                        let (phase, switched) = state_r
                            .inspect(|state| (state.phase, state.remote_raw && !state.remote_fin));
                        if phase == Phase::Established && switched {
                            if let Some((weak, done)) = raw_handoff
                                && let Some(slot) = weak.upgrade()
                            {
                                let mut slot = slot.lock().unwrap();
                                if !slot.revoked {
                                    slot.active = Some(ServerRawActive {
                                        reader: DirectRawReader::new(transport.take().unwrap(), state_r),
                                        _done: done,
                                    });
                                }
                            }
                            // Closing tx_r lets AsyncRead drain earlier pre-open messages
                            // before polling this exact receiver.
                            return;
                        }
                        tokio::select! {
                            biased;
                            _ = abort_r.wait() => {
                                receiver.cancel_inbound();
                                return;
                            }
                            res = receiver.next_batch() => break res,
                            _ = tx_r.closed() => {
                                drop(tx_w_r.take());
                                if state_r.is_unframed_abort() {
                                    receiver.cancel_inbound();
                                } else {
                                    outbound_done_r.wait().await;
                                }
                                return;
                            }
                            _ = established_r.notified(), if phase == Phase::Opening => continue,
                        }
                    }
                } else if is_udp {
                    tokio::select! {
                        biased;
                        _ = abort_r.wait() => {
                            receiver.cancel_inbound();
                            return;
                        }
                        _ = tx_r.closed() => {
                            drop(tx_w_r.take());
                            outbound_done_r.wait().await;
                            return;
                        }
                        result = receiver.next_batch() => result,
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = abort_r.wait() => {
                            receiver.cancel_inbound();
                            return;
                        }
                        result = receiver.next_batch() => result,
                    }
                };
                match next_res {
                    Ok(RecvItem::AeadEnd) => {
                        let result = state_r
                            .update(StreamState::end_aead)
                            .and_then(|raw| if raw { receiver.enter_raw() } else { Ok(()) });
                        if let Err(error) = result {
                            break 'read Some(error);
                        }
                    }
                    Ok(RecvItem::RawData(data)) => {
                        let phase = match state_r.apply_inbound_raw_data() {
                            Ok(phase) => phase,
                            Err(error) => break 'read Some(error),
                        };
                        if phase == Phase::Opening
                            && let Err(error) = receiver.check_early_raw(data.len())
                        {
                            break 'read Some(error);
                        }
                        if !upload_marked {
                            timer_r.lock().unwrap().mark_upload();
                            upload_marked = true;
                        }
                        if tx_r.send(Ok(Some(data))).await.is_err() {
                            return;
                        }
                    }
                    Ok(RecvItem::Batch(events)) => {
                        // Check before applying FIN or ABORT, which can change the phase.
                        if opening {
                            opening = state_r.inspect(|st| st.phase == Phase::Opening);
                        }
                        // A clean Raw EOF is delivered as a synthetic FIN. It is
                        // not a new encoded record and has no pre-open charge.
                        if opening && state_r.inspect(|st| st.remote_raw) {
                            debug_assert!(matches!(events.as_slice(), [Event::Fin]));
                        } else if let Err(err) = receiver.check_upload(&events, opening) {
                            break 'read Some(err);
                        }
                        let phase = match state_r.apply_inbound_batch(&events) {
                            Ok(phase) => phase,
                            Err(err) => break 'read Some(err),
                        };
                        for ev in events {
                            match ev {
                                Event::Data(b) | Event::Datagram(b) | Event::MultiDatagram(b) => {
                                    if !upload_marked {
                                        timer_r.lock().unwrap().mark_upload();
                                        upload_marked = true;
                                    }
                                    if tx_r.send(Ok(Some(b.into()))).await.is_err() {
                                        return;
                                    }
                                }
                                Event::Fin => {
                                    let _ = tx_r.send(Ok(None)).await;
                                    if phase == Phase::Closed
                                        && let Some(tx) = tx_w_r.take()
                                    {
                                        let _ = tx.send(ServerWriteCmd::FinishTrailers).await;
                                    }
                                }
                                Event::Abort { code } => {
                                    if framed_tcp {
                                        // A concurrent local ABORT already owns the trailer.
                                        if state_r.is_unframed_abort()
                                            && let Some(tx) = tx_w_r.take()
                                        {
                                            let _ = tx.send(ServerWriteCmd::FinishTrailers).await;
                                        }
                                        let _ = tx_r.try_send(Err(code.aborted()));
                                        return;
                                    }
                                    let _ = tx_r.send(Err(code.aborted())).await;
                                    return;
                                }
                                Event::Padding(_) => {}
                                _ => {}
                            }
                        }
                    }
                    Ok(RecvItem::Eof { trailers_ok }) => {
                        let res = state_r
                            .update(|st| receiver.validate_eof(st, trailers_ok).map(|()| st.phase));
                        match res {
                            Err(err) => break 'read Some(err),
                            Ok(phase) => {
                                let _ = tx_r.send(Ok(None)).await;
                                if phase == Phase::Closed
                                    && let Some(tx) = tx_w_r.take()
                                {
                                    let _ = tx.send(ServerWriteCmd::FinishTrailers).await;
                                }
                            }
                        }
                        break 'read None;
                    }
                    Err(err) => break 'read Some(err),
                }
            };
            if let Some(err) = fault {
                if state_r.abort_unless_closing_outbound() {
                    receiver.cancel_inbound();
                    let _ = abort_r_tx.send(true);
                    let _ = tx_r.try_send(Err(err));
                } else {
                    drop(tx_w_r.take());
                    outbound_done_r.wait().await;
                }
            }
        };
        if !framed_tcp {
            return read.await;
        }
        // Race the whole reader, including blocked queue sends. A normal pair
        // of FINs still needs transport EOF validation and the WSS close reply.
        {
            tokio::pin!(read);
            tokio::select! {
                biased;
                _ = writer_done.wait() => {
                    if terminal_state.inspect(|s| s.phase == Phase::Closed && s.local_fin) {
                        return read.await;
                    }
                }
                _ = &mut read => {
                    if !terminal_state.inspect(|s| {
                        s.phase == Phase::Aborted || (s.phase == Phase::Closed && !s.local_fin)
                    }) {
                        return;
                    }
                    writer_done.wait().await;
                }
            }
        }
        if terminal_rx.try_recv().is_ok() && let Some(receiver) = transport.as_mut() {
            receiver.finish_terminal().await;
        }
    });

    pumps.spawn(write_pump(read_task));

    let stream_shaping = (!raw_tcp && open.mode.is_tcp()).then(|| shaping.clone());
    let responder = Box::new(CableResponder {
        state: state.clone(),
        timer: timer.clone(),
        shaping,
        tx_w: tx_w.clone(),
        established_notify: established_notify.clone(),
        last_error: StdMutex::new(None),
        initial_download: StdMutex::new(None),
        feedback: feedback.clone(),
        load_hint: load_hint.clone(),
    });
    let writer = tx_w.clone();
    let req = match open.mode {
        FlowMode::Tcp | FlowMode::TcpChunked => {
            let stream: BoxStream = Box::new(ServerTcpStream {
                state: state.clone(),
                timer: timer.clone(),
                shaping: stream_shaping,
                tx_w,
                abort_tx: Some(abort_tx),
                rx_r: Some(rx_r),
                raw_slot,
                opening_timeout: Some(timeout_rx),
                read_chunk: ReadData::default(),
                eof: false,
                shutdown_stage: ShutdownStage::Open,
                reserve_fut: None,
                raw_stream: raw_tcp,
                download_marked: false,
                shaping_done: raw_tcp,
                record_size: record_size_kib.clamp(1, 128) as usize * 1024,
            });
            let auth = inbound::users::authorization();
            Accepted {
                timing: None,
                stream,
                request: Request {
                    authorization: auth,
                    user_id: None,
                    target: open.target,
                    protocol: inbound::InboundProtocol::CageCable,
                    kind: Kind::Tcp {
                        initial_upload: Vec::new(),
                        completion: Completion::Bidirectional,
                    },
                    responder,
                },
                peer,
                local,
            }
        }
        FlowMode::UdpFixed | FlowMode::UdpMulti => {
            let target = open.target.clone();
            let acceptor = Box::new(CableUdpAcceptor {
                state: state.clone(),
                tx_w,
                abort_tx,
                rx_r: StdMutex::new(Some(rx_r)),
                target: target.clone(),
                established_notify: established_notify.clone(),
                h3_dgram: h3_dgram_tx,
                timer: timer.clone(),
                feedback,
                load_hint,
            });
            Accepted {
                timing: None,
                stream: Box::new(tokio::io::empty()),
                request: Request {
                    authorization: None,
                    user_id: None,
                    target,
                    protocol: inbound::InboundProtocol::CageCable,
                    kind: Kind::Datagrams(acceptor),
                    responder,
                },
                peer,
                local,
            }
        }
    };
    // Dropping the publish future also drops its request if admission closes.
    let publish = async {
        if let Ok(permit) = accepted.reserve().await
            && state.inspect(|s| s.phase == Phase::Opening)
        {
            permit.send(req);
        }
    };
    tokio::select! {
        biased;
        _ = writer.closed() => {},
        () = publish => {},
    }
    drop(writer);

    if is_udp {
        tokio::select! {
            _ = fault.wait() => pumps.abort_all(),
            _ = async { while pumps.join_next().await.is_some() {} } => {}
        }
        return;
    }
    while pumps.join_next().await.is_some() {}
    if let Some(finished) = raw_finished {
        let _ = finished.await;
    }
    drop(raw_owner);
}

struct CableResponder {
    state: Arc<SharedStreamState>,
    timer: Arc<StdMutex<StreamTimer>>,
    shaping: Arc<StdMutex<crate::ShapingState>>,
    tx_w: mpsc::Sender<ServerWriteCmd>,
    established_notify: Arc<tokio::sync::Notify>,
    last_error: StdMutex<Option<(CableStatus, bool)>>,
    initial_download: StdMutex<Option<Bytes>>,
    feedback: Arc<ServerFeedback>,
    load_hint: Arc<std::sync::atomic::AtomicU32>,
}

fn read_load_hint(load_hint: &std::sync::atomic::AtomicU32) -> Option<u8> {
    u8::try_from(load_hint.load(std::sync::atomic::Ordering::Relaxed)).ok()
}

impl Responder for CableResponder {
    fn supports_first_packet(&self) -> bool {
        true
    }
    fn connected_with_initial_download<'a>(
        &'a self,
        stream: &'a mut dyn outbound::Stream,
        _local: Option<SocketAddr>,
        download: Vec<u8>,
    ) -> Io<'a, ()> {
        if !download.is_empty() {
            *self.initial_download.lock().unwrap() = Some(Bytes::from(download));
        }
        self.respond(stream, Outcome::Connected)
    }
    fn report_load_hint(&self, hint: u32) {
        self.load_hint
            .store(hint.min(255), std::sync::atomic::Ordering::Relaxed);
    }
    fn wants_tcp_dial_report(&self) -> bool {
        true
    }
    fn tcp_dial_report(&self, report: inbound::TcpDialReport) {
        self.timer.lock().unwrap().set_dial(report);
    }
    fn proxy_unavailable<'a>(&'a self, stream: &'a mut dyn outbound::Stream) -> Io<'a, ()> {
        *self.last_error.lock().unwrap() = Some((CableStatus::ProxyFailed, true));
        self.respond(stream, Outcome::Failed)
    }

    fn reject_overload<'a>(&'a self, stream: &'a mut dyn outbound::Stream) -> Io<'a, ()> {
        *self.last_error.lock().unwrap() = Some((CableStatus::QuotaExceeded, true));
        self.respond(stream, Outcome::Failed)
    }

    fn connect_failed<'a>(
        &'a self,
        stream: &'a mut dyn outbound::Stream,
        kind: io::ErrorKind,
    ) -> Io<'a, ()> {
        self.last_error
            .lock()
            .unwrap()
            .get_or_insert_with(|| (CableStatus::from_connect_error(kind), false));
        self.respond(stream, Outcome::Failed)
    }

    fn report(&self, event: outbound::link::Event) -> Io<'_, ()> {
        if let Some(err) = event.error() {
            let code = CableStatus::from_connect_error(err.kind());
            *self.last_error.lock().unwrap() = Some((code, false));
        }
        Box::pin(async { Ok(()) })
    }

    fn respond<'a>(
        &'a self,
        _stream: &'a mut dyn outbound::Stream,
        outcome: Outcome,
    ) -> Io<'a, ()> {
        Box::pin(async move {
            match outcome {
                Outcome::Connected => {
                    let download = self.initial_download.lock().unwrap().take();
                    let (summary, resolved_family) = {
                        let mut t = self.timer.lock().unwrap();
                        t.mark_connected();
                        if download.is_some() {
                            t.mark_download();
                        }
                        (t.snapshot(false), t.resolved_family())
                    };
                    let raw_tcp = self.state.inspect(StreamState::uses_raw);
                    let ok = crate::proto::OpenOk {
                        capabilities: 0,
                        load_hint: read_load_hint(&self.load_hint),
                        server_flags: self.feedback.response_flags(resolved_family),
                    };
                    let mut batch = vec![Event::OpenOk(ok), Event::Timing(Box::new(summary))];
                    if let Some(pad) = self.shaping.lock().unwrap().next_padding(0) {
                        batch.push(Event::Padding(pad));
                    }
                    self.state.apply_outbound_batch(&batch)?;
                    let initial_data = download.filter(|bytes| !bytes.is_empty());
                    if initial_data.is_some() {
                        if raw_tcp {
                            self.state.apply_outbound_raw_data()?;
                        } else {
                            self.state.apply_outbound_data()?;
                        }
                    }
                    self.established_notify.notify_one();
                    self.tx_w
                        .send(ServerWriteCmd::OpenOk {
                            batch,
                            initial_data,
                            datagram_grant: None,
                        })
                        .await
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    Ok(())
                }
                Outcome::Rejected | Outcome::Failed => {
                    let (code, no_target_attempt) = if matches!(outcome, Outcome::Rejected) {
                        (CableStatus::PolicyDenied, false)
                    } else {
                        self.last_error
                            .lock()
                            .unwrap()
                            .take()
                            .unwrap_or((CableStatus::ProxyFailed, false))
                    };
                    let (summary, resolved_family) = {
                        let timer = self.timer.lock().unwrap();
                        (timer.snapshot(true), timer.resolved_family())
                    };
                    let pad = Bytes::from_static(&[0u8; 96]);
                    let batch = vec![
                        Event::Timing(Box::new(summary)),
                        Event::OpenError {
                            code,
                            no_target_attempt,
                            load_hint: read_load_hint(&self.load_hint),
                            server_flags: self.feedback.response_flags(resolved_family),
                        },
                        Event::Padding(pad),
                    ];
                    self.state.apply_outbound_batch(&batch)?;
                    let _ = self.tx_w.send(ServerWriteCmd::Batch(batch)).await;
                    let _ = self.tx_w.send(ServerWriteCmd::FinishTrailers).await;
                    Ok(())
                }
            }
        })
    }
}

type ReserveServerWrite = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<ServerWriteCmd>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownStage {
    Open,
    NeedTrailers,
    Done,
}

struct ServerRawActive {
    reader: DirectRawReader,
    _done: tokio::sync::oneshot::Sender<()>,
}

#[derive(Default)]
struct ServerRawSlot {
    revoked: bool,
    active: Option<ServerRawActive>,
    waker: Option<std::task::Waker>,
}

impl ServerRawSlot {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<usize>> {
        let Some(active) = &mut self.active else {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        };
        match active.reader.poll_read(cx, buf) {
            Poll::Pending => {
                self.waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(Ok(copied)) if copied != 0 => Poll::Ready(Ok(copied)),
            terminal => {
                self.active = None;
                terminal
            }
        }
    }
}

/// The admission/authorization scope can be cancelled while the application
/// holds an idle stream. Revoke the transport immediately and wake any reader.
struct ServerRawOwner(std::sync::Weak<StdMutex<ServerRawSlot>>);

impl Drop for ServerRawOwner {
    fn drop(&mut self) {
        if let Some(slot) = self.0.upgrade() {
            let (active, waker) = {
                let mut slot = slot.lock().unwrap();
                slot.revoked = true;
                (slot.active.take(), slot.waker.take())
            };
            drop(active);
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

struct ServerTcpStream {
    state: Arc<SharedStreamState>,
    timer: Arc<StdMutex<StreamTimer>>,
    shaping: Option<Arc<StdMutex<crate::ShapingState>>>,
    tx_w: mpsc::Sender<ServerWriteCmd>,
    abort_tx: Option<tokio::sync::watch::Sender<bool>>,
    rx_r: Option<mpsc::Receiver<io::Result<Option<ReadData>>>>,
    raw_slot: Option<Arc<StdMutex<ServerRawSlot>>>,
    opening_timeout: Option<tokio::sync::oneshot::Receiver<()>>,
    read_chunk: ReadData,
    eof: bool,
    shutdown_stage: ShutdownStage,
    reserve_fut: Option<ReserveServerWrite>,
    raw_stream: bool,
    download_marked: bool,
    shaping_done: bool,
    record_size: usize,
}

impl Drop for ServerTcpStream {
    fn drop(&mut self) {
        if self.shutdown_stage == ShutdownStage::Open {
            if self.raw_stream && self.state.inspect(|st| st.local_raw) {
                self.state.abort();
                if let Some(abort) = self.abort_tx.take() {
                    let _ = abort.send(true);
                }
                return;
            }
            let phase = self.state.inspect(|st| st.phase);
            if matches!(phase, Phase::Opening | Phase::Established) {
                let abort = Event::Abort {
                    code: CableStatus::Reset,
                };
                let batch = vec![
                    Event::Timing(Box::new(self.timer.lock().unwrap().snapshot(true))),
                    abort,
                ];
                let _ = self.state.apply_outbound_batch(&batch);
                match self.tx_w.try_send(ServerWriteCmd::Batch(batch)) {
                    Ok(()) => {
                        let trailers_queued =
                            self.tx_w.try_send(ServerWriteCmd::FinishTrailers).is_ok();
                        if !self.tx_w.is_closed()
                            && let Ok(handle) = tokio::runtime::Handle::try_current()
                        {
                            let tx_w = self.tx_w.clone();
                            let abort_tx = self.abort_tx.take();
                            handle.spawn(async move {
                                let sent = tokio::time::timeout(crate::TIMEOUT, async {
                                    if !trailers_queued {
                                        let _ = tx_w.send(ServerWriteCmd::FinishTrailers).await;
                                    }
                                    tx_w.closed().await;
                                })
                                .await;
                                if sent.is_err()
                                    && let Some(abort) = abort_tx
                                {
                                    let _ = abort.send(true);
                                }
                            });
                        }
                    }
                    Err(mpsc::error::TrySendError::Full(cmd)) => {
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            let tx_w = self.tx_w.clone();
                            let abort_tx = self.abort_tx.take();
                            handle.spawn(async move {
                                let sent = tokio::time::timeout(crate::TIMEOUT, async {
                                    if tx_w.send(cmd).await.is_ok() {
                                        let _ = tx_w.send(ServerWriteCmd::FinishTrailers).await;
                                    }
                                    tx_w.closed().await;
                                })
                                .await;
                                if sent.is_err()
                                    && let Some(abort) = abort_tx
                                {
                                    let _ = abort.send(true);
                                }
                            });
                        } else if let Some(abort) = self.abort_tx.take() {
                            let _ = abort.send(true);
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }
    }
}

impl AsyncRead for ServerTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(signal) = self.opening_timeout.as_mut()
            && let Poll::Ready(result) = Pin::new(signal).poll(cx)
        {
            self.opening_timeout = None;
            if result.is_ok() {
                self.eof = true;
                self.read_chunk = ReadData::default();
                self.rx_r = None;
                self.raw_slot = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    DIAL_TIMEOUT_DETAIL,
                )));
            }
        }
        loop {
            if !self.read_chunk.is_empty() {
                self.read_chunk.read_into(buf);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if let Some(rx) = self.rx_r.as_mut() {
                match std::task::ready!(rx.poll_recv(cx)) {
                    Some(Err(error)) => return Poll::Ready(Err(error)),
                    Some(Ok(Some(data))) => self.read_chunk = data,
                    Some(Ok(None)) => {
                        self.eof = true;
                        self.raw_slot = None;
                        return Poll::Ready(Ok(()));
                    }
                    None => self.rx_r = None,
                }
                continue;
            }
            let terminal = if let Some(slot) = &self.raw_slot {
                match std::task::ready!(slot.lock().unwrap().poll_read(cx, buf)) {
                    Ok(0) => Ok(()),
                    Ok(_) => return Poll::Ready(Ok(())),
                    Err(error) => Err(error),
                }
            } else if self
                .state
                .inspect(|s| s.remote_fin && s.phase != Phase::Aborted)
            {
                Ok(())
            } else {
                Err(io::ErrorKind::ConnectionAborted.into())
            };
            self.eof = true;
            self.raw_slot = None;
            return Poll::Ready(terminal);
        }
    }
}

impl AsyncWrite for ServerTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shutdown_stage != ShutdownStage::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // Reserve a channel slot first (parked via Tokio mpsc semaphore wakeups to prevent 100% CPU spinning under lossy-network backpressure).
        let permit = loop {
            match self.reserve_fut.as_mut() {
                Some(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(p)) => {
                        self.reserve_fut = None;
                        break p;
                    }
                    Poll::Ready(Err(_)) => {
                        self.reserve_fut = None;
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                },
                None => match self.tx_w.clone().try_reserve_owned() {
                    Ok(p) => break p,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        self.reserve_fut = Some(Box::pin(self.tx_w.clone().reserve_owned()));
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                },
            }
        };
        let n = bytes.len().min(self.record_size);
        if !self.raw_stream && !self.download_marked {
            self.timer.lock().unwrap().mark_download();
            self.download_marked = true;
        }
        if self.raw_stream {
            self.state.apply_outbound_raw_data()?;
            permit.send(ServerWriteCmd::RawData(Bytes::copy_from_slice(&bytes[..n])));
            return Poll::Ready(Ok(n));
        }
        let pad = if self.shaping_done {
            None
        } else if let Some(shaping) = &self.shaping {
            let (pad, exhausted) = {
                let mut sh = shaping.lock().unwrap();
                let pad = sh.next_padding(n);
                (pad, sh.is_exhausted())
            };
            if exhausted {
                self.shaping_done = true;
            }
            pad
        } else {
            self.shaping_done = true;
            None
        };
        self.state.apply_outbound_data()?;
        permit.send(ServerWriteCmd::PreparedData(
            PreparedData::new(&bytes[..n])?,
            pad,
        ));
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.shutdown_stage {
                ShutdownStage::Done => return Poll::Ready(Ok(())),
                ShutdownStage::Open => {
                    let permit = match self.reserve_fut.as_mut() {
                        Some(fut) => match fut.as_mut().poll(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(p)) => {
                                self.reserve_fut = None;
                                p
                            }
                            Poll::Ready(Err(_)) => {
                                self.reserve_fut = None;
                                self.shutdown_stage = ShutdownStage::Done;
                                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                            }
                        },
                        None => match self.tx_w.clone().try_reserve_owned() {
                            Ok(p) => p,
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                self.reserve_fut =
                                    Some(Box::pin(self.tx_w.clone().reserve_owned()));
                                continue;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                self.shutdown_stage = ShutdownStage::Done;
                                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                            }
                        },
                    };
                    let batch = if self.raw_stream {
                        vec![Event::Fin]
                    } else {
                        vec![
                            Event::Timing(Box::new(self.timer.lock().unwrap().snapshot(true))),
                            Event::Fin,
                        ]
                    };
                    let closed = self.state.update(|st| {
                        if st.apply_outbound_batch(&batch).is_ok() {
                            permit.send(ServerWriteCmd::Batch(batch));
                            st.phase == Phase::Closed
                        } else {
                            false
                        }
                    });
                    // Raw ends the response on downlink EOF. Framed HTTP waits for both FINs.
                    self.shutdown_stage = if closed && !self.raw_stream {
                        ShutdownStage::NeedTrailers
                    } else {
                        ShutdownStage::Done
                    };
                }
                ShutdownStage::NeedTrailers => {
                    let permit = match self.reserve_fut.as_mut() {
                        Some(fut) => match fut.as_mut().poll(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(p)) => {
                                self.reserve_fut = None;
                                p
                            }
                            Poll::Ready(Err(_)) => {
                                self.reserve_fut = None;
                                self.shutdown_stage = ShutdownStage::Done;
                                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                            }
                        },
                        None => match self.tx_w.clone().try_reserve_owned() {
                            Ok(p) => p,
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                self.reserve_fut =
                                    Some(Box::pin(self.tx_w.clone().reserve_owned()));
                                continue;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                self.shutdown_stage = ShutdownStage::Done;
                                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                            }
                        },
                    };
                    permit.send(ServerWriteCmd::FinishTrailers);
                    self.shutdown_stage = ShutdownStage::Done;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

struct CableUdpAcceptor {
    timer: Arc<StdMutex<StreamTimer>>,
    feedback: Arc<ServerFeedback>,
    load_hint: Arc<std::sync::atomic::AtomicU32>,
    state: Arc<SharedStreamState>,
    tx_w: mpsc::Sender<ServerWriteCmd>,
    abort_tx: tokio::sync::watch::Sender<bool>,
    rx_r: StdMutex<Option<mpsc::Receiver<io::Result<Option<ReadData>>>>>,
    target: Target,
    established_notify: Arc<tokio::sync::Notify>,
    h3_dgram: Option<(H3DgramContext, ServerDgramRoute, crate::grpc::DatagramFault)>,
}

impl DatagramAcceptor for CableUdpAcceptor {
    fn bind_before_open(&self) -> bool {
        self.target.port != 0
    }

    fn open(
        self: Box<Self>,
        _control: BoxStream,
        context: DatagramContext,
    ) -> Io<'static, Arc<dyn DatagramIngress>> {
        Box::pin(async move {
            let negotiated = if self.h3_dgram.is_some() {
                crate::proto::CAP_H3_DATAGRAM
            } else {
                0
            };
            let (summary, resolved_family) = {
                let mut timer = self.timer.lock().unwrap();
                timer.mark_connected();
                (timer.snapshot(false), timer.resolved_family())
            };
            let ok = crate::proto::OpenOk {
                capabilities: negotiated,
                load_hint: read_load_hint(&self.load_hint),
                server_flags: self.feedback.response_flags(resolved_family),
            };
            let batch = vec![Event::OpenOk(ok), Event::Timing(Box::new(summary))];
            self.state.apply_outbound_batch(&batch)?;
            self.established_notify.notify_waiters();
            // Only enable bidirectional HTTP Datagrams after the writer task has committed OPEN_OK to the reliable stream.
            let (datagram_grant, submitted) = self
                .h3_dgram
                .as_ref()
                .map(|_| tokio::sync::oneshot::channel())
                .unzip();
            self.tx_w
                .send(ServerWriteCmd::OpenOk {
                    batch,
                    initial_data: None,
                    datagram_grant,
                })
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            if let Some(submitted) = submitted {
                submitted.await.map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            let datagrams = self.h3_dgram.map(|(ctx, route, fault)| {
                ctx.routes
                    .lock()
                    .unwrap()
                    .insert(ctx.qsid, DatagramRoute::Active(route));
                tracing::debug!(
                    qsid = ctx.qsid,
                    "Cage Cable server negotiated unreliable QUIC DATAGRAM forwarding for H3 UDP"
                );
                let guard = ServerDgramRouteGuard {
                    fault,
                    routes: ctx.routes,
                    qsid: ctx.qsid,
                };
                (ctx.connection, ctx.qsid, guard)
            });
            let rx_r = self
                .rx_r
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| io::Error::other("UDP receiver already taken"))?;
            Ok(Arc::new(CableUdpIngress {
                state: self.state,
                tx_w: self.tx_w,
                abort_tx: self.abort_tx,
                retired_cleanly: std::sync::atomic::AtomicBool::new(false),
                rx_r: tokio::sync::Mutex::new(rx_r),
                target: self.target,
                local: context.local,
                peer: context.peer,
                h3_dgram: datagrams,
            }) as Arc<dyn DatagramIngress>)
        })
    }
}

struct CableUdpIngress {
    state: Arc<SharedStreamState>,
    tx_w: mpsc::Sender<ServerWriteCmd>,
    abort_tx: tokio::sync::watch::Sender<bool>,
    retired_cleanly: std::sync::atomic::AtomicBool,
    rx_r: tokio::sync::Mutex<mpsc::Receiver<io::Result<Option<ReadData>>>>,
    target: Target,
    local: SocketAddr,
    peer: SocketAddr,
    h3_dgram: Option<(quinn::Connection, u64, ServerDgramRouteGuard)>,
}

impl Drop for CableUdpIngress {
    fn drop(&mut self) {
        if !self
            .retired_cleanly
            .load(std::sync::atomic::Ordering::Acquire)
            && self.state.inspect(|s| s.phase != Phase::Closed)
        {
            let need_fin = self.state.inspect(|s| !s.local_fin);
            let fin_queued = !need_fin || self.tx_w.try_send(ServerWriteCmd::DatagramFin).is_ok();
            let trailers_queued =
                fin_queued && self.tx_w.try_send(ServerWriteCmd::FinishTrailers).is_ok();
            if !self.tx_w.is_closed() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let tx_w = self.tx_w.clone();
                    let abort_tx = self.abort_tx.clone();
                    handle.spawn(async move {
                        let sent = tokio::time::timeout(crate::TIMEOUT, async {
                            if !fin_queued && tx_w.send(ServerWriteCmd::DatagramFin).await.is_err()
                            {
                                return;
                            }
                            if !trailers_queued {
                                let _ = tx_w.send(ServerWriteCmd::FinishTrailers).await;
                            }
                            tx_w.closed().await;
                        })
                        .await;
                        if sent.is_err() {
                            let _ = abort_tx.send(true);
                        }
                    });
                } else {
                    let _ = self.abort_tx.send(true);
                }
            }
        }
    }
}

impl Datagrams for CableUdpIngress {
    fn supports_half_close(&self) -> bool {
        true
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        Box::pin(async move {
            self.tx_w
                .send(ServerWriteCmd::DatagramFin)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            if let Some((_, _, guard)) = &self.h3_dgram {
                guard.routes.lock().unwrap().remove(&guard.qsid);
            }
            if self.state.inspect(|s| s.remote_fin) {
                self.retired_cleanly
                    .store(true, std::sync::atomic::Ordering::Release);
                return Ok(());
            }
            // Idle retirement: drain in-flight datagrams without routing them or resetting the deadline.
            let res = tokio::time::timeout(crate::TIMEOUT, async {
                let mut rx = self.rx_r.lock().await;
                let mut budget = crate::proto::MAX_OUTER_MSG_LEN;
                while let Some(item) = rx.recv().await {
                    let Some(packet) = item? else {
                        return Ok(());
                    };
                    budget = budget
                        .checked_sub(packet.len() + 1)
                        .ok_or(io::ErrorKind::InvalidData)?;
                }
                Err(io::ErrorKind::UnexpectedEof.into())
            })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))
            .and_then(|inner| inner);
            match res {
                Ok(()) => {
                    self.retired_cleanly
                        .store(true, std::sync::atomic::Ordering::Release);
                    Ok(())
                }
                Err(err) => {
                    self.state.abort();
                    let _ = self.abort_tx.send(true);
                    Err(err)
                }
            }
        })
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if payload.len() > crate::proto::MAX_DATAGRAM_LEN {
                return Ok(());
            }
            let packet = if self.target.port == 0 {
                crate::proto::pack_multi_reply(target, payload)?
            } else {
                Bytes::copy_from_slice(payload)
            };
            if self.state.inspect(|st| st.phase) != Phase::Established {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            if let Some((conn, qsid, _)) = &self.h3_dgram {
                match crate::grpc::send_udp(conn, *qsid, &packet, self.target.port == 0)? {
                    crate::grpc::UdpDelivery::Reliable => {}
                    _ => return Ok(()),
                }
            }
            self.tx_w
                .send(ServerWriteCmd::Datagram(packet, Instant::now()))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut receiver = self.rx_r.lock().await;
            let message = if let Some((connection, _, guard)) = &self.h3_dgram {
                let mut fault = guard.fault.clone();
                tokio::select! {
                    biased;
                    _ = fault.wait() => return Err(io::ErrorKind::InvalidData.into()),
                    message = receiver.recv() => message,
                    _ = connection.closed() => return Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                }
            } else {
                receiver.recv().await
            };
            match message {
                Some(Ok(Some(pkt))) if self.target.port == 0 => {
                    crate::proto::unpack_multi_datagram(pkt.into_datagram()?)
                        .map(|(target, payload)| (target, payload.to_vec()))
                }
                Some(Ok(Some(pkt))) => Ok((self.target.clone(), pkt.into_datagram()?.to_vec())),
                Some(Err(e)) => Err(e),
                _ => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            }
        })
    }
}

impl DatagramIngress for CableUdpIngress {
    fn requires_bound_peer(&self) -> bool {
        true
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn source_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
}
