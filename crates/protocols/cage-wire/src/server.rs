//! Dedicated, authenticated listener adapter. The common inbound service
//! owns routing and the target flow. Its explicit completion receipt is
//! separate from the byte-stream's FIN state.
use super::{
    carrier::{OpenContext, ServerAuth, ServerFlow},
    wire::*,
};
use inbound::{
    Accepted, Completion, DynamicUserRegistry, Kind, Outcome, Request, Responder, TcpDialReport,
};
use outbound::{BoxStream, Io, Stream};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinSet,
    time::{Instant, timeout_at},
};
use transport::server::TlsAcceptor;

#[derive(Clone, Copy)]
pub struct Limits {
    pub carriers: usize,
    pub carriers_per_user: usize,
    pub preauth: usize,
    pub opening: usize,
    /// None inherits carriers_per_user; only an explicit value imposes an
    /// additional per-user opening limit.
    pub opening_per_user: Option<usize>,
    pub predial_bytes: usize,
    pub idle: usize,
    pub idle_per_user: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            carriers: 2048,
            carriers_per_user: 128,
            preauth: 256,
            opening: 256,
            opening_per_user: None,
            predial_bytes: 32 * 1024 * 1024,
            idle: 512,
            idle_per_user: crate::DEFAULT_IDLE_PER_USER,
        }
    }
}

pub struct Config {
    pub service_id: String,
    pub path: String,
    pub auth_header: String,
    pub reuse: bool,
    pub allow_udp: bool,
    pub allow_trailer: bool,
    pub idle_ttl: u16,
    pub max_age: u32,
    pub max_flows: u16,
    pub raw_threshold: Option<usize>,
    pub ktls_pipe_size: Option<usize>,
    pub preauth_timeout: Duration,
    pub open_timeout: Duration,
    pub drain_grace: Duration,
    pub limits: Limits,
}

struct Quota {
    limits: (usize, usize),
    counts: Mutex<(usize, HashMap<Arc<str>, usize>)>,
}
impl Quota {
    fn new(total: usize, per_user: usize) -> Arc<Self> {
        Arc::new(Self {
            limits: (total, per_user),
            counts: Mutex::new((0, HashMap::new())),
        })
    }
    fn admit(self: &Arc<Self>, user: &Arc<str>) -> Option<Permit> {
        let mut counts = self.counts.lock().unwrap();
        if counts.0 >= self.limits.0 || counts.1.get(user).copied().unwrap_or(0) >= self.limits.1 {
            return None;
        }
        counts.0 += 1;
        *counts.1.entry(user.clone()).or_default() += 1;
        Some(Permit {
            quota: self.clone(),
            user: user.clone(),
        })
    }
}
struct Permit {
    quota: Arc<Quota>,
    user: Arc<str>,
}
impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self.quota.counts.lock().unwrap();
        counts.0 -= 1;
        let count = counts.1.get_mut(&self.user).unwrap();
        *count -= 1;
        if *count == 0 {
            counts.1.remove(&self.user);
        }
    }
}

#[cfg(test)]
mod quota_tests {
    use super::*;

    fn config(limits: Limits) -> Config {
        Config {
            service_id: "quota-test.example".into(),
            path: "/".into(),
            auth_header: "authorization".into(),
            reuse: true,
            allow_udp: true,
            allow_trailer: true,
            idle_ttl: 75,
            max_age: 900,
            max_flows: 128,
            raw_threshold: Some(1024 * 1024),
            ktls_pipe_size: None,
            preauth_timeout: Duration::from_secs(5),
            open_timeout: Duration::from_secs(10),
            drain_grace: Duration::from_secs(30),
            limits,
        }
    }

    fn handler(limits: Limits) -> Handler {
        Handler::new(config(limits), DynamicUserRegistry::named_users()).unwrap()
    }

    #[test]
    fn default_opening_inherits_carriers_and_retains_global_quota() {
        let handler = handler(Limits::default());
        let alice: Arc<str> = "alice".into();
        let bob: Arc<str> = "bob".into();
        let carol: Arc<str> = "carol".into();
        let mut alice_openings = (0..128)
            .map(|_| handler.opening.admit(&alice).unwrap())
            .collect::<Vec<_>>();
        assert!(handler.opening.admit(&alice).is_none());
        let _bob_openings = (0..128)
            .map(|_| handler.opening.admit(&bob).unwrap())
            .collect::<Vec<_>>();
        assert!(handler.opening.admit(&carol).is_none());
        drop(alice_openings.pop());
        assert!(handler.opening.admit(&carol).is_some());
    }

    #[test]
    fn omitted_opening_tracks_custom_carriers_and_predial_budget() {
        let handler = handler(Limits {
            carriers_per_user: 192,
            predial_bytes: 64 * 2 * EARLY_BUDGET,
            ..Limits::default()
        });
        assert_eq!(handler.opening.limits, (64, 192));
        let user: Arc<str> = "alice".into();
        let _openings = (0..64)
            .map(|_| handler.opening.admit(&user).unwrap())
            .collect::<Vec<_>>();
        assert!(handler.opening.admit(&user).is_none());
    }

    #[test]
    fn explicit_opening_limit_is_preserved_and_zero_is_rejected() {
        let limits = Limits {
            opening_per_user: Some(16),
            ..Limits::default()
        };
        let handler = handler(limits);
        let user: Arc<str> = "alice".into();
        let _openings = (0..16)
            .map(|_| handler.opening.admit(&user).unwrap())
            .collect::<Vec<_>>();
        assert!(handler.opening.admit(&user).is_none());
        assert!(
            config(Limits {
                opening_per_user: Some(0),
                ..limits
            })
            .validate()
            .is_err()
        );
    }
}

struct CarrierPermits {
    physical: OwnedSemaphorePermit,
    preauth: OwnedSemaphorePermit,
}

#[derive(Clone)]
struct User {
    id: Arc<str>,
    auth: inbound::users::Authorization,
    key: Key,
}

impl PartialEq for User {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

pub struct AuthenticatedHttp1(super::carrier::Http1Auth<User>);

type AdmissionToken = Box<dyn std::any::Any + Send>;
type AdmitFlow =
    Arc<dyn Fn(&str, &inbound::users::Authorization) -> Option<AdmissionToken> + Send + Sync>;

pub struct Handler {
    config: Config,
    users: inbound::users::UserSource<HashMap<[u8; 16], Vec<User>>>,
    physical: Arc<Semaphore>,
    preauth: Arc<Semaphore>,
    authenticated: Arc<Quota>,
    idle: Arc<Quota>,
    opening: Arc<Quota>,
    #[cfg(test)]
    pub(crate) opening_decisions: tokio::sync::Notify,
    draining: AtomicBool,
    drain_gate: Mutex<()>,
    admit_flow: Option<AdmitFlow>,
    drain_notify: tokio::sync::Notify,
}
impl Config {
    fn opening_limit(&self) -> usize {
        // Reserve 64 KiB application pre-read plus a conservative equal
        // TLS buffering allowance per admitted opening.
        self.limits
            .opening
            .min(self.limits.predial_bytes / (2 * EARLY_BUDGET))
    }

    fn opening_per_user_limit(&self) -> usize {
        self.limits
            .opening_per_user
            .unwrap_or(self.limits.carriers_per_user)
    }

    pub fn validate(&self) -> Result<(), String> {
        crate::validate_service_id(&self.service_id)?;
        if !valid_path(&self.path) {
            return Err("invalid Cage Wire HTTP path".into());
        }
        let l = self.limits;
        if l.carriers > u32::MAX as usize
            || l.carriers > Semaphore::MAX_PERMITS
            || l.preauth > Semaphore::MAX_PERMITS
            || self.max_age == 0
            || self.max_flows == 0
            || self.preauth_timeout.is_zero()
            || self.open_timeout.is_zero()
            || u32::from(self.idle_ttl) > self.max_age
            || self.raw_threshold == Some(0)
            || self.opening_limit() == 0
            || self.opening_per_user_limit() == 0
            || [
                l.carriers,
                l.carriers_per_user,
                l.preauth,
                l.opening,
                l.idle,
                l.idle_per_user,
            ]
            .contains(&0)
        {
            return Err("invalid Cage Wire quota or timeout".into());
        }
        Ok(())
    }
}

impl Handler {
    pub fn new(config: Config, users: DynamicUserRegistry) -> Result<Self, String> {
        config.validate()?;
        let l = config.limits;
        let opening_limit = config.opening_limit();
        let opening_per_user_limit = config.opening_per_user_limit();
        let users =
            inbound::users::UserSource::new(HashMap::new()).with_registry(users, |snapshot| {
                let mut by_uuid: HashMap<[u8; 16], Vec<User>> = HashMap::new();
                for user in snapshot.by_id.values() {
                    let Some(auth) = snapshot.authorization_for(&user.user_id) else {
                        continue;
                    };
                    let Ok(primary_psk) = crate::parse_psk(user.password.as_ref()) else {
                        continue;
                    };
                    let entries = by_uuid.entry(user.uuid).or_default();
                    entries.push(User {
                        id: user.user_id.clone(),
                        auth: auth.clone(),
                        key: user_key(&user.uuid, &primary_psk),
                    });
                    if let Some(previous) = user.previous_password.as_deref()
                        && let Ok(previous_psk) = crate::parse_psk(previous)
                        && previous_psk != primary_psk
                    {
                        entries.push(User {
                            id: user.user_id.clone(),
                            auth,
                            key: user_key(&user.uuid, &previous_psk),
                        });
                    }
                }
                by_uuid
            });
        Ok(Self {
            config,
            users,
            physical: Arc::new(Semaphore::new(l.carriers)),
            preauth: Arc::new(Semaphore::new(l.preauth)),
            authenticated: Quota::new(l.carriers, l.carriers_per_user),
            idle: Quota::new(l.idle, l.idle_per_user),
            opening: Quota::new(opening_limit, opening_per_user_limit),
            #[cfg(test)]
            opening_decisions: Default::default(),
            draining: AtomicBool::new(false),
            drain_gate: Mutex::new(()),
            admit_flow: None,
            drain_notify: tokio::sync::Notify::new(),
        })
    }
    pub fn with_flow_admission(mut self, admit: AdmitFlow) -> Self {
        self.admit_flow = Some(admit);
        self
    }
    #[cfg(test)]
    pub(crate) fn opening_count(&self) -> usize {
        self.opening.counts.lock().unwrap().0
    }

    pub fn kernel_tls_enabled(&self) -> bool {
        self.config.ktls_pipe_size.is_some()
    }

    /// Evaluate the first HTTP/1.1 GET request head on shared `ingress` using the unified
    /// 3-stage recognition model (§3.4.2):
    /// - [`cage_proto::auth_header::AuthDecision::Unrecognized`] (Stage 1): path mismatch,
    ///   invalid/missing/duplicate `auth_header`, duplicate-UUID config ambiguity, or no real
    ///   configured key slot passed `AEAD-Open` — fall back unmodified to HTTP routing/fallback.
    /// - [`cage_proto::auth_header::AuthDecision::RecognizedInvalid`] (Stage 2): a real configured
    ///   key slot passed `AEAD-Open` (or two distinct rotation slots on the same subject both
    ///   passed), but decrypted `AuthMeta` failed validation — respond locally with default 404
    ///   (`Connection: close`) without contacting fallback or matching further HTTP routes.
    /// - [`cage_proto::auth_header::AuthDecision::Accepted`] (Stage 3): valid `AuthMeta` under a
    ///   unique real key slot — take over the carrier via [`Self::serve_http1_authenticated`].
    ///
    /// Does not consume Wire carrier quotas until takeover proceeds.
    pub fn decide_http1(
        &self,
        uri: &http::Uri,
        headers: &http::HeaderMap,
        binding: &[u8; 32],
    ) -> cage_proto::auth_header::AuthDecision<AuthenticatedHttp1> {
        use cage_proto::auth_header::AuthDecision;
        if uri.path_and_query().map(|p| p.as_str()) != Some(self.config.path.as_str()) {
            return AuthDecision::Unrecognized;
        }
        let users = self.users.snapshot();
        super::carrier::authenticate_http1_request(
            headers,
            binding,
            &self.config.service_id,
            &self.config.auth_header,
            |uuid| {
                users
                    .get(uuid)
                    .map(|entries| entries.iter().map(|u| (u.clone(), u.key)).collect())
                    .unwrap_or_default()
            },
        )
        .map(AuthenticatedHttp1)
    }

    /// Authenticate the headers of the first HTTP/1.1 GET on shared `ingress`.
    /// Prefer [`Self::decide_http1`] so Stage-2 (`RecognizedInvalid`) requests return local 404
    /// rather than falling through to an HTTP fallback backend.
    pub fn try_authenticate_http1(
        &self,
        uri: &http::Uri,
        headers: &http::HeaderMap,
        binding: &[u8; 32],
    ) -> Option<AuthenticatedHttp1> {
        match self.decide_http1(uri, headers, binding) {
            cage_proto::auth_header::AuthDecision::Accepted(auth) => Some(auth),
            cage_proto::auth_header::AuthDecision::Unrecognized
            | cage_proto::auth_header::AuthDecision::RecognizedInvalid => None,
        }
    }

    /// Serve a TLS session already authenticated via `try_authenticate_http1` on shared `ingress`.
    pub async fn serve_http1_authenticated(
        &self,
        tls: transport::server::TlsSession,
        leftover: Vec<u8>,
        AuthenticatedHttp1(authenticated): AuthenticatedHttp1,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
    ) {
        let Some(permits) = self.reserve_carrier() else {
            return;
        };
        let lowat = outbound::tcp_tuning::current();
        let auth = ServerAuth::from_http1(
            tls,
            leftover,
            self.kernel_tls_enabled(),
            authenticated.user.clone(),
            authenticated.mode,
            authenticated.pad_len,
            authenticated.proof,
            authenticated.ctx,
        );
        let _ = self
            .serve_authenticated(
                auth,
                &authenticated.user,
                peer,
                local,
                accepted,
                permits,
                lowat,
            )
            .await;
    }

    fn reserve_carrier(&self) -> Option<CarrierPermits> {
        let _gate = self.drain_gate.lock().unwrap();
        if self.draining() {
            return None;
        }
        Some(CarrierPermits {
            physical: self.physical.clone().try_acquire_owned().ok()?,
            preauth: self.preauth.clone().try_acquire_owned().ok()?,
        })
    }

    pub fn set_draining(&self) {
        let _gate = self.drain_gate.lock().unwrap();
        self.draining.store(true, Ordering::Release);
        self.drain_notify.notify_waiters();
    }
    /// Stop admission, retire idle carriers, and wait for admitted physical
    /// carriers to release their permits. The owner applies a hard stop only
    /// after this bounded grace expires.
    pub async fn wait_drained(&self) -> bool {
        self.set_draining();
        tokio::time::timeout(
            self.config.drain_grace,
            self.physical
                .clone()
                .acquire_many_owned(self.config.limits.carriers as u32),
        )
        .await
        .is_ok_and(|r| r.is_ok())
    }
    async fn wait_draining(&self) {
        loop {
            let notified = self.drain_notify.notified();
            if self.draining() {
                return;
            }
            notified.await;
        }
    }
    fn draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    async fn serve_dedicated(
        &self,
        tls: transport::server::TlsSession,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
        permits: CarrierPermits,
        deadline: Instant,
        lowat: Option<u32>,
    ) -> io::Result<()> {
        let users = self.users.snapshot();
        let auth = ServerAuth::accept_standalone(
            tls,
            &self.config.service_id,
            &self.config.path,
            &self.config.auth_header,
            self.kernel_tls_enabled(),
            deadline,
            |uuid| {
                users
                    .get(uuid)
                    .map(|entries| entries.iter().map(|u| (u.clone(), u.key)).collect())
                    .unwrap_or_default()
            },
        )
        .await?;
        let user = auth.user.clone();
        self.serve_authenticated(auth, &user, peer, local, accepted, permits, lowat)
            .await
    }

    async fn serve_authenticated(
        &self,
        auth: ServerAuth<User>,
        user: &User,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: mpsc::Sender<Accepted>,
        permits: CarrierPermits,
        lowat: Option<u32>,
    ) -> io::Result<()> {
        let CarrierPermits { physical, preauth } = permits;
        // Until a user carrier is reserved, even refusals retain preauth.
        let first_deadline = Instant::now() + self.config.open_timeout;
        let mut idle = None;
        let mut opening = None;
        let mut settings = CarrierSettings {
            flags: 0,
            capabilities: if self.config.allow_udp {
                UDP | UDP_MULTI
            } else {
                0
            },
            ttl: self.config.idle_ttl,
            max_age: self.config.max_age,
            max_flows: self.config.max_flows,
            pad_len: random_settings_pad(auth.mode),
        };
        if self.config.allow_trailer {
            settings.capabilities |= CAP_SERVER_TELEMETRY;
        }
        if self.config.reuse && settings.ttl > 0 && settings.max_flows > 1 {
            settings.capabilities |= REUSE;
        }
        if !user.auth.is_valid() {
            return auth
                .refuse_initial(settings, Status::AuthRevoked, first_deadline)
                .await;
        }
        let Some(user_carrier) = self.authenticated.admit(&user.id) else {
            return auth
                .refuse_initial(settings, Status::QuotaExceeded, first_deadline)
                .await;
        };
        let physical = Arc::new((physical, user_carrier));
        if self.draining() {
            settings.flags |= DRAINING;
            settings.ttl = 0;
            settings.capabilities &= !REUSE;
        }
        match auth.mode {
            AuthMode::Standby => {
                if !self.draining() && settings.ttl > 0 {
                    idle = self.idle.admit(&user.id);
                }
                if idle.is_none() {
                    settings.ttl = 0;
                    settings.capabilities &= !REUSE;
                }
            }
            AuthMode::Inline => {
                // Reserve bounded opening occupancy before publishing settings.
                opening = self.opening.admit(&user.id);
                if opening.is_none() {
                    let status = if settings.flags & DRAINING != 0 {
                        Status::Draining
                    } else {
                        Status::QuotaExceeded
                    };
                    // Physical and authenticated carrier caps now bound this refusal.
                    drop(preauth);
                    return auth.refuse_initial(settings, status, first_deadline).await;
                }
            }
        }
        let Some(mut carrier) = auth.publish(settings, first_deadline).await? else {
            return Ok(());
        };
        drop(preauth);
        loop {
            let mut pending = tokio::select! {
                _ = user.auth.cancelled(), if opening.is_none() => return Ok(()),
                _ = accepted.closed() => return Ok(()),
                pending = carrier.read_until_idle_close(self.wait_draining()) => match pending? {
                    Some(pending) => pending,
                    None => return Ok(()),
                },
            };
            // A warm header fixes the opening decision before any further I/O.
            let deadline = if opening.is_some() {
                first_deadline
            } else {
                let deadline = Instant::now() + self.config.open_timeout;
                opening = self.opening.admit(&user.id);
                #[cfg(test)]
                self.opening_decisions.notify_one();
                deadline
            };
            pending.validate_full(deadline).await?;
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // Linearize node/user flow admission against draining after the complete
            // OpenRequest has been structurally validated.
            let flow_admission = {
                let _gate = self.drain_gate.lock().unwrap();
                if !user.auth.is_valid() {
                    Err(Status::AuthRevoked as u8)
                } else if self.draining() {
                    Err(Status::Draining as u8)
                } else if !pending.supported() {
                    Err(Status::Unsupported as u8)
                } else if opening.is_none() {
                    Err(Status::QuotaExceeded as u8)
                } else if let Some(admit) = &self.admit_flow {
                    admit(&user.id, &user.auth)
                        .map(Some)
                        .ok_or(Status::QuotaExceeded as u8)
                } else {
                    Ok(None)
                }
            };
            let flow_admission = match flow_admission {
                Ok(token) => token,
                Err(status) => {
                    drop(opening.take());
                    return pending.reject(status, deadline).await;
                }
            };
            let opening_permit = opening.take().expect("admitted opening");
            drop(idle.take());
            let incoming = pending.target(deadline).await?;
            let (stream, context) = incoming.dispatch();
            let (flow_tx, flow_rx) = oneshot::channel();
            let (clean_tx, clean_rx) = oneshot::channel();
            let (feedback_tx, feedback_rx) = oneshot::channel();
            let (cancel, cancelled) = oneshot::channel();
            let guard = DispatchGuard(Arc::new(Mutex::new(Some(Opening {
                _permit: opening_permit,
                flow_admission,
                cancel,
            }))));
            let mode = context.open.mode;
            let target = context
                .open
                .target
                .clone()
                .unwrap_or_else(|| outbound::Target {
                    // Kind::Datagrams routes each packet independently and has no initial endpoint.
                    host: String::new(),
                    port: 0,
                });
            let responder = WireResponder {
                context,
                threshold: self.config.raw_threshold,
                ktls_pipe_size: self.config.ktls_pipe_size,
                tcp_not_sent_lowat: lowat,
                deadline,
                opening: guard.0.clone(),
                cancelled: Mutex::new(Some(cancelled)),
                dial: Mutex::new(TcpDialReport::default()),
                load_hint: Mutex::new(None),
                flow_tx: Mutex::new(Some(flow_tx)),
                clean_tx: Mutex::new(Some(clean_tx)),
                feedback: Mutex::new(Some(feedback_tx)),
                response: Mutex::new(None),
                predial_bytes: Default::default(),
                initial_udp_consumed: AtomicBool::new(false),
                _physical: physical.clone(),
            };
            let (kind, responder): (Kind, Box<dyn Responder>) = match mode {
                Mode::UdpFixed | Mode::UdpMulti => {
                    let state = Arc::new(responder);
                    (
                        Kind::Datagrams(Box::new(UdpOpen(state.clone()))),
                        Box::new(UdpOpen(state)),
                    )
                }
                Mode::Tcp | Mode::TcpChunked => (
                    Kind::Tcp {
                        initial_upload: Vec::new(),
                        completion: Completion::Bidirectional,
                    },
                    Box::new(responder),
                ),
            };
            let request = Request {
                authorization: Some(user.auth.clone()),
                user_id: Some(user.id.to_string()),
                target,
                protocol: inbound::InboundProtocol::CageWire,
                kind,
                responder,
            };
            let item = Accepted {
                timing: None,
                stream,
                request,
                peer,
                local,
            };
            tokio::select! {
                _=user.auth.cancelled()=>return Ok(()),
                res=timeout_at(deadline,accepted.send(item))=>{res?.map_err(|_|io::ErrorKind::BrokenPipe)?;}
            }
            let confirmed = tokio::select! {
                _=user.auth.cancelled()=>return Ok(()),
                _=accepted.closed()=>return Ok(()),
                res=timeout_at(deadline,feedback_rx)=>res?.unwrap_or(false),
            };
            drop(guard);
            if !confirmed || mode.is_udp() {
                return Ok(());
            }
            let (returned, clean) = tokio::select! {
                _=user.auth.cancelled()=>return Ok(()),
                result=async{tokio::join!(flow_rx,clean_rx)}=>result,
            };
            let (Ok(mut flow), Ok(clean)) = (returned, clean) else {
                return Ok(());
            };
            if clean && !self.draining() && user.auth.is_valid() && flow.check_reusable().await? {
                idle = self.idle.admit(&user.id);
            }
            let ttl = idle.as_ref().map(|_| settings.ttl);
            let Some(recycled) = flow.finish(clean, ttl, self.config.open_timeout).await? else {
                return Ok(());
            };
            carrier = recycled;
        }
    }
}

// The common UDP dispatcher calls open only after authorization and admission.
// Share its response state so the opening permit and carrier stay owned until then.
struct UdpOpen(Arc<WireResponder>);

impl Responder for UdpOpen {
    fn take_opening_cancellation(&self) -> Option<oneshot::Receiver<()>> {
        self.0.take_opening_cancellation()
    }
    fn tcp_dial_report(&self, report: TcpDialReport) {
        self.0.tcp_dial_report(report)
    }
    fn pending_upload_limit(&self) -> Option<usize> {
        self.0.pending_upload_limit()
    }
    fn validate_pending_upload(&self, bytes: &[u8]) -> io::Result<()> {
        self.0.validate_pending_upload(bytes)
    }
    fn connect_failed<'a>(&'a self, stream: &'a mut dyn Stream, kind: io::ErrorKind) -> Io<'a, ()> {
        self.0.connect_failed(stream, kind)
    }
    fn take_flow_admission(&self) -> Option<AdmissionToken> {
        self.0.take_flow_admission()
    }
    fn report_load_hint(&self, hint: u32) {
        self.0.report_load_hint(hint)
    }
    fn proxy_unavailable<'a>(&'a self, stream: &'a mut dyn Stream) -> Io<'a, ()> {
        self.0.proxy_unavailable(stream)
    }
    fn reject_overload<'a>(&'a self, stream: &'a mut dyn Stream) -> Io<'a, ()> {
        self.0.reject_overload(stream)
    }
    fn respond<'a>(&'a self, stream: &'a mut dyn Stream, outcome: Outcome) -> Io<'a, ()> {
        self.0.respond(stream, outcome)
    }
}

impl inbound::DatagramAcceptor for UdpOpen {
    fn bind_before_open(&self) -> bool {
        self.0.context.open.target.is_some()
    }
    fn initial_datagram(&self, bytes: &[u8]) -> io::Result<Option<inbound::InitialDatagram>> {
        if !self.bind_before_open() {
            return Ok(None);
        }
        crate::udp::initial_fixed_datagram(bytes)
    }
    fn consume_initial_datagram(&self) {
        self.0.initial_udp_consumed.store(true, Ordering::Release);
    }
    fn open(
        self: Box<Self>,
        mut stream: BoxStream,
        context: inbound::DatagramContext,
    ) -> Io<'static, Arc<dyn inbound::DatagramIngress>> {
        Box::pin(async move {
            self.0.send_response(&mut *stream, Status::Ok as u8).await?;
            let initial_rx = u8::from(self.0.initial_udp_consumed.load(Ordering::Acquire));
            let association = crate::udp::Association::server_with_rx_count(
                stream,
                context,
                self.0.context.open.target.clone(),
                initial_rx,
            );
            Ok(Arc::new(association) as Arc<dyn inbound::DatagramIngress>)
        })
    }
}

struct Opening {
    _permit: Permit,
    flow_admission: Option<AdmissionToken>,
    cancel: oneshot::Sender<()>,
}

/// Keep the absolute establishment deadline in force even when the dispatch
/// channel has accepted the item but the service has not polled it yet.
struct DispatchGuard(Arc<Mutex<Option<Opening>>>);

impl Opening {
    fn cancel(self) {
        let Self { _permit, flow_admission, cancel } = self;
        drop((_permit, flow_admission));
        let _ = cancel.send(());
    }
}

impl Drop for DispatchGuard {
    fn drop(&mut self) {
        if let Some(opening) = self.0.lock().unwrap().take() {
            opening.cancel();
        }
    }
}

struct WireResponder {
    context: OpenContext,
    threshold: Option<usize>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    ktls_pipe_size: Option<usize>,
    tcp_not_sent_lowat: Option<u32>,
    deadline: Instant,
    opening: Arc<Mutex<Option<Opening>>>,
    cancelled: Mutex<Option<oneshot::Receiver<()>>>,
    dial: Mutex<TcpDialReport>,
    load_hint: Mutex<Option<u8>>,
    flow_tx: Mutex<Option<oneshot::Sender<ServerFlow>>>,
    clean_tx: Mutex<Option<oneshot::Sender<bool>>>,
    feedback: Mutex<Option<oneshot::Sender<bool>>>,
    response: Mutex<Option<OpenResponse>>,
    predial_bytes: std::sync::atomic::AtomicUsize,
    initial_udp_consumed: AtomicBool,
    _physical: Arc<(OwnedSemaphorePermit, Permit)>,
}
fn duration_us(duration: Option<Duration>) -> u32 {
    duration.map_or(u32::MAX, |d| {
        d.as_micros().min(u128::from(u32::MAX - 1)) as u32
    })
}

impl Drop for WireResponder {
    fn drop(&mut self) {
        self.finish_opening(false);
    }
}

impl WireResponder {
    fn finish_opening(&self, success: bool) {
        self.opening.lock().unwrap().take();
        if let Some(feedback) = self.feedback.lock().unwrap().take() {
            let _ = feedback.send(success);
        }
    }

    async fn send_response(&self, stream: &mut dyn Stream, status: u8) -> io::Result<()> {
        self.write_response(stream, status, false).await
    }
    async fn write_response(
        &self,
        stream: &mut dyn Stream,
        status: u8,
        no_target_attempt: bool,
    ) -> io::Result<()> {
        let dial = *self.dial.lock().unwrap();
        let mut flags = dial.peer.map_or(0, |p| if p.is_ipv4() { 1 } else { 2 });
        if status == 0
            && self.context.open.flags & OPEN_TRAILER != 0
            && self.context.trailer_supported()
        {
            flags |= TRAILER_ACK;
        }
        if no_target_attempt {
            flags |= NO_TARGET_ATTEMPT;
        }
        let load = *self.load_hint.lock().unwrap();
        if load.is_some() {
            flags |= LOAD_VALID;
        }
        let response = OpenResponse {
            seq: self.context.open.seq,
            status,
            flags,
            dns_us: duration_us(dial.dns),
            connect_us: duration_us(dial.connect),
            load: load.unwrap_or_default(),
            pad_len: random_response_pad(),
        };
        timeout_at(self.deadline, async {
            response.write(stream).await?;
            stream.flush().await
        })
        .await??;
        *self.response.lock().unwrap() = Some(response);
        self.finish_opening(status == 0);
        if status != Status::Ok as u8 {
            let remaining = super::early::upload_limit(self.context.open.mode)
                .saturating_sub(self.predial_bytes.load(Ordering::Relaxed));
            let (stream, limit) = super::early::rejection_input(stream, remaining);
            super::carrier::drain_rejected(stream, limit).await;
        }
        Ok(())
    }
}
impl Responder for WireResponder {
    fn take_opening_cancellation(&self) -> Option<oneshot::Receiver<()>> {
        self.cancelled.lock().unwrap().take()
    }
    fn take_flow_admission(&self) -> Option<AdmissionToken> {
        let mut opening = self.opening.lock().unwrap();
        // The service may get scheduled before the carrier deadline wakes up.
        if Instant::now() >= self.deadline {
            opening.take()?.cancel();
            return None;
        }
        opening.as_mut()?.flow_admission.take()
    }
    fn pending_upload_limit(&self) -> Option<usize> {
        Some(super::early::upload_limit(self.context.open.mode))
    }
    fn validate_pending_upload(&self, bytes: &[u8]) -> io::Result<()> {
        self.predial_bytes.store(bytes.len(), Ordering::Relaxed);
        match self.context.open.mode {
            Mode::TcpChunked => super::early::validate_chunked_prefix(bytes)?,
            Mode::UdpFixed => super::early::validate_udp_prefix(bytes, false)?,
            Mode::UdpMulti => super::early::validate_udp_prefix(bytes, true)?,
            Mode::Tcp => {}
        }
        Ok(())
    }
    fn relay_buffer_size(&self) -> Option<usize> {
        Some(crate::RELAY_BUFFER)
    }
    fn report_load_hint(&self, hint: u32) {
        *self.load_hint.lock().unwrap() = u8::try_from(hint).ok();
    }
    fn wants_tcp_dial_report(&self) -> bool {
        true
    }
    fn tcp_dial_report(&self, report: TcpDialReport) {
        *self.dial.lock().unwrap() = report;
    }
    fn respond<'a>(&'a self, stream: &'a mut dyn Stream, outcome: Outcome) -> Io<'a, ()> {
        Box::pin(self.send_response(
            stream,
            match outcome {
                Outcome::Connected => Status::Ok,
                Outcome::Rejected => Status::PolicyDenied,
                Outcome::Failed => Status::ProxyFailed,
            } as u8,
        ))
    }
    fn connect_failed<'a>(&'a self, stream: &'a mut dyn Stream, kind: io::ErrorKind) -> Io<'a, ()> {
        if kind == io::ErrorKind::InvalidData {
            self.finish_opening(false);
            return Box::pin(async { Ok(()) });
        }
        Box::pin(self.send_response(
            stream,
            cage_proto::status::StatusCode::from_connect_error(kind).number(),
        ))
    }
    fn proxy_unavailable<'a>(&'a self, stream: &'a mut dyn Stream) -> Io<'a, ()> {
        Box::pin(self.write_response(stream, Status::ProxyFailed as u8, true))
    }
    fn reject_overload<'a>(&'a self, stream: &'a mut dyn Stream) -> Io<'a, ()> {
        Box::pin(self.write_response(stream, Status::QuotaExceeded as u8, true))
    }
    #[cfg(target_os = "linux")]
    fn kernel_tls_pipe_size(&self) -> Option<usize> {
        if self.context.open.mode == Mode::Tcp {
            self.ktls_pipe_size
        } else {
            None
        }
    }
    #[cfg(target_os = "linux")]
    fn kernel_tls_tcp_not_sent_lowat(&self) -> Option<u32> {
        self.tcp_not_sent_lowat
    }
    fn prepare_relay(&self, stream: BoxStream) -> BoxStream {
        if self.context.open.mode == Mode::Tcp {
            let stream = super::early::unwrap_finished(stream);
            #[cfg(target_os = "linux")]
            if self.ktls_pipe_size.is_some() && !is_ktls_stream(&*stream) {
                let response = self
                    .response
                    .lock()
                    .unwrap()
                    .expect("response before relay");
                let flow = self.context.wrap(stream, response, None);
                return Box::new(ReturnedStream {
                    ktls_pipe_size: self.ktls_pipe_size,
                    tcp_not_sent_lowat: self.tcp_not_sent_lowat,
                    flow: Some(flow),
                    sender: None,
                });
            }
            return stream;
        }
        let response = self
            .response
            .lock()
            .unwrap()
            .expect("response before relay");
        let flow = self
            .context
            .wrap(stream, response, jitter_raw_threshold(self.threshold));
        Box::new(ReturnedStream {
            ktls_pipe_size: self.ktls_pipe_size,
            tcp_not_sent_lowat: self.tcp_not_sent_lowat,
            flow: Some(flow),
            sender: self.flow_tx.lock().unwrap().take(),
        })
    }
    fn flow_completed(&self, clean: bool) {
        if let Some(tx) = self.clean_tx.lock().unwrap().take() {
            let _ = tx.send(clean);
        }
    }
}
struct ReturnedStream {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    ktls_pipe_size: Option<usize>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    tcp_not_sent_lowat: Option<u32>,
    flow: Option<ServerFlow>,
    sender: Option<oneshot::Sender<ServerFlow>>,
}
impl Drop for ReturnedStream {
    fn drop(&mut self) {
        if let (Some(flow), Some(sender)) = (self.flow.take(), self.sender.take()) {
            let _ = sender.send(flow);
        }
    }
}
impl AsyncRead for ReturnedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.flow.as_mut().unwrap().flow).poll_read(cx, buf)
    }
}
impl AsyncWrite for ReturnedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.flow.as_mut().unwrap().flow).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.flow.as_mut().unwrap().flow).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.flow.as_mut().unwrap().flow).poll_shutdown(cx)
    }
}

pub struct Listener {
    socket: TcpListener,
    tls: TlsAcceptor,
    handler: Arc<Handler>,
}
impl Listener {
    pub fn new(socket: TcpListener, tls: TlsAcceptor, handler: Handler) -> Result<Self, String> {
        Self::from_shared(socket, tls, Arc::new(handler))
    }
    pub fn from_shared(
        socket: TcpListener,
        tls: TlsAcceptor,
        handler: Arc<Handler>,
    ) -> Result<Self, String> {
        if tls.alpn().iter().any(|p| p != b"http/1.1") {
            return Err("Cage Wire supports HTTP/1.1 or no ALPN".into());
        }
        #[cfg(target_os = "linux")]
        let tls = if handler.config.ktls_pipe_size.is_some() {
            tls.with_kernel_tls()
        } else {
            tls
        };
        Ok(Self {
            socket,
            tls,
            handler,
        })
    }
}
impl inbound::Listener for Listener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _=accepted.closed()=>return Ok(()),
                    _=tasks.join_next(),if !tasks.is_empty()=>{},
                    res=self.socket.accept()=>{
                        let (tcp,peer)=res?;
                        let Some(permits) = self.handler.reserve_carrier() else { continue };
                        let local=tcp.local_addr()?;
                        let lowat = outbound::tcp_tuning::current();
                        outbound::configure_tcp_relay_with_override(&tcp, lowat)?;
                        let deadline=Instant::now()+self.handler.config.preauth_timeout;
                        let tls=self.tls.clone();
                        let handler=self.handler.clone();
                        let accepted=accepted.clone();
                        tasks.spawn(async move{
                            if let Ok(Ok(tls))=timeout_at(deadline,tls.accept(outbound::observe_tcp(tcp))).await{
                                let _=handler.serve_dedicated(tls,peer,local,accepted,permits,deadline,lowat).await;
                            }
                        });
                    }
                }
            }
        })
    }
}

#[cfg(target_os = "linux")]
fn is_ktls_stream(mut stream: &dyn outbound::Stream) -> bool {
    while let Some(inner) = outbound::read_prefix_inner(stream) {
        stream = inner;
    }
    (stream as &dyn std::any::Any).is::<transport::ktls::Stream>()
}

#[cfg(target_os = "linux")]
pub(crate) fn offload_state(stream: &dyn outbound::Stream) -> Option<(usize, bool, Option<u32>)> {
    let returned = (stream as &dyn std::any::Any).downcast_ref::<ReturnedStream>()?;
    Some((
        returned.ktls_pipe_size?,
        returned.flow.as_ref()?.flow.ready_raw(),
        returned.tcp_not_sent_lowat,
    ))
}
#[cfg(target_os = "linux")]
pub(crate) fn take_raw(stream: outbound::BoxStream) -> io::Result<outbound::BoxStream> {
    let any: Box<dyn std::any::Any + Send> = stream;
    let mut returned = any
        .downcast::<ReturnedStream>()
        .map_err(|_| invalid("Cage Wire server raw type"))?;
    returned
        .flow
        .take()
        .ok_or_else(|| invalid("Cage Wire server raw ownership"))?
        .flow
        .into_raw()
        .map_err(|_| invalid("Cage Wire server raw state"))
}
