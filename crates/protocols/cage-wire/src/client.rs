//! Client-side physical connection management, separate from the wire codec.
use super::{
    carrier::{ClientCarrier, ClientFlow, OpenError, SentOpen, Submission},
    wire::*,
};
use outbound::{
    Error, Exit, Outbound, Target,
    confirmation::{self, Policy},
};
#[path = "pending.rs"]
mod pending;
use std::{
    io,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::time::{Instant, timeout_at};
use transport::{
    NodeResolver, TcpTlsRequest, Tls, TlsClient, TlsConnection,
    prewarm::{Pool, Prewarm},
};

#[derive(Clone, Copy, Debug)]
pub enum InitialPadding {
    Off,
    Auto,
    Always,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub path: String,
    pub auth_header: String,
    pub mode: Mode,
    pub reuse: bool,
    pub flow_trailer: bool,
    pub initial_padding: InitialPadding,
    pub raw_threshold: Option<usize>,
    pub ktls_pipe_size: Option<usize>,
    pub open_timeout: Duration,
    pub confirm_timeout: Duration,
    pub min_idle: usize,
    /// Adaptive limit for background STANDBY dials.
    pub max_idle: usize,
    /// Independent local limit for authenticated READY returns.
    pub max_recycled: usize,
    pub idle_ttl: Duration,
    pub deactivate_after: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            path: DEFAULT_HANDSHAKE_PATH.into(),
            auth_header: DEFAULT_AUTH_HEADER.into(),
            mode: Mode::TcpChunked,
            reuse: true,
            flow_trailer: true,
            initial_padding: InitialPadding::Auto,
            raw_threshold: Some(1 << 20),
            ktls_pipe_size: None,
            open_timeout: Duration::from_secs(10),
            confirm_timeout: Duration::from_secs(5),
            min_idle: 2,
            max_idle: 4,
            max_recycled: crate::DEFAULT_IDLE_PER_USER,
            idle_ttl: Duration::from_secs(45),
            deactivate_after: Duration::from_secs(120),
        }
    }
}

#[derive(Clone)]
struct Dial {
    target: Target,
    name: String,
    service: String,
    uuid: [u8; 16],
    user: Key,
    fingerprint: Option<String>,
    tls: TlsClient,
    dialer: Option<Arc<dyn Outbound>>,
    config: Config,
}

impl Dial {
    fn envelope(&self) -> super::carrier::ClientEnvelope<'_> {
        super::carrier::ClientEnvelope {
            host: &self.name,
            path: &self.config.path,
            auth_header: &self.config.auth_header,
            fingerprint: self.fingerprint.as_deref(),
        }
    }

    async fn connect(&self, exit: Exit, deadline: Instant) -> Result<TlsConnection, Error> {
        let mut request = TcpTlsRequest::new(&self.target, &self.name);
        request.exporter = Some(EXPORTER_LABEL);
        let connect = async {
            if let Some(dialer) = &self.dialer {
                self.tls
                    .dial_tcp(request, Some(dialer.as_ref()), exit)
                    .await
            } else {
                self.tls
                    .dial_with(
                        request,
                        |target, exit| async move {
                            let tcp = outbound::dial_tcp(&target, exit).await?;
                            let peer = tcp.peer_addr().ok();
                            outbound::configure_tcp_relay_with_override(
                                &tcp,
                                exit.tcp_not_sent_lowat,
                            )
                            .map_err(Error::Connect)?;
                            Ok((outbound::observe_tcp(tcp), peer))
                        },
                        exit,
                    )
                    .await
            }
        };
        timeout_at(
            deadline,
            confirmation::scope(Policy::ConfirmBeforeSuccess, connect),
        )
        .await
        .map_err(|_| Error::Connect(io::ErrorKind::TimedOut.into()))?
    }

    async fn prepare(&self, exit: Exit, deadline: Instant) -> Result<ClientCarrier, Error> {
        let tls = self.connect(exit, deadline).await?;
        let pad_len = (64 + uniform_u32(193)) as u16;
        ClientCarrier::authenticate_standby(
            tls,
            &self.service,
            &self.uuid,
            &self.user,
            self.envelope(),
            pad_len,
            deadline,
        )
        .await
        .map_err(Error::Connect)
    }
}

#[derive(Clone)]
pub struct Client {
    dial: Arc<Dial>,
    pool: Option<Arc<Pool<ClientCarrier>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierSource {
    Cold,
    Standby,
    Recycled,
}

pub struct PooledFlow {
    pub opened: ClientFlow,
    pub source: CarrierSource,
    pool: Weak<Pool<ClientCarrier>>,
    generation: u64,
    exit: Exit,
    confirm_timeout: Duration,
}

struct FlowOwnership {
    source: CarrierSource,
    pool: Weak<Pool<ClientCarrier>>,
    generation: u64,
    exit: Exit,
    confirm_timeout: Duration,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    ktls_pipe_size: Option<usize>,
    tcp_not_sent_lowat: Option<u32>,
}
impl FlowOwnership {
    fn attach(self, opened: ClientFlow) -> PooledFlow {
        PooledFlow {
            opened,
            source: self.source,
            pool: self.pool,
            generation: self.generation,
            exit: self.exit,
            confirm_timeout: self.confirm_timeout,
        }
    }
}
struct PooledOpening {
    sent: SentOpen,
    owner: FlowOwnership,
}
impl PooledOpening {
    async fn confirm(self) -> Result<PooledFlow, OpenError> {
        Ok(self.owner.attach(self.sent.confirm().await?))
    }
}

impl PooledFlow {
    /// The owner must call this after the local flow and any forwarding
    /// resources have completed. A dropped/aborted flow is never recycled.
    pub async fn finish(self, clean: bool) -> io::Result<bool> {
        let Some(carrier) = self.opened.finish(clean, self.confirm_timeout).await? else {
            return Ok(false);
        };
        let Some(pool) = self.pool.upgrade() else {
            carrier.close_idle().await;
            return Ok(false);
        };
        Ok(pool.recycle(self.exit, self.generation, carrier))
    }
}

impl Client {
    pub fn new(
        server: Target,
        service: String,
        uuid: [u8; 16],
        psk: Key,
        tls: Tls,
        session_resumption: bool,
        dialer: Option<Arc<dyn Outbound>>,
        resolver: Option<NodeResolver>,
        config: Config,
    ) -> Result<Self, String> {
        crate::validate_service_id(&service)?;
        if config.min_idle > config.max_idle
            || config.max_idle > 128
            || config.open_timeout.is_zero()
            || config.confirm_timeout.is_zero()
            || config.idle_ttl.is_zero()
            || config.deactivate_after.is_zero()
            || config.raw_threshold == Some(0)
            || config.mode.is_udp()
            || !valid_path(&config.path)
            || !valid_auth_header(&config.auth_header)
        {
            return Err("invalid Cage Wire client settings".into());
        }
        let name = tls
            .server_name
            .clone()
            .unwrap_or_else(|| server.host.clone());
        let fingerprint = tls.client_fingerprint.clone();
        let tls = TlsClient::new_for_wire(&tls, session_resumption)?.with_node_resolver(resolver);
        #[cfg(target_os = "linux")]
        let tls = if config.ktls_pipe_size.is_some() {
            tls.with_kernel_tls()
        } else {
            tls
        };
        let max_idle = config.max_idle;
        let min_idle = config.min_idle;
        let max_recycled = if config.reuse && config.mode == Mode::TcpChunked {
            config.max_recycled
        } else {
            0
        };
        let idle_ttl = config.idle_ttl;
        let deactivate_after = config.deactivate_after;
        let open_timeout = config.open_timeout;
        let dial = Arc::new(Dial {
            target: server,
            name,
            service,
            uuid,
            user: user_key(&uuid, &psk),
            fingerprint,
            tls,
            dialer,
            config,
        });
        let pool = (max_recycled != 0 || min_idle != 0).then(|| {
            let connector = dial.clone();
            Arc::new(
                Pool::with_connector(
                    Prewarm {
                        enabled: true,
                        capacity: max_idle,
                        max_idle_ms: idle_ttl.as_millis().min(u64::MAX as u128) as u64,
                        active_ms: deactivate_after.as_millis().min(u64::MAX as u128) as u64,
                        connect_timeout_ms: open_timeout.as_millis().min(u64::MAX as u128) as u64,
                    },
                    min_idle,
                    Arc::new(move |exit| {
                        let dial = connector.clone();
                        Box::pin(async move {
                            dial.prepare(exit, Instant::now() + dial.config.open_timeout)
                                .await
                        })
                    }),
                )
                .with_recycle_capacity(max_recycled),
            )
        });
        Ok(Self { dial, pool })
    }

    pub fn invalidate_pool(&self) {
        if let Some(pool) = &self.pool {
            pool.invalidate();
        }
    }

    pub async fn open_tcp(
        &self,
        target: Target,
        exit: Exit,
        initial: &[u8],
    ) -> Result<PooledFlow, OpenError> {
        self.open(Some(target), exit, self.dial.config.mode, initial)
            .await
    }

    /// Encoded UDP initial data, if present, must be exactly one whole datagram.
    pub async fn open_udp(
        &self,
        target: Target,
        exit: Exit,
        initial: &[u8],
    ) -> Result<PooledFlow, OpenError> {
        self.open(Some(target), exit, Mode::UdpFixed, initial).await
    }

    async fn open(
        &self,
        target: Option<Target>,
        exit: Exit,
        mode: Mode,
        initial: &[u8],
    ) -> Result<PooledFlow, OpenError> {
        self.send_open(target, exit, mode, initial)
            .await?
            .confirm()
            .await
    }

    async fn send_open(
        &self,
        target: Option<Target>,
        exit: Exit,
        mode: Mode,
        initial: &[u8],
    ) -> Result<PooledOpening, OpenError> {
        let exit = Exit {
            tcp_not_sent_lowat: exit
                .tcp_not_sent_lowat
                .or_else(outbound::tcp_tuning::current),
            ..exit
        };
        outbound::submission::advance(outbound::submission::State::NotSubmitted);
        if let Some(trace) = outbound::timing::current() {
            trace.link_start("cage-wire");
        }
        let deadline = Instant::now() + self.dial.config.open_timeout;
        let (mut carrier, mut generation) = if let Some(pool) = &self.pool {
            let result = pool.checkout_with_generation(exit).await;
            pool.activate();
            result
        } else {
            (None, 0)
        };
        if carrier.as_ref().is_some_and(|c| !c.usable()) {
            carrier = None;
            generation = 0;
        }
        let source = match &carrier {
            Some(carrier) if carrier.next_seq() > 1 => CarrierSource::Recycled,
            Some(_) => CarrierSource::Standby,
            None => CarrierSource::Cold,
        };
        let mut flags = if mode != Mode::TcpChunked
            || self.dial.config.reuse && self.dial.config.max_recycled != 0
        {
            0
        } else {
            NO_REUSE
        };
        if mode == Mode::TcpChunked
            && self.dial.config.flow_trailer
            && carrier
                .as_ref()
                .is_none_or(|c| c.settings().capabilities & CAP_SERVER_TELEMETRY != 0)
        {
            flags |= OPEN_TRAILER;
        }
        let padding_requested = match self.dial.config.initial_padding {
            InitialPadding::Off => false,
            InitialPadding::Auto => initial.len() < 16 * 1024,
            InitialPadding::Always => true,
        };
        let padding = mode == Mode::TcpChunked && padding_requested;
        let mut open = OpenRequest {
            pad_len: 0,
            seq: carrier.as_ref().map_or(1, ClientCarrier::next_seq),
            mode,
            flags,
            target,
        };
        if matches!(self.dial.config.initial_padding, InitialPadding::Always) {
            // Pad the complete OPEN to a 256-byte boundary, independent of payload framing.
            let n = open.target.as_ref().map_or(0, |t| {
                cage_proto::target::TargetBlock::from_input(&t.host, t.port)
                    .map_or(0, |t| t.encoded_len())
            });
            open.pad_len = (OPEN_LEN + n).wrapping_neg() as u8;
        } else if carrier.is_some()
            && !matches!(self.dial.config.initial_padding, InitialPadding::Off)
            && initial.len() < 128
        {
            let mut rand_byte = [0u8; 1];
            let _ = getrandom::fill(&mut rand_byte);
            open.pad_len = 128 + (rand_byte[0] & 0x7f);
        }
        let threshold = jitter_raw_threshold(self.dial.config.raw_threshold);
        let sent = if let Some(carrier) = carrier {
            carrier
                .send_open(open, initial, threshold, deadline, padding)
                .await?
        } else {
            let tls = self
                .dial
                .connect(exit, deadline)
                .await
                .map_err(|error| OpenError {
                    submission: Submission::NotSubmitted,
                    remote_reported: false,
                    error: io::Error::other(error.to_string()),
                })?;
            ClientCarrier::send_inline(
                tls,
                &self.dial.service,
                &self.dial.uuid,
                &self.dial.user,
                self.dial.envelope(),
                open,
                initial,
                threshold,
                deadline,
                padding,
            )
            .await?
        };
        Ok(PooledOpening {
            sent,
            owner: FlowOwnership {
                source,
                pool: self.pool.as_ref().map_or_else(Weak::new, Arc::downgrade),
                generation,
                exit,
                confirm_timeout: self.dial.config.confirm_timeout,
                ktls_pipe_size: self.dial.config.ktls_pipe_size,
                tcp_not_sent_lowat: exit.tcp_not_sent_lowat,
            },
        })
    }
}

// The generic outbound interface hands the application a byte stream. Only
// its actual relay owner may set the completion receipt. An ordinary Drop
// without that receipt is always a transport retirement.
struct ManagedFlow {
    pub(crate) trace: Option<outbound::timing::Trace>,
    quality_reporter: Option<outbound::quality::PathReporter>,
    trailer_reported: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    ktls_pipe_size: Option<usize>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    tcp_not_sent_lowat: Option<u32>,
    opened: Option<PooledFlow>,
    receipt: Arc<outbound::FlowCompletion>,
}
impl ManagedFlow {
    fn drive_terminal(&mut self) {
        if !self
            .opened
            .as_ref()
            .is_some_and(|opened| opened.opened.flow.can_finalize())
        {
            return;
        }
        let Some(opened) = self.opened.take() else {
            return;
        };
        let receipt = self.receipt.clone();
        let trace = self.trace.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let deadline = Instant::now() + opened.confirm_timeout;
                let carrier = match opened.opened.finish(true, opened.confirm_timeout).await {
                    Ok(Some(carrier)) => carrier,
                    Ok(None) => return,
                    Err(err) => {
                        if let Some(trace) = &trace {
                            trace.link_lost(&err);
                        }
                        return;
                    }
                };
                // Read and validate READY independent of application reads.
                // Its expiry is already fixed; only a real relay receipt can
                // make it eligible for insertion into the physical pool.
                match timeout_at(deadline, receipt.wait()).await {
                    Ok(true) => {
                        if let Some(pool) = opened.pool.upgrade() {
                            pool.recycle(opened.exit, opened.generation, carrier);
                        } else {
                            carrier.close_idle().await;
                        }
                    }
                    Ok(false) | Err(_) => {
                        carrier.close_idle().await;
                    }
                }
            });
        }
    }
}
impl Drop for ManagedFlow {
    fn drop(&mut self) {
        self.drive_terminal();
    }
}
impl tokio::io::AsyncRead for ManagedFlow {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.opened.is_none() {
            return std::task::Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result =
            std::pin::Pin::new(&mut self.opened.as_mut().unwrap().opened.flow).poll_read(cx, buf);
        if matches!(result, std::task::Poll::Ready(Ok(())))
            && buf.filled().len() == before
            && !self.trailer_reported
        {
            let opened = &self.opened.as_ref().unwrap().opened;
            let trailer = opened.flow.peer_trailer();
            if !trailer.is_empty() {
                crate::flow_trailer::report_trailer(
                    opened.remote_record.as_ref(),
                    self.quality_reporter.as_ref(),
                    trailer,
                );
                self.trailer_reported = true;
            }
        }
        self.drive_terminal();
        result
    }
}
impl tokio::io::AsyncWrite for ManagedFlow {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let Some(opened) = self.opened.as_mut() else {
            return std::task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        std::pin::Pin::new(&mut opened.opened.flow).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let Some(opened) = self.opened.as_mut() else {
            return std::task::Poll::Ready(Ok(()));
        };
        std::pin::Pin::new(&mut opened.opened.flow).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let Some(opened) = self.opened.as_mut() else {
            return std::task::Poll::Ready(Ok(()));
        };
        let result = std::pin::Pin::new(&mut opened.opened.flow).poll_shutdown(cx);
        if matches!(result, std::task::Poll::Ready(Ok(()))) {
            self.drive_terminal();
        }
        result
    }
}
fn map_error(error: OpenError) -> Error {
    if !error.remote_reported
        && let Some(trace) = outbound::timing::current()
    {
        trace.link_lost(&error.error);
    }
    if error.remote_reported {
        return Error::Connect(error.error);
    }
    let kind = error.error.kind();
    Error::Connect(io::Error::new(kind, error))
}
impl Client {
    /// A caller opting into pipelining must observe the confirmation in
    /// ConnectionInfo, including when the request is already half-closed.
    pub async fn open_datagrams(
        &self,
        target: Option<Target>,
        exit: Exit,
    ) -> Result<outbound::Connected<Box<dyn outbound::Datagrams>>, Error> {
        self.datagrams(target, exit, None, confirmation::current())
            .await
    }

    async fn datagrams(
        &self,
        target: Option<Target>,
        exit: Exit,
        first: Option<(&Target, &[u8])>,
        policy: Policy,
    ) -> Result<outbound::Connected<Box<dyn outbound::Datagrams>>, Error> {
        let mode = if target.is_some() {
            Mode::UdpFixed
        } else {
            Mode::UdpMulti
        };
        let mut frame = Vec::new();
        if let Some((destination, payload)) = first
            && payload.len() <= crate::udp::MAX_DATAGRAM
        {
            let address = if mode == Mode::UdpMulti {
                Some(
                    cage_proto::target::TargetBlock::from_input(&destination.host, destination.port)
                        .map_err(Error::Connect)?,
                )
            } else {
                None
            };
            crate::udp::encode_frame(&mut frame, address, payload);
        }
        let opening = self
            .send_open(target.clone(), exit, mode, &frame)
            .await
            .map_err(map_error)?;
        // A 65,536-byte frame fits the pre-open budget only after AEAD_END.
        // Larger frames wait for OPEN_OK without splitting a datagram.
        let consumed = opening.sent.head.consumed != 0;
        let connected = if policy == Policy::PipelinedPending && !consumed {
            pending::start(opening)
        } else {
            let opened = opening.confirm().await.map_err(map_error)?;
            outbound::Connected {
                io: Box::new(opened.opened.flow) as outbound::BoxStream,
                info: outbound::ConnectionInfo::new(
                    opened.source != CarrierSource::Cold,
                    Default::default(),
                )
                .with_initial_upload_consumed(consumed),
            }
        };
        let initial_tx = u8::from(consumed);
        let association = match target {
            Some(target) => {
                crate::udp::Association::new_with_tx_count(connected.io, target, initial_tx)
            }
            None => crate::udp::Association::client_with_tx_count(connected.io, initial_tx),
        };
        let session = outbound::Connected {
            io: Box::new(association) as Box<dyn outbound::Datagrams>,
            info: connected.info,
        };
        match first {
            Some((target, payload)) => {
                outbound::submit_initial_datagram(session, target, payload).await
            }
            None => Ok(session),
        }
    }
}

impl Outbound for Client {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> outbound::Connecting<'a> {
        Box::pin(async move {
            confirmation::scope(
                Policy::ConfirmBeforeSuccess,
                self.connect_tcp_with_info(target, exit),
            )
            .await
            .map(|connected| {
                connected.info.mark_flow_complete();
                connected.io
            })
        })
    }
    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> outbound::ConnectingWithInfo<'a, outbound::BoxStream> {
        self.connect_tcp_with_initial(target, exit, &[])
    }
    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial: &'a [u8],
    ) -> outbound::ConnectingWithInfo<'a, outbound::BoxStream> {
        Box::pin(async move {
            if confirmation::current() == Policy::PipelinedPending {
                let opening = self
                    .send_open(Some(target.clone()), exit, self.dial.config.mode, initial)
                    .await
                    .map_err(map_error)?;
                return Ok(pending::start(opening));
            }
            let opened = self
                .open_tcp(target.clone(), exit, initial)
                .await
                .map_err(map_error)?;
            if self.dial.config.mode == Mode::Tcp && opened.opened.flow.is_raw() {
                let info = outbound::ConnectionInfo::new(
                    opened.source != CarrierSource::Cold,
                    Default::default(),
                )
                .with_initial_upload_consumed(opened.opened.initial_consumed != 0)
                .with_relay_buffer_size(crate::RELAY_BUFFER);
                #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
                let mut io = opened
                    .opened
                    .flow
                    .into_raw()
                    .map_err(|_| Error::Protocol("Cage Wire raw boundary".into()))?;
                #[cfg(target_os = "linux")]
                if let Some(pipe_size) = self.dial.config.ktls_pipe_size {
                    transport::ktls::offload_with_tcp_lowat(
                        &mut io,
                        pipe_size,
                        opened.exit.tcp_not_sent_lowat,
                    )
                    .await
                    .map_err(Error::Connect)?;
                }
                return Ok(outbound::Connected { io, info });
            }
            let receipt = Arc::new(outbound::FlowCompletion::default());
            let info = outbound::ConnectionInfo::new(
                opened.source != CarrierSource::Cold,
                Default::default(),
            )
            .with_initial_upload_consumed(opened.opened.initial_consumed != 0)
            .with_relay_buffer_size(crate::RELAY_BUFFER)
            .with_flow_completion(receipt.clone());
            let io: outbound::BoxStream = Box::new(ManagedFlow {
                trace: outbound::timing::current(),
                quality_reporter: outbound::quality::current_reporter(),
                trailer_reported: false,
                ktls_pipe_size: self.dial.config.ktls_pipe_size,
                tcp_not_sent_lowat: opened.exit.tcp_not_sent_lowat,
                opened: Some(opened),
                receipt,
            });
            Ok(outbound::Connected { io, info })
        })
    }
    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> outbound::ConnectingWithInfo<'a, Box<dyn outbound::Datagrams>> {
        Box::pin(self.open_datagrams(Some(target.clone()), exit))
    }
    fn connect_udp_with_initial<'a>(
        &'a self,
        association: outbound::UdpAssociation,
        target: &'a Target,
        exit: Exit,
        payload: &'a [u8],
    ) -> outbound::ConnectingWithInfo<'a, Box<dyn outbound::Datagrams>> {
        Box::pin(self.datagrams(
            (association == outbound::UdpAssociation::Fixed).then(|| target.clone()),
            exit,
            Some((target, payload)),
            Policy::PipelinedPending,
        ))
    }

    fn udp_session_with_info(
        &self,
        exit: Exit,
    ) -> outbound::ConnectingWithInfo<'_, Box<dyn outbound::Datagrams>> {
        Box::pin(self.open_datagrams(None, exit))
    }

    fn udp_session(&self, exit: Exit) -> outbound::UdpConnecting<'_> {
        // The caller has no packet yet. Hand it a writable association after
        // submitting OPEN. PendingFlow still gates delivery and reports refusals.
        Box::pin(async move {
            self.datagrams(None, exit, None, Policy::PipelinedPending)
                .await
                .map(|connected| connected.io)
        })
    }

    fn notify_network_change<'a>(
        &'a self,
        _exit: Exit,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.invalidate_pool();
        Box::pin(async {})
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn offload_state(stream: &dyn outbound::Stream) -> Option<(usize, bool, Option<u32>)> {
    let any = stream as &dyn std::any::Any;
    if let Some(pending) = any.downcast_ref::<pending::PendingFlow>() {
        return pending.offload_state();
    }
    let managed = any.downcast_ref::<ManagedFlow>()?;
    Some((
        managed.ktls_pipe_size?,
        managed.opened.as_ref()?.opened.flow.ready_raw(),
        managed.tcp_not_sent_lowat,
    ))
}
#[cfg(target_os = "linux")]
pub(crate) fn take_raw(stream: outbound::BoxStream) -> io::Result<outbound::BoxStream> {
    let any: Box<dyn std::any::Any + Send> = stream;
    if any.is::<pending::PendingFlow>() {
        return any.downcast::<pending::PendingFlow>().unwrap().take_raw();
    }
    let mut managed = any
        .downcast::<ManagedFlow>()
        .map_err(|_| invalid("Cage Wire client raw type"))?;
    managed
        .opened
        .take()
        .ok_or_else(|| invalid("Cage Wire client raw ownership"))?
        .opened
        .flow
        .into_raw()
        .map_err(|_| invalid("Cage Wire client raw state"))
}
