//! Explicit ownership of one authenticated carrier and its single active flow.
//! The application must report clean completion before the carrier can be
//! reclaimed; there is no implicit reclaim in Drop.
use super::{
    early::{self, Records},
    flow::{Flow, Role},
    wire::*,
};
use cage_proto::crypto::{KeyMatch, verify_slots};
use outbound::{BoxStream, link, timing};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, timeout_at},
};
use transport::{TlsConnection, server::TlsSession};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submission {
    NotSubmitted,
    PossiblySubmitted,
    Confirmed,
}

#[derive(Debug)]
pub struct OpenError {
    pub submission: Submission,
    pub error: io::Error,
    pub remote_reported: bool,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cage Wire OPEN {:?}: {}", self.submission, self.error)
    }
}
impl std::error::Error for OpenError {}

fn not_submitted(error: io::Error) -> OpenError {
    OpenError {
        submission: Submission::NotSubmitted,
        error,
        remote_reported: false,
    }
}
fn submitted(error: io::Error) -> OpenError {
    OpenError {
        submission: Submission::PossiblySubmitted,
        error,
        remote_reported: false,
    }
}
fn timeout_error(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Cage Wire deadline")
}

#[derive(Clone, Copy)]
struct State {
    settings: CarrierSettings,
    seq: u32,
    established: Instant,
    expires: Instant,
}

impl State {
    fn can_open(&self) -> bool {
        self.seq <= u32::from(self.settings.max_flows)
            && self.expires > Instant::now()
            && self.settings.flags & DRAINING == 0
            && self.established + Duration::from_secs(u64::from(self.settings.max_age))
                > Instant::now()
    }

    fn next(mut self, expires: Instant) -> Option<Self> {
        self.seq = self.seq.checked_add(1)?;
        self.expires =
            expires.min(self.established + Duration::from_secs(u64::from(self.settings.max_age)));
        self.can_open().then_some(self)
    }

    fn reuse_ttl(&self, open: &OpenRequest) -> u16 {
        if self.settings.capabilities & REUSE == 0
            || open.flags & NO_REUSE != 0
            || open.seq >= u32::from(self.settings.max_flows)
        {
            0
        } else {
            self.settings.ttl
        }
    }

    fn ttl(&self) -> u16 {
        if self.seq >= u32::from(self.settings.max_flows) {
            return 0;
        }
        let age_end = self.established + Duration::from_secs(u64::from(self.settings.max_age));
        let remain = age_end.saturating_duration_since(Instant::now()).as_secs();
        if remain < 2 {
            return 0;
        }
        self.settings
            .ttl
            .min(remain.min(u64::from(u16::MAX)) as u16)
    }
}

fn client_transport(tls: TlsConnection) -> io::Result<(BoxStream, Key)> {
    if tls.alpn.as_deref().is_some_and(|p| p != b"http/1.1") {
        return Err(invalid("Cage Wire unexpected ALPN"));
    }
    let binding = tls
        .binding
        .ok_or_else(|| invalid("Cage Wire TLS exporter unavailable"))?;
    Ok((transport::require_close_notify(tls.stream), binding))
}

async fn receive_settings<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    stream: &mut R,
    proof: &AuthProof,
    mode: AuthMode,
) -> io::Result<CarrierSettings> {
    let mut bytes = [0; SETTINGS_LEN];
    stream.read_exact(&mut bytes).await?;
    let settings = proof.parse_settings(bytes, mode)?;
    if settings.pad_len != 0 {
        stream
            .read_exact(&mut [0; MAX_STANDBY_PAD as usize][..usize::from(settings.pad_len)])
            .await?;
    }
    Ok(settings)
}

fn capabilities(open: &OpenRequest, settings: CarrierSettings) -> io::Result<()> {
    if open.flags & UNKNOWN_REQUIRED != 0
        || (open.mode == Mode::UdpFixed && settings.capabilities & UDP == 0)
        || (open.mode == Mode::UdpMulti && settings.capabilities & UDP_MULTI == 0)
    {
        return Err(invalid("Cage Wire unavailable capability"));
    }
    Ok(())
}

fn append_initial(
    request: &mut Vec<u8>,
    open: &OpenRequest,
    initial: &[u8],
    max_wire: usize,
    pad: bool,
) -> io::Result<(usize, PaddingTx, usize)> {
    let mut padding = PaddingTx::new(pad);
    if initial.is_empty() {
        return Ok((0, padding, 0));
    }
    let mut units = 0;
    match open.mode {
        Mode::TcpChunked => {
            if initial.len() > max_wire.saturating_sub(4) {
                return Ok((0, padding, 0));
            }
            let start = request.len();
            let mut pos = 0;
            while pos < initial.len() {
                let remaining = max_wire.saturating_sub(request.len() - start);
                let n = padding.frame(&initial[pos..], remaining, 64 * 1024, request);
                if n == 0 {
                    request.truncate(start);
                    return Ok((0, PaddingTx::new(pad), 0));
                }
                pos += n;
                units += 1;
            }
        }
        Mode::Tcp => {
            if initial.len() > max_wire {
                return Ok((0, padding, 0));
            }
            request.extend_from_slice(initial);
        }
        Mode::UdpFixed | Mode::UdpMulti => {
            let mut window = super::udp::DatagramWindow::default();
            if super::udp::frame_len_with_window(
                initial,
                open.mode == Mode::UdpMulti,
                &mut window,
            )? != initial.len()
            {
                return Err(invalid("Cage Wire UDP initial datagram"));
            }
            if initial.len() > max_wire {
                return Ok((0, padding, 0));
            }
            units = 1;
            request.extend_from_slice(initial);
        }
    }
    Ok((initial.len(), padding, units))
}

#[derive(Clone, Copy, Debug)]
pub struct ClientEnvelope<'a> {
    pub host: &'a str,
    pub path: &'a str,
    pub auth_header: &'a str,
    pub fingerprint: Option<&'a str>,
}

impl<'a> ClientEnvelope<'a> {
    fn encode(self, proof: &AuthProof) -> io::Result<Vec<u8>> {
        if !valid_path(self.path)
            || !valid_auth_header(self.auth_header)
            || self.host.is_empty()
            || self.host.bytes().any(|b| !b.is_ascii_graphic())
        {
            return Err(invalid("invalid Cage Wire handshake fields"));
        }
        let request = proof.encode_http_envelope_with_fingerprint(
            self.host,
            self.path,
            self.auth_header,
            self.fingerprint,
        );
        if request.len() > MAX_HTTP1_HEADER {
            return Err(invalid("Cage Wire request head too long"));
        }
        Ok(request)
    }

    pub fn new(host: &'a str) -> Self {
        Self {
            host,
            path: DEFAULT_HANDSHAKE_PATH,
            auth_header: DEFAULT_AUTH_HEADER,
            fingerprint: None,
        }
    }
}

pub struct ClientCarrier {
    stream: Option<BoxStream>,
    state: State,
}

impl Drop for ClientCarrier {
    fn drop(&mut self) {
        if let Some(mut stream) = self.stream.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
            });
        }
    }
}

pub struct ClientFlow {
    pub flow: Flow,
    pub response: OpenResponse,
    pub initial_consumed: usize,
    pub(crate) remote_record: Option<timing::RemoteRecord>,
    state: State,
}

impl ClientCarrier {
    pub fn settings(&self) -> CarrierSettings {
        self.state.settings
    }
    pub fn next_seq(&self) -> u32 {
        self.state.seq
    }
    pub fn expires(&self) -> Instant {
        self.state.expires
    }
    pub fn usable(&self) -> bool {
        self.state.can_open()
    }
    pub fn stream_mut(&mut self) -> &mut dyn outbound::Stream {
        &mut **self.stream.as_mut().expect("active idle carrier stream")
    }

    /// Gracefully close an idle carrier with `TLS close_notify` instead of dropping raw TCP.
    pub async fn close_idle(mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
        }
    }

    /// Authenticate a Standby carrier for pool prewarming.
    pub async fn authenticate_standby(
        tls: TlsConnection,
        service: &str,
        uuid: &[u8; 16],
        user: &Key,
        envelope: ClientEnvelope<'_>,
        pad_len: u16,
        deadline: Instant,
    ) -> io::Result<Self> {
        let (mut stream, binding) = client_transport(tls)?;
        let ctx = context(service, &binding);
        let proof = AuthProof::new(uuid, user, &binding, &ctx, AuthMode::Standby, pad_len)?;
        let mut request = envelope.encode(&proof)?;
        if pad_len > 0 {
            let start = request.len();
            request.resize(start + usize::from(pad_len), 0);
            getrandom::fill(&mut request[start..]).map_err(io::Error::other)?;
        }
        let established = Instant::now();
        let settings = timeout_at(deadline, async {
            stream.write_all(&request).await?;
            stream.flush().await?;
            receive_settings(&mut stream, &proof, AuthMode::Standby).await
        })
        .await
        .map_err(timeout_error)??;
        let now = Instant::now();
        let expires = if settings.ttl > 1 && settings.flags & DRAINING == 0 {
            now + Duration::from_secs(u64::from(settings.ttl - 1))
        } else {
            let _ = timeout_at(deadline, stream.shutdown()).await;
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "Cage Wire standby permission denied",
            ));
        };
        Ok(Self {
            stream: Some(stream),
            state: State {
                settings,
                seq: 1,
                established,
                expires,
            },
        })
    }

    /// Submit the authenticated OPEN and optional payload after the TLS handshake.
    pub async fn inline(
        tls: TlsConnection,
        service: &str,
        uuid: &[u8; 16],
        user: &Key,
        envelope: ClientEnvelope<'_>,
        open: OpenRequest,
        initial: &[u8],
        threshold: Option<usize>,
        deadline: Instant,
    ) -> Result<ClientFlow, OpenError> {
        Self::send_inline(
            tls, service, uuid, user, envelope, open, initial, threshold, deadline, false,
        )
        .await?
        .confirm()
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_inline(
        tls: TlsConnection,
        service: &str,
        uuid: &[u8; 16],
        user: &Key,
        envelope: ClientEnvelope<'_>,
        open: OpenRequest,
        initial: &[u8],
        threshold: Option<usize>,
        deadline: Instant,
        pad: bool,
    ) -> Result<SentOpen, OpenError> {
        let (mut stream, binding) = client_transport(tls).map_err(not_submitted)?;
        if open.seq != 1 {
            return Err(not_submitted(invalid("Cage Wire initial sequence")));
        }
        let ctx = context(service, &binding);
        let proof = AuthProof::new(uuid, user, &binding, &ctx, AuthMode::Inline, 0)
            .map_err(not_submitted)?;
        let mut init_wire = Vec::with_capacity(initial.len().min(MAX_INIT_DATA_LEN) + 16);
        let (consumed, padding, early_units) =
            append_initial(&mut init_wire, &open, initial, MAX_INIT_DATA_LEN, pad)
                .map_err(not_submitted)?;
        let mut records = proof.records(&ctx);
        let mut request = envelope.encode(&proof).map_err(not_submitted)?;
        records
            .seal(&open.encode().map_err(not_submitted)?, &mut request)
            .map_err(not_submitted)?;
        if !init_wire.is_empty() {
            records
                .seal(&init_wire, &mut request)
                .map_err(not_submitted)?;
        }
        let early_used = init_wire.len();
        let established = Instant::now();
        outbound::submission::advance(outbound::submission::State::PossiblySubmitted);
        timeout_at(deadline, async {
            stream.write_all(&request).await?;
            stream.flush().await
        })
        .await
        .map_err(timeout_error)
        .map_err(submitted)?
        .map_err(submitted)?;
        Ok(SentOpen {
            stream,
            records: Some(records),
            head: ConfirmationHead {
                settings: SettingsSource::Inline { proof, established },
                open,
                consumed,
                early_used,
                early_units,
                padding,
                threshold,
                deadline,
            },
        })
    }

    pub async fn open(
        self,
        open: OpenRequest,
        initial: &[u8],
        threshold: Option<usize>,
        deadline: Instant,
    ) -> Result<ClientFlow, OpenError> {
        self.send_open(open, initial, threshold, deadline, false)
            .await?
            .confirm()
            .await
    }

    pub(crate) async fn send_open(
        mut self,
        open: OpenRequest,
        initial: &[u8],
        threshold: Option<usize>,
        deadline: Instant,
        pad: bool,
    ) -> Result<SentOpen, OpenError> {
        if !self.state.can_open() || open.seq != self.state.seq {
            return Err(not_submitted(invalid(
                "Cage Wire carrier expired or wrong sequence",
            )));
        }
        capabilities(&open, self.state.settings).map_err(not_submitted)?;
        let mut request = open.encode().map_err(not_submitted)?;
        let header_end = request.len();
        let (consumed, padding, early_units) =
            append_initial(&mut request, &open, initial, EARLY_BUDGET, pad)
                .map_err(not_submitted)?;
        let early_used = request.len() - header_end;
        let mut stream = self
            .stream
            .take()
            .ok_or_else(|| not_submitted(invalid("Cage Wire carrier already consumed")))?;
        outbound::submission::advance(outbound::submission::State::PossiblySubmitted);
        timeout_at(deadline, async {
            stream.write_all(&request).await?;
            stream.flush().await
        })
        .await
        .map_err(timeout_error)
        .map_err(submitted)?
        .map_err(submitted)?;
        Ok(SentOpen {
            stream,
            records: None,
            head: ConfirmationHead {
                settings: SettingsSource::Known(self.state),
                open,
                consumed,
                early_used,
                early_units,
                padding,
                threshold,
                deadline,
            },
        })
    }
}

enum SettingsSource {
    Known(State),
    Inline {
        proof: AuthProof,
        established: Instant,
    },
}
pub(crate) struct ConfirmationHead {
    settings: SettingsSource,
    pub open: OpenRequest,
    pub consumed: usize,
    pub early_used: usize,
    pub early_units: usize,
    pub padding: PaddingTx,
    threshold: Option<usize>,
    pub deadline: Instant,
}
pub(crate) struct SentOpen {
    pub records: Option<Records>,
    pub stream: BoxStream,
    pub head: ConfirmationHead,
}
pub(crate) struct ConfirmedOpen {
    state: State,
    open: OpenRequest,
    response: OpenResponse,
    remote_record: Option<timing::RemoteRecord>,
    consumed: usize,
    padding: PaddingTx,
    threshold: Option<usize>,
}
impl SentOpen {
    pub async fn confirm(self) -> Result<ClientFlow, OpenError> {
        let SentOpen {
            mut stream,
            head,
            records,
        } = self;
        let confirmed = head.confirm(&mut stream, |_| {}).await?;
        Ok(confirmed.into_flow(stream, records))
    }
}
impl ConfirmationHead {
    pub async fn confirm<R: tokio::io::AsyncRead + Unpin + ?Sized>(
        self,
        reader: &mut R,
        on_settings: impl FnOnce(bool),
    ) -> Result<ConfirmedOpen, OpenError> {
        let Self {
            settings,
            open,
            consumed,
            padding,
            threshold,
            deadline,
            ..
        } = self;
        let state = match settings {
            SettingsSource::Known(state) => state,
            SettingsSource::Inline { proof, established } => {
                let settings =
                    timeout_at(deadline, receive_settings(reader, &proof, AuthMode::Inline))
                        .await
                        .map_err(timeout_error)
                        .map_err(submitted)?
                        .map_err(submitted)?;
                on_settings(settings.flags & DRAINING != 0);
                State {
                    settings,
                    seq: 1,
                    established,
                    expires: deadline,
                }
            }
        };
        let response = timeout_at(deadline, OpenResponse::read(reader, &open, state.settings))
            .await
            .map_err(timeout_error)
            .map_err(submitted)?
            .map_err(submitted)?;
        let remote_record = timing::current().and_then(|trace| {
            trace.link_connected();
            record_response(&trace, &response)
        });
        if response.status != 0 {
            return Err(OpenError {
                submission: Submission::PossiblySubmitted,
                remote_reported: true,
                error: cage_proto::status::StatusCode::from(response.status)
                    .rejection(response.flags & NO_TARGET_ATTEMPT != 0),
            });
        }
        outbound::submission::advance(outbound::submission::State::Confirmed);
        Ok(ConfirmedOpen {
            state,
            open,
            response,
            remote_record,
            consumed,
            padding,
            threshold,
        })
    }
}
impl ConfirmedOpen {
    pub fn into_flow(self, stream: BoxStream, records: Option<Records>) -> ClientFlow {
        let Self {
            state,
            open,
            response,
            remote_record,
            consumed,
            padding,
            threshold,
        } = self;
        let mut flow = Flow::new(
            stream,
            Role::Client,
            open.mode,
            response,
            state.reuse_ttl(&open),
            threshold,
        );
        flow.uplink_records = records.map(Box::new);
        flow.resume_early_upload(consumed, Vec::new(), 0, super::flow::TxEnd::Open, padding);
        ClientFlow {
            flow,
            response,
            initial_consumed: consumed,
            remote_record,
            state,
        }
    }
}

impl ClientFlow {
    pub async fn finish(
        self,
        clean: bool,
        deadline: Duration,
    ) -> io::Result<Option<ClientCarrier>> {
        let Some((mut stream, expires)) = self.flow.finish_client(clean, deadline).await? else {
            return Ok(None);
        };
        let Some(state) = self.state.next(expires) else {
            let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
            return Ok(None);
        };
        Ok(Some(ClientCarrier {
            stream: Some(stream),
            state,
        }))
    }
}

pub const MAX_HTTP1_HEADER: usize = 8 * 1024;

/// Parse only the request head. The caller retains every byte for HTTP fallback.
pub fn parse_http_head(input: &[u8]) -> io::Result<Option<(usize, http::Uri, http::HeaderMap)>> {
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut fields);
    let status = request
        .parse(input)
        .map_err(|_| invalid("invalid HTTP request head"))?;
    if request.method.is_some_and(|method| method != "GET") {
        return Err(invalid("Cage Wire requires GET"));
    }
    let httparse::Status::Complete(end) = status else {
        if input.len() >= MAX_HTTP1_HEADER {
            return Err(invalid("HTTP request head too long"));
        }
        return Ok(None);
    };
    if end > MAX_HTTP1_HEADER || request.version != Some(1) || !input[..end].ends_with(b"\r\n\r\n")
    {
        return Err(invalid("invalid HTTP/1.1 request head"));
    }
    let path = request
        .path
        .filter(|path| valid_path(path))
        .ok_or_else(|| invalid("invalid request target"))?;
    let uri = path
        .parse()
        .map_err(|_| invalid("invalid request target"))?;
    let mut headers = http::HeaderMap::with_capacity(request.headers.len());
    for field in request.headers {
        let name = http::HeaderName::from_bytes(field.name.as_bytes())
            .map_err(|_| invalid("invalid HTTP field"))?;
        let value = http::HeaderValue::from_bytes(field.value)
            .map_err(|_| invalid("invalid HTTP value"))?;
        headers.append(name, value);
    }
    let mut hosts = headers.get_all(http::header::HOST).iter();
    if hosts.next().is_none_or(|v| v.as_bytes().is_empty()) || hosts.next().is_some() {
        return Err(invalid("invalid Host"));
    }
    Ok(Some((end, uri, headers)))
}

fn parse_standalone_http1_head(
    input: &[u8],
) -> io::Result<Option<(usize, &str, &str, http::HeaderMap)>> {
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut fields);
    let status = request
        .parse(input)
        .map_err(|_| invalid("invalid HTTP request head"))?;
    let httparse::Status::Complete(end) = status else {
        if input.len() >= MAX_HTTP1_HEADER {
            return Err(invalid("HTTP request head too long"));
        }
        return Ok(None);
    };
    if end > MAX_HTTP1_HEADER || request.version != Some(1) || !input[..end].ends_with(b"\r\n\r\n")
    {
        return Err(invalid("invalid HTTP/1.1 request head"));
    }
    let method = request
        .method
        .ok_or_else(|| invalid("invalid HTTP method"))?;
    method
        .parse::<http::Method>()
        .map_err(|_| invalid("invalid HTTP method"))?;
    let raw_target = request
        .path
        .filter(|target| !target.is_empty() && !target.contains('#'))
        .ok_or_else(|| invalid("invalid request target"))?;
    raw_target
        .parse::<http::Uri>()
        .map_err(|_| invalid("invalid request target"))?;
    let mut headers = http::HeaderMap::with_capacity(request.headers.len());
    for field in request.headers {
        let name = http::HeaderName::from_bytes(field.name.as_bytes())
            .map_err(|_| invalid("invalid HTTP field"))?;
        let value = http::HeaderValue::from_bytes(field.value)
            .map_err(|_| invalid("invalid HTTP value"))?;
        headers.append(name, value);
    }
    let mut hosts = headers.get_all(http::header::HOST).iter();
    if hosts
        .next()
        .is_none_or(|v| v.as_bytes().trim_ascii().is_empty())
        || hosts.next().is_some()
    {
        return Err(invalid("invalid Host"));
    }
    Ok(Some((end, method, raw_target, headers)))
}

async fn respond_standalone_not_found(
    stream: &mut BoxStream,
    already_buffered: usize,
    deadline: Instant,
) {
    let response =
        cage_proto::auth_header::default_http1_response_bytes(http::StatusCode::NOT_FOUND);
    let wrote = timeout_at(deadline, async {
        stream.write_all(&response).await?;
        stream.flush().await?;
        stream.shutdown().await
    })
    .await;
    if matches!(wrote, Ok(Ok(()))) {
        let mut remaining = EARLY_BUDGET.saturating_sub(already_buffered);
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            let mut scratch = [0u8; 4096];
            while remaining != 0 {
                let size = remaining.min(scratch.len());
                match stream.read(&mut scratch[..size]).await {
                    Ok(n) if n != 0 => remaining -= n,
                    _ => break,
                }
            }
        })
        .await;
    }
}

pub enum LookupResult<U> {
    Matched {
        user: U,
        mode: AuthMode,
        pad_len: u16,
        proof: AuthProof,
    },
    Invalid,
    RecognizedInvalid,
    Ambiguous,
}

/// A UUID must identify one subject before either rotation slot is tried.
/// Every lookup performs two opens, including unknown and ambiguous UUIDs.
pub fn verify_with_lookup<U, F>(
    binding: &Key,
    ctx: &Key,
    bytes: [u8; AUTH_LEN],
    lookup: F,
) -> LookupResult<U>
where
    U: PartialEq,
    F: FnOnce(&[u8; 16]) -> Vec<(U, Key)>,
{
    use cage_proto::auth_header::AuthDecision;
    let uuid = AuthProof::unmask_uuid(binding, ctx, &bytes);
    let mut candidates = lookup(&uuid);
    let ambiguous =
        candidates.len() > 2 || matches!(candidates.as_slice(), [(a, _), (b, _)] if a != b);
    if ambiguous {
        candidates.clear();
    }
    let keys = std::array::from_fn(|i| candidates.get(i).map(|(_, key)| key));
    match verify_slots(keys, |key| match AuthProof::verify(key, binding, ctx, bytes) {
        AuthDecision::Unrecognized => None,
        AuthDecision::RecognizedInvalid => Some(None),
        AuthDecision::Accepted(accepted) => Some(Some(accepted)),
    }) {
        KeyMatch::Unique(index, Some((mode, pad_len, proof))) => LookupResult::Matched {
            user: candidates.swap_remove(index).0,
            mode,
            pad_len,
            proof,
        },
        KeyMatch::Unique(_, None) | KeyMatch::Ambiguous => LookupResult::RecognizedInvalid,
        KeyMatch::Invalid if !ambiguous => LookupResult::Invalid,
        KeyMatch::Invalid => LookupResult::Ambiguous,
    }
}

pub(crate) struct Http1Auth<U> {
    pub user: U,
    pub mode: AuthMode,
    pub pad_len: u16,
    pub proof: AuthProof,
    pub ctx: Key,
}

pub(crate) fn authenticate_http1_request<U, F>(
    headers: &http::HeaderMap,
    binding: &Key,
    service: &str,
    auth_header: &str,
    lookup: F,
) -> cage_proto::auth_header::AuthDecision<Http1Auth<U>>
where
    U: PartialEq,
    F: FnOnce(&[u8; 16]) -> Vec<(U, Key)>,
{
    use cage_proto::auth_header::AuthDecision;
    if !valid_auth_header(auth_header) {
        return AuthDecision::Unrecognized;
    }
    let Some(bytes) = cage_proto::auth_header::extract_fixed_auth_token(headers, auth_header) else {
        return AuthDecision::Unrecognized;
    };
    let ctx = context(service, binding);
    match verify_with_lookup(binding, &ctx, bytes, lookup) {
        LookupResult::Matched {
            user,
            mode,
            pad_len,
            proof,
        } => AuthDecision::Accepted(Http1Auth {
            user,
            mode,
            pad_len,
            proof,
            ctx,
        }),
        LookupResult::RecognizedInvalid => AuthDecision::RecognizedInvalid,
        LookupResult::Ambiguous | LookupResult::Invalid => AuthDecision::Unrecognized,
    }
}

pub struct ServerAuth<U = usize> {
    stream: BoxStream,
    pub mode: AuthMode,
    pub pad_len: u16,
    pub user: U,
    proof: AuthProof,
    ctx: Key,
    established: Instant,
}

impl<U> ServerAuth<U> {
    /// Construct a `ServerAuth` from a connection already authenticated via HTTP/1.1
    /// request on shared `ingress`.
    pub fn from_http1(
        tls: TlsSession,
        leftover: Vec<u8>,
        kernel: bool,
        user: U,
        mode: AuthMode,
        pad_len: u16,
        proof: AuthProof,
        ctx: Key,
    ) -> Self {
        #[cfg(target_os = "linux")]
        let stream = if kernel {
            tls.into_kernel_tls_candidate()
        } else {
            tls.into_stream()
        };
        #[cfg(not(target_os = "linux"))]
        let stream = {
            let _ = kernel;
            tls.into_stream()
        };
        let stream = transport::require_close_notify(stream);
        let stream = if leftover.is_empty() {
            stream
        } else {
            outbound::with_read_prefix(stream, leftover)
        };
        Self {
            stream,
            mode,
            pad_len,
            user,
            proof,
            ctx,
            established: Instant::now(),
        }
    }

    /// Only the first complete HTTP/1.1 request is eligible for takeover.
    pub async fn accept_standalone<F>(
        tls: TlsSession,
        service: &str,
        path: &str,
        auth_header: &str,
        kernel: bool,
        deadline: Instant,
        mut lookup: F,
    ) -> io::Result<Self>
    where
        U: PartialEq,
        F: FnMut(&[u8; 16]) -> Vec<(U, Key)>,
    {
        if tls.alpn().is_some_and(|p| p != b"http/1.1") {
            return Err(invalid("Cage Wire ALPN"));
        }
        let Some(binding) = tls.export_tls13_binding(EXPORTER_LABEL)? else {
            return Err(invalid("Cage Wire TLS 1.3 required"));
        };
        #[cfg(target_os = "linux")]
        let stream = if kernel {
            tls.into_kernel_tls_candidate()
        } else {
            tls.into_stream()
        };
        #[cfg(not(target_os = "linux"))]
        let stream = {
            let _ = kernel;
            tls.into_stream()
        };
        let mut stream = transport::require_close_notify(stream);
        let mut buf = Vec::with_capacity(256);
        let mut tmp = [0u8; 1024];

        loop {
            let max_read = (MAX_HTTP1_HEADER - buf.len()).min(tmp.len());
            if max_read == 0 {
                return Err(invalid("Cage Wire HTTP header too large"));
            }
            let n = timeout_at(deadline, stream.read(&mut tmp[..max_read]))
                .await
                .map_err(timeout_error)??;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Cage Wire EOF during handshake",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);

            let Some((end, method, raw_target, headers)) = parse_standalone_http1_head(&buf)? else {
                continue;
            };
            let leftover_len = buf.len() - end;
            if method != "GET" || !valid_path(raw_target) || raw_target != path {
                respond_standalone_not_found(&mut stream, leftover_len, deadline).await;
                return Err(invalid("Cage Wire request path or method"));
            }
            let cage_proto::auth_header::AuthDecision::Accepted(auth) =
                authenticate_http1_request(&headers, &binding, service, auth_header, &mut lookup)
            else {
                respond_standalone_not_found(&mut stream, leftover_len, deadline).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Cage Wire authentication",
                ));
            };
            let stream = outbound::with_read_prefix(stream, buf.split_off(end));
            return Ok(Self {
                stream,
                mode: auth.mode,
                pad_len: auth.pad_len,
                user: auth.user,
                proof: auth.proof,
                ctx: auth.ctx,
                established: Instant::now(),
            });
        }
    }

    /// The caller must reserve the initial idle/opening permission before
    /// publishing positive TTL.
    /// Only applicable after takeover. No user flow slots, DNS, or target
    /// operations are involved. An invalid authenticated record never gets a refusal.
    pub(crate) async fn refuse_initial(
        self,
        mut settings: CarrierSettings,
        status: Status,
        deadline: Instant,
    ) -> io::Result<()> {
        if self.mode == AuthMode::Standby {
            return Ok(());
        }
        settings.capabilities &= !REUSE;
        settings.ttl = 0;
        let Some(carrier) = self.publish(settings, deadline).await? else {
            return Ok(());
        };
        let pending = carrier.read_header().await?;
        let status = if !pending.supported() { Status::Unsupported } else { status };
        pending.reject(status as u8, deadline).await
    }

    pub async fn publish(
        mut self,
        settings: CarrierSettings,
        deadline: Instant,
    ) -> io::Result<Option<ServerCarrier>> {
        if self.mode == AuthMode::Standby && self.pad_len > 0 {
            let mut pad = vec![0u8; usize::from(self.pad_len)];
            timeout_at(deadline, self.stream.read_exact(&mut pad))
                .await
                .map_err(timeout_error)??;
        }
        let bytes = self.proof.settings(settings, self.mode)?;
        let total = SETTINGS_LEN + usize::from(settings.pad_len);
        timeout_at(deadline, async {
            let mut record = [0u8; SETTINGS_LEN + MAX_STANDBY_PAD as usize];
            record[..SETTINGS_LEN].copy_from_slice(&bytes);
            self.stream.write_all(&record[..total]).await?;
            self.stream.flush().await
        })
        .await
        .map_err(timeout_error)??;
        let (expires, early) = match self.mode {
            AuthMode::Standby if settings.ttl > 0 && settings.flags & DRAINING == 0 => (
                Instant::now() + Duration::from_secs(u64::from(settings.ttl)),
                None,
            ),
            AuthMode::Inline => (deadline, Some(self.proof.records(&self.ctx))),
            _ => {
                let _ = timeout_at(deadline, self.stream.shutdown()).await;
                return Ok(None);
            }
        };
        Ok(Some(ServerCarrier {
            stream: self.stream,
            state: State {
                settings,
                seq: 1,
                established: self.established,
                expires,
            },
            early,
        }))
    }
}

pub struct ServerCarrier {
    stream: BoxStream,
    state: State,
    early: Option<Records>,
}

pub struct PendingOpen {
    carrier: ServerCarrier,
    pub header: OpenHeader,
    parsed: Option<ParsedOpen>,
    early_records: Option<Records>,
}

pub struct ServerOpening {
    carrier: ServerCarrier,
    pub open: OpenRequest,
}

pub struct ServerFlow {
    pub flow: Flow,
    state: State,
}

impl ServerCarrier {
    pub fn settings(&self) -> CarrierSettings {
        self.state.settings
    }
    pub fn next_seq(&self) -> u32 {
        self.state.seq
    }

    /// Read the next OPEN boundary. On a cold `INITIAL_OPEN` carrier (`seq == 1`),
    /// decrypts the compact `OPEN` AEAD record first without waiting for the
    /// encrypted initial payload record.
    pub async fn read_header(self) -> io::Result<PendingOpen> {
        self.read_until_idle_close(std::future::pending())
            .await?
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    /// Once an idle close wins, never parse or submit a late OPEN. TLS
    /// shutdown is the idle notification, with no extra flow-level bytes.
    pub(crate) async fn read_until_idle_close(
        mut self,
        retire: impl std::future::Future<Output = ()>,
    ) -> io::Result<Option<PendingOpen>> {
        if self.state.seq > u32::from(self.state.settings.max_flows) {
            return Err(invalid("Cage Wire sequence limit"));
        }
        let deadline = self.state.expires.min(
            self.state.established + Duration::from_secs(u64::from(self.state.settings.max_age)),
        );
        if let Some(mut records) = self.early.take() {
            let parsed = timeout_at(deadline, records.read_parsed_open(&mut self.stream))
                .await
                .map_err(timeout_error)??;
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            return Ok(Some(PendingOpen {
                header: OpenHeader::from_parsed(&parsed),
                carrier: self,
                parsed: Some(parsed),
                early_records: Some(records),
            }));
        }
        let header = tokio::select! {
            biased;
            // A complete OPEN already waiting for us still gets the normal
            // admission decision, including a proven draining refusal.
            header = timeout_at(deadline, OpenRequest::read_header(&mut self.stream, self.state.seq)) => {
                header.map_err(timeout_error)??
            }
            _ = retire => {
                let _ = tokio::time::timeout(Duration::from_secs(1), self.stream.shutdown()).await;
                return Ok(None);
            }
        };
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(Some(PendingOpen {
            carrier: self,
            header,
            parsed: None,
            early_records: None,
        }))
    }
}

async fn reject_open(
    stream: &mut dyn outbound::Stream,
    seq: u32,
    status: u8,
    drain_limit: usize,
    deadline: Instant,
) -> io::Result<()> {
    cage_proto::status::StatusCode::from(status).validate_open_error()?;
    let response = OpenResponse {
        seq,
        status,
        flags: NO_TARGET_ATTEMPT,
        dns_us: u32::MAX,
        connect_us: u32::MAX,
        load: 0,
        pad_len: 0,
    };
    timeout_at(deadline, async {
        response.write(stream).await?;
        stream.flush().await
    })
    .await
    .map_err(timeout_error)??;
    drain_rejected(stream, drain_limit).await;
    Ok(())
}

pub(crate) async fn drain_rejected(stream: &mut dyn outbound::Stream, limit: usize) {
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let mut remaining = limit;
        let mut scratch = [0; 4096];
        while remaining != 0 {
            let size = remaining.min(scratch.len());
            match stream.read(&mut scratch[..size]).await {
                Ok(n) if n != 0 => remaining -= n,
                _ => break,
            }
        }
    })
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
}

impl PendingOpen {
    /// Read and structurally validate the complete `OpenRequest` (`OpenHeader + TargetBlock + padding`)
    /// before any `OPEN_ERROR` can be emitted on either cold or warm carriers.
    pub(crate) async fn validate_full(&mut self, deadline: Instant) -> io::Result<()> {
        if self.parsed.is_none() {
            let parsed = timeout_at(deadline, self.header.read_parsed(&mut self.carrier.stream))
                .await
                .map_err(timeout_error)??;
            self.parsed = Some(parsed);
        }
        Ok(())
    }

    pub fn supported(&self) -> bool {
        match &self.parsed {
            Some(ParsedOpen::Known(open)) => capabilities(open, self.carrier.state.settings).is_ok(),
            Some(ParsedOpen::UnsupportedMode { .. }) => false,
            None => self.header.mode.is_some_and(|mode| {
                self.header.flags & UNKNOWN_REQUIRED == 0
                    && (mode != Mode::UdpFixed || self.carrier.state.settings.capabilities & UDP != 0)
                    && (mode != Mode::UdpMulti
                        || self.carrier.state.settings.capabilities & UDP_MULTI != 0)
            }),
        }
    }

    /// Refuse an `OPEN` only after reading and validating the complete bounded `OpenRequest`.
    pub async fn reject(mut self, status: u8, deadline: Instant) -> io::Result<()> {
        self.validate_full(deadline).await?;
        let limit = match &self.early_records {
            Some(_) => early::DRAIN_LIMIT,
            None => early::upload_limit_opt(self.parsed.as_ref().and_then(ParsedOpen::known_mode)),
        };
        reject_open(
            &mut self.carrier.stream,
            self.header.seq,
            status,
            limit,
            deadline,
        )
        .await
    }

    pub async fn target(mut self, deadline: Instant) -> io::Result<ServerOpening> {
        self.validate_full(deadline).await?;
        let open = match self.parsed.take().expect("validated open") {
            ParsedOpen::Known(open) => open,
            ParsedOpen::UnsupportedMode { .. } => {
                return Err(invalid("Cage Wire unsupported OPEN mode"));
            }
        };
        if let Some(records) = self.early_records.take() {
            // The caller can begin dialing as soon as OPEN itself is authenticated.
            self.carrier.stream = early::wrap(self.carrier.stream, records, open.mode);
        }
        Ok(ServerOpening {
            carrier: self.carrier,
            open,
        })
    }
}

impl ServerOpening {
    pub fn supported(&self) -> bool {
        capabilities(&self.open, self.carrier.state.settings).is_ok()
    }

    pub fn reusable(&self) -> bool {
        self.open.mode == Mode::TcpChunked
            && self.open.flags & NO_REUSE == 0
            && self.carrier.state.settings.capabilities & REUSE != 0
            && self.carrier.state.ttl() > 0
    }

    pub async fn reject(mut self, status: u8, deadline: Instant) -> io::Result<()> {
        let (stream, limit) = early::rejection_input(&mut *self.carrier.stream, early::upload_limit(self.open.mode));
        reject_open(
            stream,
            self.open.seq,
            status,
            limit,
            deadline,
        )
        .await
    }

    pub async fn confirm(
        mut self,
        response: OpenResponse,
        threshold: Option<usize>,
        deadline: Instant,
    ) -> io::Result<ServerFlow> {
        if response.seq != self.open.seq
            || response.status != 0
            || !self.supported()
            || self.carrier.state.settings.flags & DRAINING != 0
        {
            return Err(invalid("Cage Wire invalid confirmation"));
        }
        response.validate(&self.open, self.carrier.state.settings)?;
        timeout_at(deadline, async {
            response.write(&mut self.carrier.stream).await?;
            self.carrier.stream.flush().await
        })
        .await
        .map_err(timeout_error)??;
        let stream = self.carrier.stream;
        let flow = Flow::new(
            stream,
            Role::Server,
            self.open.mode,
            response,
            self.carrier.state.reuse_ttl(&self.open),
            threshold,
        );
        Ok(ServerFlow {
            flow,
            state: self.carrier.state,
        })
    }
}

impl ServerFlow {
    pub(crate) async fn check_reusable(&mut self) -> io::Result<bool> {
        if !self.flow.can_finalize() || !self.flow.is_reusable() || self.state.ttl() == 0 {
            return Ok(false);
        }
        self.flow.poll_client_post_fin().await?;
        Ok(self.flow.is_reusable())
    }

    /// Called only after the old flow and all of its resources have settled
    /// (and only with idle_ttl if its new idle slot has been reserved).
    pub async fn finish(
        self,
        clean: bool,
        idle_ttl: Option<u16>,
        deadline: Duration,
    ) -> io::Result<Option<ServerCarrier>> {
        let ttl = idle_ttl
            .map(|ttl| ttl.min(self.state.ttl()))
            .filter(|ttl| *ttl > 0);
        let Some(stream) = self.flow.finish_server(clean, ttl, deadline).await? else {
            return Ok(None);
        };
        let expires = Instant::now() + Duration::from_secs(u64::from(ttl.unwrap()));
        Ok(self.state.next(expires).map(|state| ServerCarrier {
            stream,
            state,
            early: None,
        }))
    }
}

impl transport::prewarm::PoolEntry for ClientCarrier {
    fn stream(&mut self) -> &mut dyn outbound::Stream {
        self.stream_mut()
    }
    fn idle_expires(&self) -> Option<Instant> {
        Some(self.expires())
    }
    fn pause_warming_on_close(&self) -> bool {
        true
    }
    fn reuse_priority(&self) -> bool {
        self.next_seq() > 1
    }
}

/// Boundary passed to the common inbound handler. The stream itself is
/// still at the first application byte; OpenResponse precedes wrapping.
pub(crate) struct OpenContext {
    pub open: OpenRequest,
    state: State,
}

impl ServerOpening {
    pub(crate) fn dispatch(self) -> (BoxStream, OpenContext) {
        (
            early::unwrap_finished(self.carrier.stream),
            OpenContext {
                open: self.open,
                state: self.carrier.state,
            },
        )
    }
}

impl OpenContext {
    pub fn trailer_supported(&self) -> bool {
        self.state.settings.capabilities & CAP_SERVER_TELEMETRY != 0
    }
    pub fn wrap(
        &self,
        stream: BoxStream,
        response: OpenResponse,
        threshold: Option<usize>,
    ) -> ServerFlow {
        let mut flow = Flow::new(
            stream,
            Role::Server,
            self.open.mode,
            response,
            self.state.reuse_ttl(&self.open),
            threshold,
        );
        if self.open.mode == Mode::TcpChunked {
            flow.enable_initial_padding();
        }
        ServerFlow {
            flow,
            state: self.state,
        }
    }
}

fn record_response(trace: &timing::Trace, response: &OpenResponse) -> Option<timing::RemoteRecord> {
    let failure = Status::rejection(response.status);
    let (stages, duration_ms) = [
        ("resolve", response.dns_us),
        ("tcp-connect", response.connect_us),
    ]
    .into_iter()
    .filter(|(_, us)| *us != u32::MAX)
    .map(|(name, us)| (name, f64::from(us) / 1000.0))
    .enumerate()
    .fold(
        (Vec::new(), 0.0),
        |(mut stages, start_ms), (id, (name, duration_ms))| {
            let failure_stage = failure.map(|(stage, _, _, _)| stage);
            let failed = failure_stage == Some(name)
                || name == "tcp-connect" && failure_stage == Some("connect")
                || name == "resolve"
                    && response.status == Status::TimedOut as u8
                    && response.connect_us == u32::MAX;
            stages.push(timing::Stage {
                id,
                parent_id: None,
                name: name.into(),
                start_ms,
                duration_ms,
                status: if failed { "failed" } else { "completed" }.into(),
            });
            (stages, start_ms + duration_ms)
        },
    );
    let remote_record = trace.record_remote(timing::Snapshot {
        duration_ms,
        stages,
        attributes: [("resolvedFamily".into(), f64::from(response.flags & 3))].into(),
        ..Default::default()
    });
    trace.link_event(link::Event::Accepted);
    if cage_proto::status::StatusCode::from(response.status).is_proxy_fault() {
        trace.proxy_failed(response.status.into());
        return remote_record;
    }
    trace.link_event(match failure {
        None => link::Event::Connected,
        Some((stage, code, _, message)) => link::Event::Failed {
            stage: stage.into(),
            code: code.into(),
            message: message.into(),
        },
    });
    remote_record
}

#[cfg(test)]
mod freeze_tests {
    use super::*;

    #[test]
    fn wire_http_limits_exclude_pre_read_bytes_and_preserve_the_request_target() {
        let target = "/a//b%2Fc?b=2&a=%2f?";
        let mut head = format!("GET {target} HTTP/1.1\r\nHost: wire.test\r\n");
        head.push_str(&"X-F: a\r\n".repeat(62));
        head.push_str("X-Last: ");
        head.push_str(&"a".repeat(MAX_HTTP1_HEADER - head.len() - 4));
        head.push_str("\r\n\r\n");
        assert!(
            parse_http_head(&head.as_bytes()[..head.len() - 1])
                .unwrap()
                .is_none()
        );
        let (end, uri, headers) = parse_http_head(&[head.as_bytes(), &[0xff; 128]].concat())
            .unwrap()
            .unwrap();
        assert_eq!(end, MAX_HTTP1_HEADER);
        assert_eq!(headers.len(), 64);
        assert_eq!(uri.path_and_query().unwrap().as_str(), target);
        assert!(parse_http_head(head.replace("X-Last:", "X-Last: a").as_bytes()).is_err());
        let extra = head.replace("X-Last: aaaaaaaaaa", "X-Last: a\r\nY: a");
        assert!(extra.len() < MAX_HTTP1_HEADER);
        assert!(parse_http_head(extra.as_bytes()).is_err());
        for req in [
            "GET / HTTP/1.0\r\nHost: a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n",
            "GET /x#y HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
        ] {
            assert!(parse_http_head(req.as_bytes()).is_err());
        }
    }

    #[test]
    fn proxy_failure_does_not_blame_the_destination() {
        let trace = timing::Trace::default();
        trace.link_start("cage-wire");
        trace.link_connected();
        record_response(
            &trace,
            &OpenResponse {
                seq: 1,
                status: 0x41,
                flags: 0,
                dns_us: u32::MAX,
                connect_us: u32::MAX,
                load: 0,
                pad_len: 0,
            },
        );
        let link = trace.snapshot().link.unwrap();
        assert_eq!(link.proxy_status, Some(0x41));
        assert!(link.target_error.is_none() && link.transport_error.is_none());
    }

    fn open() -> OpenRequest {
        OpenRequest {
            pad_len: 0,
            seq: 1,
            mode: Mode::TcpChunked,
            flags: 0,
            target: Some(outbound::Target {
                host: "target.test".into(),
                port: 443,
            }),
        }
    }

    #[tokio::test]
    async fn coalesced_settings_and_response_strip_authenticated_lengths_before_confirmation() {
        let binding = [2; 32];
        let id = [7; 16];
        let ctx = context("test", &binding);
        let proof = AuthProof::new(
            &id,
            &user_key(&id, &[9; 32]),
            &binding,
            &ctx,
            AuthMode::Inline,
            0,
        )
        .unwrap();
        let response = OpenResponse {
            seq: 1,
            status: 0,
            flags: 0,
            dns_us: 0,
            connect_us: 0,
            load: 0,
            pad_len: 255,
        };
        for (index, pad_len) in [0, 64, 2048].into_iter().enumerate() {
            let settings = CarrierSettings {
                flags: 0,
                capabilities: REUSE,
                ttl: 75,
                max_flows: 128,
                max_age: 900,
                pad_len,
            };
            let head = proof.settings(settings, AuthMode::Inline).unwrap();
            let mut input = head.to_vec();
            input.resize(input.len() + usize::from(pad_len), 0xb1);
            let response = OpenResponse {
                pad_len: if index == 0 { 0 } else { 255 },
                ..response
            };
            input.extend_from_slice(&response.encode());
            input.resize(input.len() + usize::from(response.pad_len), 0xa2);
            let body_at = input.len();
            input.push(0xf3);
            let mut reader = input.as_slice();
            assert_eq!(
                receive_settings(&mut reader, &proof, AuthMode::Inline)
                    .await
                    .unwrap(),
                settings
            );
            let parsed = OpenResponse::read(&mut reader, &open(), settings)
                .await
                .unwrap();
            assert_eq!(parsed.pad_len, response.pad_len);
            assert_eq!(reader, &input[body_at..]);

            if index > 0 {
                let mut truncated_settings = &input[..SETTINGS_LEN + usize::from(pad_len) - 1];
                assert_eq!(
                    receive_settings(&mut truncated_settings, &proof, AuthMode::Inline)
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::UnexpectedEof
                );
                let now = Instant::now();
                let confirmation = ConfirmationHead {
                    settings: SettingsSource::Inline {
                        proof: proof.clone(),
                        established: now,
                    },
                    open: open(),
                    consumed: 0,
                    early_used: 0,
                    early_units: 0,
                    padding: PaddingTx::new(false),
                    threshold: None,
                    deadline: now + Duration::from_secs(1),
                };
                let failure = confirmation
                    .confirm(&mut &input[..body_at - 1], |_| {})
                    .await
                    .err()
                    .unwrap();
                assert_eq!(failure.submission, Submission::PossiblySubmitted);
                assert_eq!(failure.error.kind(), io::ErrorKind::UnexpectedEof);
                let mut padded_rejection = OpenResponse {
                    status: 0x06,
                    ..response
                }
                .encode()
                .to_vec();
                padded_rejection.extend_from_slice(&[0; 255]);
                assert!(
                    OpenResponse::read(&mut padded_rejection.as_slice(), &open(), settings)
                        .await
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn initial_payload_rejects_partial_frames_and_retains_padding_rules() {
        let validate_initial =
            |open: &OpenRequest, bytes: &[u8]| early::Budget::default().validate(open.mode, bytes);
        let mut open = open();
        assert!(validate_initial(&open, &[0, 0, 0, 2, 1]).is_err());
        assert!(validate_initial(&open, &ESCALATE).is_err());
        assert!(validate_initial(&open, &control(FIN, 0, &[])).is_ok());
        let mut data_after_fin = control(FIN, 0, &[]);
        data_after_fin.extend_from_slice(&[0, 0, 0, 1, 1]);
        assert!(validate_initial(&open, &data_after_fin).is_err());
        let mut data_after_padding = Vec::new();
        PaddingTx::new(true).frame(&[1], 16, 16, &mut data_after_padding);
        data_after_padding.extend_from_slice(&[0, 0, 0, 1, 2]);
        assert!(validate_initial(&open, &data_after_padding).is_ok());
        let mut padded_after_data = vec![0, 0, 0, 1, 2];
        PaddingTx::new(true).frame(&[1], 16, 16, &mut padded_after_data);
        assert!(validate_initial(&open, &padded_after_data).is_err());
        open.mode = Mode::UdpFixed;
        assert!(validate_initial(&open, &[0, 1, 1, 0, 0]).is_ok());
        assert!(validate_initial(&open, &[0, 2, 1]).is_err());
    }
}
