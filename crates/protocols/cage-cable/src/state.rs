//! Cage Cable v1 normative stream state machine (orthogonal state variables `phase` + `local_fin` + `remote_fin` + `submitted`)
//! and H2/H3 safe-retry criteria.

use crate::proto::{Event, FlowMode, OpenOk, OpenRequest, StatusCode};
use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Init,
    Opening,
    Established,
    Closed,
    Aborted,
}

/// Uplink pre-open send budget prior to stream confirmation (§5.2).
pub use cage_proto::flow::{MAX_PRE_OPEN_BYTES, MAX_PRE_OPEN_UNITS as MAX_PRE_OPEN_MSGS};
pub(crate) const MAX_PRE_OPEN_PADDING: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamState {
    pub role: Role,
    pub phase: Phase,
    pub local_fin: bool,
    pub remote_fin: bool,
    /// Client-only: atomically set before submitting the initial `OPEN` to the transport, defining the safe-retry boundary.
    pub submitted: bool,
    pub mode: Option<FlowMode>,
    pub requested_caps: u16,
    direct_http: Option<http::Version>,
    pub(crate) proof_ready: bool,
    upload_switched: bool,
    abort_sent: bool,
    abort_received: bool,
    pub local_raw: bool,
    pub remote_raw: bool,
}

impl StreamState {
    pub fn new(role: Role) -> Self {
        Self {
            role,
            phase: Phase::Init,
            local_fin: false,
            remote_fin: false,
            submitted: false,
            mode: None,
            requested_caps: 0,
            direct_http: None,
            proof_ready: false,
            upload_switched: false,
            abort_sent: false,
            abort_received: false,
            local_raw: false,
            remote_raw: false,
        }
    }

    /// HTTP POST on H2/H3. WSS uses new() even in Direct mode.
    pub fn for_http(role: Role, mode: crate::Mode, version: http::Version) -> Self {
        Self {
            direct_http: (mode == crate::Mode::Direct).then_some(version),
            ..Self::new(role)
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self.phase, Phase::Closed | Phase::Aborted)
    }

    // Validate the entire result before exposing any status, retry evidence or DATA.
    fn check_batch(&self, events: &[Event], downlink: bool) -> io::Result<()> {
        if self.phase == Phase::Init
            && !downlink
            && !matches!(events, [Event::Open(_), rest @ ..] if rest.iter().all(|e| matches!(e, Event::Padding(_))))
        {
            return Err(proto_err(
                "OPEN must be followed only by padding in its record",
            ));
        }
        if self.phase == Phase::Closed {
            return Err(proto_err("message after flow closure"));
        }
        if self.phase == Phase::Aborted {
            // Only the opposite direction may have an ABORT in flight.
            let outbound = downlink == (self.role == Role::Server);
            let crossed = if outbound {
                self.abort_received && !self.abort_sent
            } else {
                self.abort_sent && !self.abort_received
            };
            if !crossed || !events.iter().any(|e| matches!(e, Event::Abort { .. })) {
                return Err(proto_err("message after ABORT"));
            }
        }
        if downlink
            && self.phase == Phase::Opening
            && events
                .iter()
                .filter(|e| {
                    matches!(
                        e,
                        Event::OpenOk(_) | Event::OpenError { .. } | Event::Abort { .. }
                    )
                })
                .count()
                != 1
        {
            return Err(proto_err("missing or conflicting OPEN result"));
        }
        if downlink
            && events.iter().any(|e| matches!(e, Event::OpenOk(_)))
            && !matches!(
                events,
                [Event::OpenOk(_), rest @ ..]
                    if rest
                        .iter()
                        .all(|e| matches!(e, Event::Timing(_) | Event::Padding(_)))
            )
        {
            return Err(proto_err(
                "OPEN_OK must be followed only by timing or padding in its record",
            ));
        }
        if let Some(end) = events
            .iter()
            .position(|e| matches!(e, Event::OpenError { .. } | Event::Abort { .. }))
        {
            if !events[..end].iter().all(|e| {
                matches!(e, Event::Padding(_)) || downlink && matches!(e, Event::Timing(_))
            }) || !events[end + 1..]
                .iter()
                .all(|e| matches!(e, Event::Padding(_)))
            {
                return Err(proto_err("invalid terminal batch"));
            }
        }
        Ok(())
    }

    /// Validates and applies a batch of outbound events atomically (leaves state unchanged on error).
    pub fn apply_outbound_batch(&mut self, events: &[Event]) -> io::Result<()> {
        self.check_batch(events, self.role == Role::Server)?;
        let mut next = self.clone();
        for ev in events {
            if next.local_fin {
                return Err(proto_err("event after local FIN"));
            }
            next.apply_outbound_event(ev)?;
        }
        *self = next;
        Ok(())
    }

    /// Fast path: validates a single outbound TCP DATA frame without building an event slice or cloning state.
    pub fn apply_outbound_data(&self) -> io::Result<()> {
        if self.mode.is_some_and(FlowMode::is_udp) {
            return Err(proto_err("TCP DATA not allowed on UDP association"));
        }
        if self.local_fin {
            return Err(proto_err("DATA not allowed after local FIN"));
        }
        match (self.role, self.phase) {
            (Role::Client, Phase::Opening | Phase::Established)
            | (Role::Server, Phase::Established) => Ok(()),
            _ => Err(proto_err("DATA cannot be sent in current state")),
        }
    }

    /// Raw DATA has no event or batch on the wire. The direction must already
    /// have crossed its Raw boundary; normal DATA/FIN phase checks remain.
    pub fn apply_outbound_raw_data(&self) -> io::Result<()> {
        if !self.local_raw {
            return Err(proto_err("raw DATA before outbound Raw boundary"));
        }
        self.apply_outbound_data()
    }

    fn apply_inbound_data(&self) -> io::Result<()> {
        if self.mode.is_some_and(FlowMode::is_udp) {
            return Err(proto_err("TCP DATA not allowed from peer on UDP association"));
        }
        if self.remote_fin {
            return Err(proto_err("DATA not allowed after remote FIN"));
        }
        match (self.role, self.phase) {
            (Role::Server, Phase::Opening | Phase::Established)
            | (Role::Client, Phase::Established) => Ok(()),
            _ => Err(proto_err("DATA cannot be received in current state")),
        }
    }

    pub fn apply_inbound_raw_data(&self) -> io::Result<()> {
        if !self.remote_raw {
            return Err(proto_err("raw DATA before inbound Raw boundary"));
        }
        self.apply_inbound_data()
    }

    /// Validates and applies a batch of inbound peer events atomically (leaves state unchanged on error).
    pub fn apply_inbound_batch(&mut self, events: &[Event]) -> io::Result<()> {
        self.check_batch(events, self.role == Role::Client)?;
        let mut next = self.clone();
        for ev in events {
            if next.remote_fin {
                return Err(proto_err("event after remote FIN"));
            }
            next.apply_inbound_event(ev)?;
        }
        *self = next;
        Ok(())
    }

    pub(crate) fn direct_http_proof(&self) -> bool {
        self.direct_http.is_some()
    }

    pub fn uses_raw(&self) -> bool {
        matches!(
            self.direct_http,
            Some(http::Version::HTTP_2 | http::Version::HTTP_3)
        ) && self.mode == Some(FlowMode::Tcp)
    }

    /// Direct HTTP only. The response proof unlocks the upload independently
    /// of OPEN_OK, which alone unlocks the download and completes admission.
    pub(crate) fn end_aead(&mut self) -> io::Result<bool> {
        if self.direct_http.is_none()
            || !self.proof_ready
            || self.upload_switched
            || !matches!(self.phase, Phase::Opening | Phase::Established)
        {
            return Err(proto_err("unexpected AEAD_END"));
        }
        let raw = self.uses_raw();
        match self.role {
            Role::Client if !self.local_fin => self.local_raw = raw,
            Role::Server if !self.remote_fin => self.remote_raw = raw,
            _ => return Err(proto_err("AEAD_END after FIN")),
        }
        self.upload_switched = true;
        Ok(raw)
    }

    fn begin_open(&mut self, request: &OpenRequest, sender: Role) -> io::Result<()> {
        if sender != Role::Client || self.phase != Phase::Init {
            return Err(proto_err("unexpected OPEN"));
        }
        request.validate_mode_and_flags()?;
        self.phase = Phase::Opening;
        self.submitted = self.role == Role::Client;
        self.mode = Some(request.mode);
        // Only applicable optional extensions may be confirmed.
        let optional = if self.direct_http == Some(http::Version::HTTP_3) && request.mode.is_udp() {
            crate::proto::CAP_H3_DATAGRAM
        } else {
            0
        };
        self.requested_caps = request.capabilities & optional;
        Ok(())
    }

    fn confirm_open(&mut self, ok: &OpenOk, sender: Role) -> io::Result<()> {
        if sender != Role::Server || self.phase != Phase::Opening {
            return Err(proto_err("unexpected OPEN_OK"));
        }
        if ok.capabilities & !self.requested_caps != 0 {
            return Err(proto_err("unsolicited capability"));
        }
        match self.role {
            Role::Server => self.local_raw = self.uses_raw(),
            Role::Client => self.remote_raw = self.uses_raw(),
        }
        self.phase = Phase::Established;
        Ok(())
    }

    fn apply_outbound_event(&mut self, ev: &Event) -> io::Result<()> {
        match ev {
            Event::Padding(_) => Ok(()),
            Event::Timing(_) => {
                if self.role != Role::Server {
                    return Err(proto_err("client must not send TIMING"));
                }
                if self.is_terminal() {
                    return Err(proto_err("TIMING not allowed in terminal state"));
                }
                Ok(())
            }
            Event::Open(request) => self.begin_open(request, self.role),
            Event::OpenOk(ok) => self.confirm_open(ok, self.role),
            Event::OpenError { code, .. } => {
                code.validate_open_error()?;
                if self.role != Role::Server || self.phase != Phase::Opening {
                    return Err(proto_err("unexpected outbound OPEN_ERROR"));
                }
                self.phase = Phase::Closed;
                Ok(())
            }
            Event::Data(_) if self.local_raw => {
                Err(proto_err("framed DATA after outbound Raw boundary"))
            }
            Event::Data(_) => self.apply_outbound_data(),
            Event::Datagram(_) | Event::MultiDatagram(_) => {
                let expected = if matches!(ev, Event::MultiDatagram(_)) {
                    Some(FlowMode::UdpMulti)
                } else {
                    Some(FlowMode::UdpFixed)
                };
                if self.mode == Some(FlowMode::Tcp) {
                    return Err(proto_err("DATAGRAM not allowed on TCP stream"));
                }
                if self.mode != expected {
                    return Err(proto_err("datagram mode mismatch"));
                }
                if self.local_fin {
                    return Err(proto_err("DATAGRAM not allowed after local FIN"));
                }
                match (self.role, self.phase) {
                    (Role::Client, Phase::Opening | Phase::Established)
                    | (Role::Server, Phase::Established) => Ok(()),
                    _ => Err(proto_err("DATAGRAM cannot be sent in current state")),
                }
            }
            Event::Fin => {
                if self.local_fin {
                    return Err(proto_err("duplicate outbound FIN"));
                }
                match (self.role, self.phase) {
                    (Role::Client, Phase::Opening) => {
                        self.local_fin = true;
                        Ok(())
                    }
                    (_, Phase::Established) => {
                        self.local_fin = true;
                        if self.remote_fin {
                            self.phase = Phase::Closed;
                        }
                        Ok(())
                    }
                    _ => Err(proto_err("FIN cannot be sent in current state")),
                }
            }
            Event::Abort { code } => {
                code.validate_abort(self.role == Role::Client)?;
                self.abort_sent = true;
                if self.local_fin {
                    return Err(proto_err("ABORT after FIN"));
                }
                if self.phase == Phase::Aborted {
                    // Concurrent ABORT is idempotent.
                    return Ok(());
                }
                if matches!(self.phase, Phase::Init | Phase::Closed) {
                    return Err(proto_err("ABORT cannot be sent in current state"));
                }
                self.phase = Phase::Aborted;
                Ok(())
            }
        }
    }

    fn apply_inbound_event(&mut self, ev: &Event) -> io::Result<()> {
        match ev {
            Event::Padding(_) => Ok(()),
            Event::Timing(_) => {
                if self.role != Role::Client {
                    return Err(proto_err("server must not receive TIMING"));
                }
                if self.is_terminal() {
                    return Err(proto_err("TIMING not allowed in terminal state"));
                }
                Ok(())
            }
            Event::Open(request) => self.begin_open(request, self.role.peer()),
            Event::OpenOk(ok) => self.confirm_open(ok, self.role.peer()),
            Event::OpenError { code, .. } => {
                code.validate_open_error()?;
                if self.role != Role::Client || self.phase != Phase::Opening {
                    return Err(proto_err("unexpected inbound OPEN_ERROR"));
                }
                self.phase = Phase::Closed;
                Ok(())
            }
            Event::Data(_) if self.remote_raw => {
                Err(proto_err("framed DATA after inbound Raw boundary"))
            }
            Event::Data(_) => self.apply_inbound_data(),
            Event::Datagram(_) | Event::MultiDatagram(_) => {
                let expected = if let Event::MultiDatagram(packet) = ev {
                    // Validate every source before the receive loop delivers the first packet.
                    if self.role == Role::Client {
                        crate::proto::validate_packet(packet, true, true)?;
                    }
                    Some(FlowMode::UdpMulti)
                } else {
                    Some(FlowMode::UdpFixed)
                };
                if self.mode == Some(FlowMode::Tcp) {
                    return Err(proto_err("DATAGRAM not allowed on TCP stream"));
                }
                if self.mode != expected {
                    return Err(proto_err("datagram mode mismatch"));
                }
                if self.remote_fin {
                    return Err(proto_err("DATAGRAM not allowed after remote FIN"));
                }
                match (self.role, self.phase) {
                    (Role::Server, Phase::Opening | Phase::Established)
                    | (Role::Client, Phase::Established) => Ok(()),
                    _ => Err(proto_err("DATAGRAM cannot be received in current state")),
                }
            }
            Event::Fin => {
                if self.remote_fin {
                    return Err(proto_err("duplicate inbound FIN"));
                }
                match (self.role, self.phase) {
                    (Role::Server, Phase::Opening) => {
                        self.remote_fin = true;
                        Ok(())
                    }
                    (_, Phase::Established) => {
                        self.remote_fin = true;
                        if self.local_fin {
                            self.phase = Phase::Closed;
                        }
                        Ok(())
                    }
                    _ => Err(proto_err("FIN cannot be received in current state")),
                }
            }
            Event::Abort { code } => {
                code.validate_abort(self.role == Role::Server)?;
                self.abort_received = true;
                if self.remote_fin {
                    return Err(proto_err("ABORT after FIN"));
                }
                if self.phase == Phase::Aborted {
                    return Ok(());
                }
                if matches!(self.phase, Phase::Init | Phase::Closed) {
                    return Err(proto_err("ABORT cannot be received in current state"));
                }
                self.phase = Phase::Aborted;
                Ok(())
            }
        }
    }

    /// Truncation check on peer transport EOF (HTTP `END_STREAM` / Trailers):
    /// valid only if already in a terminal state (`Closed` / `Aborted`) or after receiving a valid application `FIN`;
    /// otherwise must be flagged as abnormal truncation and transitioned to `Aborted`.
    pub fn on_transport_eof(&mut self, trailers_ok: bool) -> io::Result<()> {
        if !trailers_ok {
            self.phase = Phase::Aborted;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "missing or invalid grpc-status trailers in gRPC response",
            ));
        }
        if self.phase == Phase::Closed || self.remote_fin {
            return Ok(());
        }
        if self.phase == Phase::Aborted {
            return Ok(());
        }
        self.phase = Phase::Aborted;
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "stream ended without authenticated FIN (possible truncation)",
        ))
    }
}

const OUTBOUND_FRAMED: u8 = 1;
const INBOUND_FRAMED: u8 = 2;
const OUTBOUND_RAW: u8 = 4;
const INBOUND_RAW: u8 = 8;

/// One state machine per POST or WebSocket Upgrade.
/// Control transitions linearize at the release store while holding the mutex.
/// A DATA check linearizes at its acquire load, or under the same mutex on a miss.
pub(crate) struct SharedStreamState {
    state: Mutex<StreamState>,
    submission: Option<outbound::submission::Tracker>,
    data_permissions: AtomicU8,
    upload_close: tokio::sync::Notify,
}

impl SharedStreamState {
    pub(crate) fn new(state: StreamState) -> Self {
        Self {
            upload_close: tokio::sync::Notify::new(),
            data_permissions: AtomicU8::new(Self::permissions(&state)),
            submission: if state.role == Role::Client {
                outbound::submission::Tracker::current()
            } else {
                None
            },
            state: Mutex::new(state),
        }
    }

    fn permissions(state: &StreamState) -> u8 {
        if state.phase != Phase::Established || state.mode != Some(FlowMode::Tcp) {
            return 0;
        }
        let mut permissions = 0;
        if !state.local_fin {
            if state.local_raw {
                permissions |= OUTBOUND_RAW;
            } else {
                permissions |= OUTBOUND_FRAMED;
            }
        }
        if !state.remote_fin {
            if state.remote_raw {
                permissions |= INBOUND_RAW;
            } else {
                permissions |= INBOUND_FRAMED;
            }
        }
        permissions
    }

    fn permits(&self, direction: u8) -> bool {
        self.data_permissions.load(Ordering::Acquire) & direction != 0
    }

    pub(crate) fn inspect<T>(&self, f: impl FnOnce(&StreamState) -> T) -> T {
        f(&self.state.lock().unwrap())
    }

    pub(crate) fn update<T>(&self, f: impl FnOnce(&mut StreamState) -> T) -> T {
        let mut state = self.state.lock().unwrap();
        let result = f(&mut state);
        // EOF validation can abort a stream on error. Publish its resulting state too.
        self.data_permissions
            .store(Self::permissions(&state), Ordering::Release);
        result
    }

    pub(crate) fn apply_outbound_batch(&self, events: &[Event]) -> io::Result<Phase> {
        if is_data_batch(events) && self.permits(OUTBOUND_FRAMED) {
            return Ok(Phase::Established);
        }
        self.update(|state| state.apply_outbound_batch(events).map(|()| state.phase))
    }

    pub(crate) fn apply_inbound_batch(&self, events: &[Event]) -> io::Result<Phase> {
        if is_data_batch(events) && self.permits(INBOUND_FRAMED) {
            return Ok(Phase::Established);
        }
        let phase = self.update(|state| {
            state.apply_inbound_batch(events)?;
            if state.role == Role::Client
                && state.mode.is_some_and(FlowMode::is_udp)
                && state.remote_fin
                && !state.local_fin
            {
                self.request_upload_close();
            }
            Ok::<_, io::Error>(state.phase)
        })?;
        if let Some(tracker) = &self.submission
            && matches!(events.first(), Some(Event::OpenOk(_)))
        {
            tracker.advance(outbound::submission::State::Confirmed);
        }
        Ok(phase)
    }

    pub(crate) fn request_upload_close(&self) {
        self.upload_close.notify_one();
    }

    pub(crate) async fn wait_for_upload_close(&self) {
        self.upload_close.notified().await;
    }

    // Only the reliable writer checks this, after it has selected a payload.
    // FIN, ABORT and HTTP Datagrams never require an AEAD_END.
    pub(crate) fn begin_regular_upload(&self) -> io::Result<bool> {
        self.update(|state| {
            if state.phase == Phase::Opening && !state.proof_ready {
                return Ok(false);
            }
            state.end_aead()?;
            Ok(true)
        })
    }

    /// The encoder already owns the payload. Its length does not enter DATA validation.
    pub(crate) fn apply_outbound_data(&self) -> io::Result<()> {
        if self.permits(OUTBOUND_FRAMED) {
            return Ok(());
        }
        self.update(|state| state.apply_outbound_batch(&[Event::Data(bytes::Bytes::new())]))
    }

    pub(crate) fn apply_outbound_raw_data(&self) -> io::Result<()> {
        if self.permits(OUTBOUND_RAW) {
            return Ok(());
        }
        self.inspect(StreamState::apply_outbound_raw_data)
    }

    pub(crate) fn apply_inbound_raw_data(&self) -> io::Result<Phase> {
        if self.permits(INBOUND_RAW) {
            return Ok(Phase::Established);
        }
        self.inspect(|state| state.apply_inbound_raw_data().map(|()| state.phase))
    }

    pub(crate) fn abort(&self) {
        self.update(|state| {
            state.phase = Phase::Aborted;
        });
    }

    pub(crate) fn is_unframed_abort(&self) -> bool {
        self.inspect(|state| state.phase == Phase::Aborted && !state.abort_sent)
    }

    /// Abort the flow on an inbound fault unless an outbound rejection or ABORT
    /// is already committed and flushing its terminal response.
    pub(crate) fn abort_unless_closing_outbound(&self) -> bool {
        self.update(|state| {
            if (state.phase == Phase::Closed && !state.local_fin) || state.abort_sent {
                false
            } else {
                state.phase = Phase::Aborted;
                true
            }
        })
    }
}

fn is_data_batch(events: &[Event]) -> bool {
    matches!(
        events,
        [Event::Data(_)] | [Event::Data(_), Event::Padding(_)]
    )
}

/// HTTP/2 `GOAWAY` safe-retry criterion (RFC 9113 §6.8):
/// only under `Mode::Direct` (direct to origin) does `stream_id > last_stream_id` prove the origin did not process the stream;
/// under `Mode::Cdn`, `GOAWAY` comes from an untrusted edge node, so a submitted `OPEN` must never be retried automatically.
pub fn can_retry_h2_goaway(
    mode: crate::auth::Mode,
    submitted: bool,
    stream_id: Option<u32>,
    last_stream_id: u32,
) -> bool {
    if !submitted {
        return true;
    }
    mode == crate::auth::Mode::Direct && stream_id.is_some_and(|id| id > last_stream_id)
}

/// HTTP/3 `GOAWAY` safe-retry criterion (RFC 9114 §5.2):
/// only under `Mode::Direct` does `stream_id >= goaway_id` prove the origin did not process the stream;
/// under `Mode::Cdn`, a submitted `OPEN` must never be retried automatically.
pub fn can_retry_h3_goaway(
    mode: crate::auth::Mode,
    submitted: bool,
    stream_id: Option<u64>,
    goaway_id: u64,
) -> bool {
    if !submitted {
        return true;
    }
    mode == crate::auth::Mode::Direct && stream_id.is_some_and(|id| id >= goaway_id)
}

fn proto_err(msg: &'static str) -> io::Error {
    StatusCode::ProtocolError.into_io_error(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::sync::Barrier;

    fn opening_client(mode: FlowMode, direct_http: bool) -> SharedStreamState {
        let state = SharedStreamState::new(StreamState::for_http(
            Role::Client,
            if direct_http {
                crate::Mode::Direct
            } else {
                crate::Mode::Cdn
            },
            http::Version::HTTP_2,
        ));
        let open = vec![Event::Open(OpenRequest {
            mode,
            target: outbound::Target {
                host: "localhost".into(),
                port: 80,
            },
            capabilities: 0,
        })];
        state.apply_outbound_batch(&open).unwrap();
        state.update(|s| s.proof_ready = direct_http);
        state
    }

    #[test]
    fn datagram_grant_is_exclusive_to_direct_h3_udp() {
        use crate::{Mode, proto::CAP_H3_DATAGRAM};
        use http::Version;
        for (mode, version, allowed) in [
            (Mode::Direct, Version::HTTP_2, false),
            (Mode::Direct, Version::HTTP_3, true),
            (Mode::Cdn, Version::HTTP_3, false),
        ] {
            let mut state = StreamState::for_http(Role::Server, mode, version);
            state
                .apply_inbound_batch(&[Event::Open(OpenRequest {
                    mode: FlowMode::UdpFixed,
                    target: outbound::Target {
                        host: "localhost".into(),
                        port: 53,
                    },
                    capabilities: CAP_H3_DATAGRAM | 6,
                })])
                .unwrap();
            assert!(!state.uses_raw());
            assert!(state.apply_outbound_batch(&[Event::open_ok(6)]).is_err());
            assert_eq!(
                state
                    .apply_outbound_batch(&[Event::open_ok(CAP_H3_DATAGRAM)])
                    .is_ok(),
                allowed
            );
            if !allowed {
                state.apply_outbound_batch(&[Event::open_ok(0)]).unwrap();
            }
        }
    }

    #[test]
    fn a_request_never_accepts_a_second_open() {
        for mode in [FlowMode::Tcp, FlowMode::UdpFixed] {
            let open = Event::Open(OpenRequest {
                mode,
                target: outbound::Target {
                    host: "localhost".into(),
                    port: 443,
                },
                capabilities: 0,
            });
            let mut server = StreamState::new(Role::Server);
            let batch = std::slice::from_ref(&open);
            assert!(
                server
                    .apply_inbound_batch(&[open.clone(), open.clone()])
                    .is_err()
            );
            server.apply_inbound_batch(batch).unwrap();
            assert!(server.apply_inbound_batch(batch).is_err());
            server.apply_outbound_batch(&[Event::open_ok(0)]).unwrap();
            assert!(server.apply_inbound_batch(batch).is_err());
            server.apply_outbound_batch(&[Event::Fin]).unwrap();
            assert!(server.apply_inbound_batch(batch).is_err());
            server.apply_inbound_batch(&[Event::Fin]).unwrap();
            assert_eq!(server.phase, Phase::Closed);
            assert!(server.apply_inbound_batch(batch).is_err());
        }
    }

    #[test]
    fn established_data_permissions_follow_both_half_closes() {
        let data = [
            Event::Data(Bytes::from_static(b"x")),
            Event::Padding(Bytes::from_static(&[0])),
        ];
        for raw in [false, true] {
            let flow = opening_client(FlowMode::Tcp, raw);
            assert!(flow.apply_outbound_data().is_ok());
            assert!(flow.apply_inbound_batch(&data).is_err());
            assert!(flow.apply_inbound_raw_data().is_err());
            if raw {
                flow.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
                assert!(flow.update(StreamState::end_aead).unwrap());
                assert!(flow.apply_outbound_data().is_err());
                assert!(flow.apply_inbound_batch(&data).is_err());
            } else {
                flow.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
            }
            let outbound = || {
                if raw {
                    flow.apply_outbound_raw_data()
                } else {
                    flow.apply_outbound_data()
                }
            };
            let inbound = || {
                if raw {
                    flow.apply_inbound_raw_data()
                } else {
                    flow.apply_inbound_batch(&data)
                }
            };
            // Both calls must complete while the cold state is locked.
            std::thread::scope(|threads| {
                let guard = flow.state.lock().unwrap();
                let (sent, received) = std::sync::mpsc::channel();
                threads.spawn(move || {
                    assert!(outbound().is_ok());
                    assert_eq!(inbound().unwrap(), Phase::Established);
                    let _ = sent.send(());
                });
                let completed = received.recv_timeout(std::time::Duration::from_secs(2));
                drop(guard);
                completed.expect("established DATA took the control-state mutex");
            });

            let start = Barrier::new(2);
            std::thread::scope(|threads| {
                let remote_fin = threads.spawn(|| {
                    start.wait();
                    flow.apply_inbound_batch(&[Event::Fin]).unwrap();
                });
                start.wait();
                assert!(outbound().is_ok());
                remote_fin.join().unwrap();
            });
            assert!(inbound().is_err());
            assert!(outbound().is_ok());
            assert_eq!(
                flow.apply_outbound_batch(&[Event::Fin]).unwrap(),
                Phase::Closed
            );
            assert!(inbound().is_err());
            assert!(outbound().is_err());
        }
    }

    #[test]
    fn terminal_batch_must_be_valid_before_confirming_or_rejecting() {
        let abort = Event::Abort {
            code: StatusCode::Cancelled,
        };
        let reject = Event::OpenError {
            code: StatusCode::ProxyFailed,
            no_target_attempt: true,
            load_hint: None,
            server_flags: 0,
        };
        let pad = Event::Padding(Bytes::from_static(&[0]));
        let flow = opening_client(FlowMode::Tcp, false);
        for batch in [
            vec![pad.clone()],
            vec![Event::Timing(Default::default())],
            vec![Event::open_ok(0), abort.clone()],
            vec![abort.clone(), abort.clone()],
            vec![abort.clone(), reject.clone()],
        ] {
            assert!(flow.apply_inbound_batch(&batch).is_err());
        }
        flow.apply_inbound_batch(&[Event::Timing(Default::default()), reject, pad.clone()])
            .unwrap();
        assert!(flow.apply_inbound_batch(&[pad.clone()]).is_err());
        flow.update(|s| s.on_transport_eof(true)).unwrap();
        let flow = opening_client(FlowMode::Tcp, false);
        flow.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
        assert!(
            flow.apply_inbound_batch(&[Event::Data(Bytes::from_static(b"x")), abort.clone()])
                .is_err()
        );
        flow.apply_inbound_batch(&[abort.clone(), pad]).unwrap();
        assert!(
            flow.apply_inbound_batch(std::slice::from_ref(&abort))
                .is_err()
        );
        flow.apply_outbound_batch(std::slice::from_ref(&abort))
            .unwrap();
        assert!(flow.apply_outbound_batch(&[abort]).is_err());
        flow.update(|s| s.on_transport_eof(true)).unwrap();
    }

    #[test]
    fn invalid_batches_roll_back_and_terminal_errors_revoke_data() {
        let data = Event::Data(Bytes::from_static(b"x"));
        for abort in [false, true] {
            let flow = opening_client(FlowMode::Tcp, false);
            flow.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
            assert!(
                flow.apply_outbound_batch(&[Event::Fin, data.clone()])
                    .is_err()
            );
            assert!(flow.apply_inbound_batch(&[Event::open_ok(0)]).is_err());
            assert!(flow.apply_outbound_data().is_ok());
            assert!(flow.apply_inbound_raw_data().is_err());
            assert!(
                flow.apply_inbound_batch(std::slice::from_ref(&data))
                    .is_ok()
            );
            if abort {
                flow.apply_inbound_batch(&[Event::Abort {
                    code: StatusCode::Reset,
                }])
                .unwrap();
            } else {
                assert!(flow.update(|state| state.on_transport_eof(false)).is_err());
            }
            assert!(flow.apply_outbound_data().is_err());
            assert!(
                flow.apply_inbound_batch(std::slice::from_ref(&data))
                    .is_err()
            );
        }
        let udp = opening_client(FlowMode::UdpFixed, true);
        udp.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
        assert!(udp.apply_outbound_data().is_err());
        assert!(udp.apply_inbound_batch(&[data]).is_err());
    }

    #[test]
    fn remote_abort_races_outbound_data_and_revokes_later_writes() {
        let flow = opening_client(FlowMode::Tcp, true);
        flow.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
        assert!(flow.update(StreamState::end_aead).unwrap());
        let start = Barrier::new(2);
        let published = Barrier::new(2);
        std::thread::scope(|threads| {
            threads.spawn(|| {
                start.wait();
                flow.apply_inbound_batch(&[Event::Abort {
                    code: StatusCode::Reset,
                }])
                .unwrap();
                published.wait();
            });
            start.wait();
            // These writes may linearize on either side of the concurrent ABORT.
            for _ in 0..256 {
                if flow.apply_outbound_raw_data().is_err() {
                    break;
                }
            }
            published.wait();
            assert!(flow.apply_outbound_raw_data().is_err());
            assert!(flow.apply_inbound_raw_data().is_err());
        });
    }

    #[test]
    fn fin_cannot_be_followed_by_padding_or_timing() {
        let flow = opening_client(FlowMode::Tcp, false);
        assert!(
            flow.apply_outbound_batch(&[Event::Fin, Event::Padding(Bytes::new())])
                .is_err()
        );
        flow.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
        assert!(
            flow.apply_inbound_batch(&[Event::Fin, Event::Timing(Box::default())])
                .is_err()
        );
        flow.apply_inbound_batch(&[Event::Fin]).unwrap();
        assert!(
            flow.apply_inbound_batch(&[Event::Padding(Bytes::from_static(&[1]))])
                .is_err()
        );
    }

    #[test]
    fn direct_http_tcp_switches_each_direction_without_a_capability() {
        let flow = opening_client(FlowMode::Tcp, true);
        let ok = Event::open_ok(0);
        flow.update(|s| s.proof_ready = false);
        assert!(flow.update(StreamState::end_aead).is_err());
        flow.update(|s| s.proof_ready = true);
        assert!(flow.apply_inbound_batch(&[ok.clone(), Event::Fin]).is_err());
        assert!(
            flow.apply_inbound_batch(&[ok.clone(), Event::Data(Bytes::from_static(b"x"))])
                .is_err()
        );
        flow.apply_inbound_batch(&[ok]).unwrap();
        assert!(flow.apply_inbound_raw_data().is_ok());
        assert!(flow.apply_outbound_raw_data().is_err());
        assert!(flow.update(StreamState::end_aead).unwrap());
        assert!(flow.apply_outbound_raw_data().is_ok());

        let flow = opening_client(FlowMode::Tcp, false);
        flow.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
        assert!(flow.update(StreamState::end_aead).is_err());
        assert!(flow.apply_outbound_data().is_ok());
        assert!(flow.apply_inbound_raw_data().is_err());
    }

    #[test]
    fn open_ok_must_be_isolated_across_all_modes_and_transports() {
        let ok = Event::open_ok(0);
        let timing = Event::Timing(Box::default());
        let pad = Event::Padding(Bytes::from_static(&[0]));
        let abort = Event::Abort {
            code: StatusCode::Cancelled,
        };
        let reject = Event::OpenError {
            code: StatusCode::Refused,
            no_target_attempt: false,
            load_hint: None,
            server_flags: 0,
        };
        let target = outbound::Target {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let multi = crate::proto::pack_multi_datagram(&target, b"hi").unwrap();

        let cases = [
            (
                crate::Mode::Direct,
                Some(http::Version::HTTP_2),
                FlowMode::Tcp,
                0,
            ),
            (
                crate::Mode::Cdn,
                Some(http::Version::HTTP_2),
                FlowMode::Tcp,
                0,
            ),
            (crate::Mode::Direct, None, FlowMode::Tcp, 0),
            (crate::Mode::Cdn, None, FlowMode::Tcp, 0),
            (
                crate::Mode::Direct,
                Some(http::Version::HTTP_3),
                FlowMode::UdpFixed,
                crate::proto::CAP_H3_DATAGRAM,
            ),
            (
                crate::Mode::Cdn,
                Some(http::Version::HTTP_2),
                FlowMode::UdpMulti,
                0,
            ),
            (crate::Mode::Direct, None, FlowMode::UdpFixed, 0),
        ];

        for (mode, version, flow_mode, caps) in cases {
            let make = |role| {
                let mut state = match version {
                    Some(v) => StreamState::for_http(role, mode, v),
                    None => StreamState::new(role),
                };
                let open = vec![Event::Open(OpenRequest {
                    mode: flow_mode,
                    target: if flow_mode.is_multi_udp() {
                        outbound::Target {
                            host: String::new(),
                            port: 0,
                        }
                    } else {
                        outbound::Target {
                            host: "localhost".into(),
                            port: 443,
                        }
                    },
                    capabilities: caps,
                })];
                match role {
                    Role::Client => state.apply_outbound_batch(&open).unwrap(),
                    Role::Server => state.apply_inbound_batch(&open).unwrap(),
                }
                state
            };

            let ok_caps = Event::open_ok(caps);
            let invalid = [
                vec![ok_caps.clone(), Event::Data(Bytes::from_static(b"x"))],
                vec![ok_caps.clone(), Event::Datagram(Bytes::from_static(b"x"))],
                vec![ok_caps.clone(), Event::MultiDatagram(multi.clone())],
                vec![ok_caps.clone(), Event::Fin],
                vec![ok_caps.clone(), abort.clone()],
                vec![ok_caps.clone(), reject.clone()],
                vec![ok_caps.clone(), ok_caps.clone()],
                vec![timing.clone(), ok_caps.clone()],
                vec![pad.clone(), ok_caps.clone()],
            ];
            for batch in invalid {
                assert!(
                    make(Role::Client).apply_inbound_batch(&batch).is_err(),
                    "client accepted invalid OPEN_OK batch: {batch:?}"
                );
                assert!(
                    make(Role::Server).apply_outbound_batch(&batch).is_err(),
                    "server accepted invalid OPEN_OK batch: {batch:?}"
                );
            }

            for valid in [
                vec![ok_caps.clone()],
                vec![ok_caps.clone(), timing.clone()],
                vec![ok_caps.clone(), timing.clone(), pad.clone()],
                vec![ok_caps.clone(), pad.clone()],
            ] {
                assert!(make(Role::Client).apply_inbound_batch(&valid).is_ok());
                assert!(make(Role::Server).apply_outbound_batch(&valid).is_ok());
            }
        }
        // Client must never send OPEN_OK.
        let flow = opening_client(FlowMode::Tcp, false);
        assert!(flow.apply_outbound_batch(&[ok]).is_err());
    }
}
