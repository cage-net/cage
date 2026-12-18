//! Custom TCP connection driven by incoming packets and explicit timestamps. Each connection handles only its own events without scanning others.
//!
//! Callers must invoke `poll_transmit` only when the lower layer can accept a packet; returning a packet means it has been handed off.
//! Protocol state, send/receive buffers, and timers have no async runtime dependency.

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    ops::Deref,
    time::Duration,
};

use crate::{
    cubic::Cubic,
    packet::{
        Control, PacketError, Segment, SegmentData, TcpPacket, TcpPacketData, Timestamp,
        reset_reply_from,
    },
    packet_pool::PacketPool,
    receive::ReceiveBuffer,
    send::{SendBuffer, Span},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Congestion {
    Reno,
    Cubic,
    /// Appropriate only when an underlying transport (such as a congestion-controlled QUIC tunnel) already handles congestion control.
    None,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mtu: usize,
    pub receive_capacity: usize,
    pub send_capacity: usize,
    pub max_gaps: usize,
    pub window_scaling: bool,
    pub sack: bool,
    pub timestamps: bool,
    pub congestion: Congestion,
    pub ecn: bool,
    /// Zero ACKs every segment immediately; non-zero must be < 500 ms. Out-of-order, gap-filling, FIN, CE, zero-window, and short segments
    /// still ACK immediately; consecutive full-sized segments ACK at least every two segments, coalescing into one cumulative ACK per ingress batch
    /// covering at most `MERGED_ACK_SEGMENTS` segments. Delay applies only to a single full-sized segment with no follower yet.
    pub ack_delay: Duration,
    /// Pace data segments at cwnd / SRTT; ACKs and control packets are not throttled.
    pub pacing: bool,
    /// Shrink probe size after two consecutive data RTOs to handle PMTU black holes where ICMP is filtered.
    pub pmtu_blackhole: bool,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub keep_alive: Option<Duration>,
    pub time_wait: Duration,
    pub max_retransmissions: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mtu: 1280,
            receive_capacity: 1 << 20,
            send_capacity: 256 << 10,
            max_gaps: 128,
            window_scaling: true,
            sack: true,
            timestamps: true,
            congestion: Congestion::Reno,
            ecn: true,
            ack_delay: Duration::from_millis(40),
            pacing: false,
            pmtu_blackhole: true,
            connect_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(300),
            keep_alive: Some(Duration::from_secs(60)),
            time_wait: Duration::from_secs(60),
            max_retransmissions: 10,
        }
    }
}

/// Pending outbound packet. Data payload stays in the send buffer referenced by `span` and must be encoded within the same poll turn.
#[derive(Debug)]
pub(crate) struct Outgoing {
    pub(crate) packet: TcpPacket,
    span: Option<Span>,
    /// Full-sized new data segment outside recovery with pacing disabled; eligible for same-time segment coalescing via `extend_burst`.
    burst: bool,
    /// Number of wire segments produced by splitting the span by the first segment's length.
    segments: usize,
}

impl Outgoing {
    /// Control packet outside normal connection send scheduling, such as an out-of-table reset.
    pub(crate) fn control(packet: TcpPacket) -> Self {
        Self {
            packet,
            span: None,
            burst: false,
            segments: 1,
        }
    }

    pub(crate) fn segments(&self) -> usize {
        self.segments
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidConfig,
    InvalidSyn,
    AddressMismatch,
    ClockWentBackwards,
    WouldBlock,
    NotConnected,
    WriteClosed,
    Reset,
    TimedOut,
    ConnectionRefused,
}

#[derive(Debug)]
struct ControlTimer {
    deadline: Duration,
    interval: Duration,
    attempts: u32,
}

impl ControlTimer {
    fn new(now: Duration, interval: Duration) -> Self {
        Self {
            deadline: now + interval,
            interval,
            attempts: 0,
        }
    }

    fn backoff(&mut self, now: Duration) {
        self.attempts += 1;
        self.interval = (self.interval * 2).min(Duration::from_secs(60));
        self.deadline = now + self.interval;
    }
}

#[derive(Debug)]
pub struct Connection {
    statistics: Statistics,
    local: SocketAddr,
    remote: SocketAddr,
    config: Config,
    state: State,
    error: Option<Error>,
    soft_error: Option<crate::icmp::Feedback>,
    ecn: bool,
    ecn_offered: bool,
    ece_pending: bool,
    ce_end: Option<u32>,
    cwr_pending: bool,
    ecn_recovery_end: Option<u32>,
    ecn_growth_end: Option<u32>,
    ecn_backoff: Duration,
    isn: u32,
    peer_isn: Option<u32>,
    receive: Option<ReceiveBuffer>,
    send: SendBuffer,
    local_scale: u8,
    peer_scale: u8,
    scaling: bool,
    sack: bool,
    timestamps: bool,
    peer_timestamp: Option<(u32, Duration)>,
    last_ack_sent: u32,
    /// Most recently advertised receive-window right edge; used after reads to decide whether a standalone window update is warranted.
    advertised_right: u32,
    /// Largest data segment payload observed so far, approximating the peer's full-sized segment.
    receive_mss: usize,
    peer_mss: usize,
    peer_window: usize,
    max_peer_window: usize,
    peer_right: u32,
    window_sequence: u32,
    window_ack: u32,
    syn_pending: bool,
    syn_sent: bool,
    syn_sample: Option<Duration>,
    passive: bool,
    ack_pending: bool,
    ack_deadline: Option<Duration>,
    /// Pending ACK triggered only by consecutive full-sized segment count; may be deferred and coalesced at the end of the ingress batch.
    ack_merge: bool,
    ack_segments: u8,
    next_data_at: Option<Duration>,
    exceptional: Option<TcpPacket>,
    control_timer: Option<ControlTimer>,
    fin_sequence: Option<u32>,
    close_requested: bool,
    time_wait_until: Option<Duration>,
    persist: Option<ControlTimer>,
    created: Duration,
    last_clock: Duration,
    last_activity: Duration,
    last_keepalive: Option<Duration>,
    last_challenge: Option<Duration>,
    retransmissions: u32,
    cwnd: usize,
    ssthresh: usize,
    avoidance_credit: usize,
    cubic: Cubic,
    prr: Option<crate::prr::Prr>,
    cwnd_limited_until: Option<u32>,
    path_mtu: Option<(usize, Duration)>,
    limited_events: u8,
    limited_credit: usize,
    limited_sent: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Statistics {
    pub pmtu_blackholes: u64,
    pub ecn_responses: u64,
    pub pmtu_updates: u64,
    pub rto: u64,
    pub fast_responses: u64,
    pub retransmission_losses: u64,
    pub probes: u64,
    pub retransmitted_bytes: u64,
}

/// Explicitly sampled connection send state; reading does not advance the protocol clock or alter windows.
#[derive(Debug, Clone, Copy)]
pub struct SendState {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: State,
    pub congestion_window: usize,
    pub peer_window: usize,
    pub smoothed_rtt: Option<Duration>,
    pub slow_start_threshold: usize,
    pub flight: usize,
    pub pipe: usize,
    pub unsent: usize,
    pub oldest_sequence: u32,
    pub next_sequence: u32,
    pub recovering: bool,
    pub recovery_allowance: Option<usize>,
    pub statistics: Statistics,
}

impl std::ops::AddAssign for Statistics {
    fn add_assign(&mut self, rhs: Self) {
        self.pmtu_blackholes = self.pmtu_blackholes.saturating_add(rhs.pmtu_blackholes);
        self.ecn_responses = self.ecn_responses.saturating_add(rhs.ecn_responses);
        self.pmtu_updates = self.pmtu_updates.saturating_add(rhs.pmtu_updates);
        self.rto = self.rto.saturating_add(rhs.rto);
        self.fast_responses = self.fast_responses.saturating_add(rhs.fast_responses);
        self.retransmission_losses = self
            .retransmission_losses
            .saturating_add(rhs.retransmission_losses);
        self.probes = self.probes.saturating_add(rhs.probes);
        self.retransmitted_bytes = self
            .retransmitted_bytes
            .saturating_add(rhs.retransmitted_bytes);
    }
}

/// Maximum full-sized segments covered by one batch-merged ACK, bounding bursty slow-start release on the peer from stretch ACKs.
const MERGED_ACK_SEGMENTS: u8 = 16;

fn distance(a: u32, b: u32) -> i64 {
    i64::from(a.wrapping_sub(b) as i32)
}

fn invalid_address(addr: SocketAddr) -> bool {
    addr.ip().is_unspecified()
        || addr.ip().is_multicast()
        || matches!(addr.ip(), IpAddr::V4(ip) if ip.is_broadcast())
}

impl Connection {
    /// ISN must be generated by the upper layer from system entropy and the connection tuple; the core never synthesizes predictable sequence numbers.
    pub fn connect(
        local: SocketAddr,
        remote: SocketAddr,
        config: Config,
        now: Duration,
        isn: u32,
    ) -> Result<Self, Error> {
        if local.port() == 0
            || remote.port() == 0
            || local.is_ipv4() != remote.is_ipv4()
            || invalid_address(local)
            || invalid_address(remote)
            || config.mtu < 128
            || config.mtu > u16::MAX as usize
            || config.max_gaps == 0
            || config.connect_timeout.is_zero()
            || config.idle_timeout.is_zero()
            || config.keep_alive.is_some_and(|interval| interval.is_zero())
            || config.time_wait.is_zero()
            || config.ack_delay >= Duration::from_millis(500)
        {
            return Err(Error::InvalidConfig);
        }
        let send = SendBuffer::new(isn.wrapping_add(1), config.send_capacity)
            .map_err(|_| Error::InvalidConfig)?;
        ReceiveBuffer::new(0, config.receive_capacity, config.max_gaps)
            .map_err(|_| Error::InvalidConfig)?;
        let local_scale = if config.window_scaling {
            (0..=14)
                .find(|&shift| (config.receive_capacity >> shift) <= u16::MAX as usize)
                .unwrap()
        } else {
            0
        };
        let default_mss = if local.is_ipv4() { 536 } else { 1220 };
        let cwnd = (10 * default_mss).min((2 * default_mss).max(14600));
        Ok(Self {
            statistics: Statistics::default(),
            local,
            remote,
            config,
            state: State::SynSent,
            error: None,
            soft_error: None,
            ecn: false,
            ecn_offered: false,
            ece_pending: false,
            ce_end: None,
            cwr_pending: false,
            ecn_recovery_end: None,
            ecn_growth_end: None,
            ecn_backoff: Duration::ZERO,
            isn,
            peer_isn: None,
            receive: None,
            send,
            local_scale,
            peer_scale: 0,
            scaling: false,
            sack: false,
            timestamps: false,
            peer_timestamp: None,
            last_ack_sent: 0,
            advertised_right: 0,
            receive_mss: 0,
            peer_mss: default_mss,
            peer_window: 0,
            max_peer_window: u16::MAX as usize,
            peer_right: isn.wrapping_add(1),
            window_sequence: 0,
            window_ack: isn,
            syn_pending: true,
            syn_sent: false,
            syn_sample: None,
            passive: false,
            ack_pending: false,
            ack_deadline: None,
            ack_merge: false,
            ack_segments: 0,
            next_data_at: None,
            exceptional: None,
            control_timer: None,
            fin_sequence: None,
            close_requested: false,
            time_wait_until: None,
            persist: None,
            created: now,
            last_clock: now,
            last_activity: now,
            last_keepalive: None,
            last_challenge: None,
            retransmissions: 0,
            cwnd,
            ssthresh: usize::MAX / 2,
            avoidance_credit: 0,
            cubic: Cubic::default(),
            prr: None,
            cwnd_limited_until: None,
            path_mtu: None,
            limited_events: 0,
            limited_credit: 0,
            limited_sent: 0,
        })
    }

    pub fn accept(config: Config, now: Duration, isn: u32, syn: &TcpPacket) -> Result<Self, Error> {
        Self::accept_from(config, now, isn, syn)
    }

    pub(crate) fn accept_from<P: Deref<Target = [u8]>>(
        config: Config,
        now: Duration,
        isn: u32,
        syn: &TcpPacketData<P>,
    ) -> Result<Self, Error> {
        if syn.segment.control != Control::Syn || syn.segment.acknowledgement.is_some() {
            return Err(Error::InvalidSyn);
        }
        let mut connection = Self::connect(syn.destination, syn.source, config, now, isn)?;
        connection.learn_syn(now, &syn.segment);
        connection.state = State::SynReceived;
        connection.passive = true;
        Ok(connection)
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn statistics(&self) -> Statistics {
        self.statistics
    }

    pub fn send_state(&self) -> SendState {
        SendState {
            local: self.local,
            remote: self.remote,
            state: self.state,
            congestion_window: self.cwnd,
            peer_window: self.peer_window,
            smoothed_rtt: self.send.smoothed_rtt(),
            slow_start_threshold: self.ssthresh,
            flight: self.send.bytes_in_flight(),
            pipe: self.send.pipe(self.payload_mss()),
            unsent: self.send.unsent_len(),
            oldest_sequence: self.send.oldest_sequence(),
            next_sequence: self.send.next_sequence(),
            recovering: self.send.recovery_sending(),
            recovery_allowance: self.prr.as_ref().map(|prr| prr.allowance()),
            statistics: self.statistics,
        }
    }

    /// Single ICMP soft error independent of the reliable byte stream; keeps the earliest when occupied.
    pub fn take_soft_error(&mut self) -> Option<crate::icmp::Feedback> {
        self.soft_error.take()
    }

    /// ICMP hard errors terminate only an active handshake whose sent SYN sequence matches; established connections retain reliable recovery.
    pub fn receive_feedback(
        &mut self,
        now: Duration,
        feedback: &crate::icmp::Feedback,
    ) -> Result<bool, Error> {
        self.clock(now)?;
        if feedback.local != self.local || feedback.remote != self.remote {
            return Ok(false);
        }
        let crate::icmp::QuotedTransport::Tcp { sequence } = feedback.transport else {
            return Ok(false);
        };
        let handshake = self.syn_sent
            && sequence == self.isn
            && matches!(self.state, State::SynSent | State::SynReceived);
        let fin = self.fin_sequence == Some(sequence) && self.control_timer.is_some();
        let flight = self.send.flight_len(sequence);
        let Some(payload) = flight.or_else(|| (handshake || fin).then_some(0)) else {
            return Ok(false);
        };
        if feedback.quoted_len > self.config.mtu
            || feedback.quoted_len > payload + self.ip_header() + 60
            || feedback.quoted_len < self.ip_header() + 20
        {
            return Ok(false);
        }
        if flight.is_some() && self.send.flight_wire_len(sequence) != Some(feedback.quoted_len) {
            return Ok(false);
        }
        if let crate::icmp::FeedbackKind::PacketTooBig { mtu } = feedback.kind {
            let Some(flight) = self.send.flight_len(sequence) else {
                return Ok(false);
            };
            if feedback.quoted_len > self.config.mtu
                || feedback.quoted_len > flight + self.ip_header() + 60
                || feedback.quoted_len <= self.ip_header() + 20
            {
                return Ok(false);
            }
            let mtu = if mtu == 0 && self.local.is_ipv4() {
                [
                    65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68,
                ]
                .into_iter()
                .find(|&size| size < feedback.quoted_len)
                .unwrap_or(68)
            } else {
                mtu as usize
            };
            let minimum = if self.local.is_ipv6() { 1280 } else { 68 };
            if mtu < minimum || mtu >= feedback.quoted_len {
                return Ok(false);
            }
            if mtu >= self.path_mtu() {
                return Ok(false);
            }
            self.reduce_path_mtu(now, mtu, sequence);
            self.statistics.pmtu_updates += 1;
            return Ok(true);
        }
        let hard = matches!(feedback.kind, crate::icmp::FeedbackKind::Unreachable { code }
            if if self.local.is_ipv6() { code == 4 } else { matches!(code, 2 | 3) });
        if hard && handshake {
            self.fail(Error::ConnectionRefused);
            return Ok(true);
        }
        self.soft_error.get_or_insert(*feedback);
        Ok(true)
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
    pub fn peer_addr(&self) -> SocketAddr {
        self.remote
    }
    pub fn error(&self) -> Option<Error> {
        self.error
    }
    pub fn buffered_send(&self) -> usize {
        self.send.buffered_len()
    }
    pub(crate) fn unsent_len(&self) -> usize {
        self.send.unsent_len()
    }
    pub(crate) fn ack_pending(&self) -> bool {
        self.ack_pending
    }
    pub(crate) fn set_metadata_limit(&mut self, limit: usize) {
        self.send.set_metadata_limit(limit);
    }
    pub fn transmission_records(&self) -> usize {
        self.send.metadata_records()
    }
    pub(crate) fn metadata_blocked(&self) -> bool {
        self.send.metadata_blocked()
    }
    pub fn buffered_receive(&self) -> usize {
        self.receive.as_ref().map_or(0, ReceiveBuffer::buffered_len)
    }
    /// Allows replying with the current ACK point when the global receive budget is exhausted, without accepting unbuffered data.
    pub fn request_ack(&mut self) {
        if self.receive.is_some() {
            self.ack_now();
        }
    }

    /// Immediate ACK: bypasses delayed ACK and does not coalesce at the end of the ingress batch.
    fn ack_now(&mut self) {
        self.ack_pending = true;
        self.ack_deadline = None;
        self.ack_merge = false;
    }
    pub fn readable_len(&self) -> usize {
        self.receive.as_ref().map_or(0, ReceiveBuffer::readable_len)
    }
    pub fn receive_finished(&self) -> bool {
        self.receive
            .as_ref()
            .is_some_and(ReceiveBuffer::is_finished)
    }
    pub fn congestion_window(&self) -> usize {
        self.cwnd
    }

    fn clock(&mut self, now: Duration) -> Result<(), Error> {
        if now < self.last_clock {
            return Err(Error::ClockWentBackwards);
        }
        self.last_clock = now;
        Ok(())
    }

    fn learn_syn<P: Deref<Target = [u8]>>(&mut self, now: Duration, syn: &SegmentData<P>) {
        self.ecn = self.config.ecn
            && self.config.congestion != Congestion::None
            && if syn.acknowledgement.is_some() {
                self.ecn_offered && syn.ece && !syn.cwr
            } else {
                syn.ece && syn.cwr
            };
        self.peer_isn = Some(syn.sequence);
        self.receive = Some(
            ReceiveBuffer::new(
                syn.sequence.wrapping_add(1),
                self.config.receive_capacity,
                self.config.max_gaps,
            )
            .unwrap(),
        );
        // SYN may legitimately carry data. Buffer it subject to receive capacity; the app may read it only after handshake completion.
        if !syn.payload.is_empty() {
            let _ = self.receive.as_mut().unwrap().insert(
                syn.sequence.wrapping_add(1),
                &syn.payload,
                false,
            );
        }
        self.last_ack_sent = syn.sequence.wrapping_add(1);
        self.advertised_right = self.last_ack_sent;
        self.scaling = self.config.window_scaling && syn.window_scale.is_some();
        self.peer_scale = if self.scaling {
            syn.window_scale.unwrap().min(14)
        } else {
            0
        };
        self.sack = self.config.sack && syn.sack_permitted;
        self.timestamps = self.config.timestamps && syn.timestamp.is_some();
        self.peer_timestamp = syn.timestamp.map(|ts| (ts.value, now));
        self.peer_mss = syn
            .max_segment_size
            .filter(|&mss| mss != 0)
            .map_or(self.peer_mss, usize::from);
        let mss = self.payload_mss();
        self.cwnd = (10 * mss).min((2 * mss).max(14600));
        // The SYN window field is never scaled, even when SYN advertises Window Scale.
        self.peer_window = usize::from(syn.window);
        self.peer_right = self.isn.wrapping_add(1).wrapping_add(syn.window as u32);
        self.window_sequence = syn.sequence;
        self.window_ack = self.isn;
    }

    fn ip_header(&self) -> usize {
        if self.local.is_ipv4() { 20 } else { 40 }
    }
    pub fn path_mtu(&self) -> usize {
        self.path_mtu
            .filter(|(_, until)| self.last_clock < *until)
            .map_or(self.config.mtu, |(mtu, _)| mtu)
    }
    fn reduce_path_mtu(&mut self, now: Duration, mtu: usize, sequence: u32) {
        let old = self.payload_mss();
        self.path_mtu = Some((mtu, now + Duration::from_secs(600)));
        let new = self.payload_mss();
        self.cwnd = ((self.cwnd as u128 * new as u128 / old as u128) as usize).max(new);
        self.ssthresh = ((self.ssthresh as u128 * new as u128 / old as u128) as usize).max(2 * new);
        self.cubic.resize_mss(old, new);
        self.avoidance_credit = 0;
        self.limited_events = 0;
        self.limited_credit = 0;
        self.limited_sent = 0;
        self.cwnd_limited_until = None;
        self.send.resegment(sequence, new);
        self.prr = None;
    }
    fn advertised_mss(&self) -> usize {
        self.config.mtu - self.ip_header() - 20
    }

    fn template(&self, now: Duration) -> Segment {
        let receive = self.receive.as_ref();
        let shift = if self.scaling { self.local_scale } else { 0 };
        let mut segment = Segment {
            ece: self.ecn && self.ece_pending,
            sequence: self
                .fin_sequence
                .map_or(self.send.next_sequence(), |seq| seq.wrapping_add(1)),
            acknowledgement: receive.map(ReceiveBuffer::ack),
            window: receive
                .map_or(self.config.receive_capacity, ReceiveBuffer::window)
                .checked_shr(u32::from(shift))
                .unwrap_or(0)
                .min(u16::MAX as usize) as u16,
            sacks: if self.sack {
                receive.map_or([None; 3], ReceiveBuffer::sack_ranges)
            } else {
                [None; 3]
            },
            timestamp: self.timestamps.then(|| Timestamp {
                value: now.as_millis() as u32,
                echo: self.peer_timestamp.map_or(0, |ts| ts.0),
            }),
            ..Segment::default()
        };
        for index in (0..3).rev() {
            if self.ip_header() + segment.header_len() < self.path_mtu() {
                break;
            }
            segment.sacks[index] = None;
        }
        segment
    }

    fn packet(&mut self, mut segment: Segment, span: Option<Span>) -> Outgoing {
        if let Some(span) = &span {
            segment.sequence = self.send.span_sequence(span);
        }
        let payload_len = span.map_or(segment.payload.len(), |span| span.len());
        if payload_len > 0 {
            self.send.record_wire_len(
                segment.sequence,
                self.ip_header() + segment.header_len() + payload_len,
            );
        }
        if self.config.pacing
            && self.config.congestion != Congestion::None
            && payload_len > 0
            && let Some(rtt) = self.send.smoothed_rtt()
        {
            let nanos = (rtt.as_nanos() * payload_len as u128 / self.cwnd.max(1) as u128)
                .clamp(1000, u64::MAX as u128);
            self.next_data_at = Some(self.last_clock + Duration::from_nanos(nanos as u64));
        }
        if let Some(ack) = segment.acknowledgement {
            self.last_ack_sent = ack;
            // The SYN window field is never scaled.
            let shift = if segment.control == Control::Syn || !self.scaling {
                0
            } else {
                self.local_scale
            };
            self.advertised_right = ack.wrapping_add(u32::from(segment.window) << shift);
        }
        self.ack_pending = false;
        self.ack_deadline = None;
        self.ack_merge = false;
        self.ack_segments = 0;
        Outgoing {
            packet: TcpPacket {
                source: self.local,
                destination: self.remote,
                segment,
            },
            span,
            burst: false,
            segments: 1,
        }
    }

    /// Encodes a pending packet; segment payload is copied directly from the send buffer once into the wire buffer.
    /// Extended burst segments are split by the first segment's length and share the same header.
    pub(crate) fn encode(
        &self,
        outgoing: &Outgoing,
        mtu: usize,
        pool: Option<&PacketPool>,
        output: &mut VecDeque<Result<Vec<u8>, PacketError>>,
    ) {
        let Some(span) = &outgoing.span else {
            output.push_back(crate::packet::encode_tcp_pooled(
                &outgoing.packet,
                mtu,
                pool,
            ));
            return;
        };
        let segment = span.len() / outgoing.segments;
        crate::packet::encode_tcp_segments(
            &outgoing.packet,
            segment,
            outgoing.segments,
            mtu,
            pool,
            |index, buffer| {
                self.send
                    .write_span(&span.slice(index * segment, segment), buffer)
            },
            output,
        );
    }

    pub(crate) fn materialize(&self, outgoing: Outgoing) -> TcpPacket {
        let Outgoing {
            mut packet, span, ..
        } = outgoing;
        if let Some(span) = span {
            let mut payload = Vec::with_capacity(span.len());
            self.send.write_span(&span, &mut payload);
            packet.segment.payload = payload.into();
        }
        packet
    }

    fn payload_mss(&self) -> usize {
        let tcp_header = self.template_header_len();
        self.peer_mss.min(self.path_mtu() - self.ip_header() - tcp_header)
    }

    /// Matches `template` header length without constructing SACK blocks; called repeatedly per packet.
    fn template_header_len(&self) -> usize {
        let mut sacks = if self.sack {
            self.receive.as_ref().map_or(0, ReceiveBuffer::sack_count)
        } else {
            0
        };
        loop {
            let length = crate::packet::header_len(false, false, false, self.timestamps, sacks);
            if sacks == 0 || self.ip_header() + length < self.path_mtu() {
                return length;
            }
            sacks -= 1;
        }
    }

    fn challenge(&mut self, now: Duration) {
        if self
            .last_challenge
            .is_none_or(|last| now - last >= Duration::from_millis(500))
        {
            self.ack_now();
            self.last_challenge = Some(now);
        }
    }

    fn fail(&mut self, error: Error) {
        self.error = Some(error);
        self.state = State::Closed;
        self.control_timer = None;
        self.ack_pending = false;
        self.syn_pending = false;
        self.persist = None;
        self.send.discard();
        self.receive = None;
    }

    pub fn write(&mut self, data: &[u8]) -> Result<usize, Error> {
        if let Some(error) = self.error {
            return Err(error);
        }
        if self.close_requested {
            return Err(Error::WriteClosed);
        }
        if !matches!(self.state, State::Established | State::CloseWait) {
            return Err(Error::NotConnected);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let n = self.send.write(data);
        if n == 0 {
            Err(Error::WouldBlock)
        } else {
            Ok(n)
        }
    }

    pub fn read(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        if let Some(error) = self.error {
            return Err(error);
        }
        if matches!(self.state, State::SynSent | State::SynReceived) {
            return Err(Error::NotConnected);
        }
        let receive = self.receive.as_mut().ok_or(Error::NotConnected)?;
        let n = receive.read(output);
        if n == 0 && !output.is_empty() && !receive.is_finished() {
            return Err(Error::WouldBlock);
        }
        if n > 0 && self.window_update_due() {
            self.ack_now();
        }
        Ok(n)
    }

    pub(crate) fn trim_receive(&mut self, now: Duration) {
        if let Some(receive) = &mut self.receive {
            receive.trim_capacity(now);
        }
    }

    /// After a read, send a standalone window update only when the advertisable window at least doubles (including reopening from zero)
    /// and grows by at least one full segment or half the buffer, preventing tiny window updates (RFC 9293 receiver SWS avoidance).
    /// Otherwise the new window rides on subsequent ACKs or data segments instead of emitting a packet per read.
    fn window_update_due(&self) -> bool {
        let Some(receive) = &self.receive else {
            return false;
        };
        let shift = if self.scaling { self.local_scale } else { 0 };
        let window = (receive.window() >> shift).min(u16::MAX as usize) << shift;
        let remaining = distance(self.advertised_right, receive.ack()).max(0) as usize;
        let segment = if self.receive_mss > 0 {
            self.receive_mss
        } else {
            self.advertised_mss()
        };
        window >= 2 * remaining
            && 2 * remaining <= self.config.receive_capacity
            && window.saturating_sub(remaining) >= segment.min(self.config.receive_capacity / 2)
    }

    pub fn shutdown(&mut self) -> Result<(), Error> {
        if let Some(error) = self.error {
            return Err(error);
        }
        if self.close_requested {
            return Ok(());
        }
        if !matches!(
            self.state,
            State::Established
                | State::CloseWait
                | State::FinWait1
                | State::FinWait2
                | State::Closing
                | State::LastAck
                | State::TimeWait
        ) {
            return Err(Error::NotConnected);
        }
        self.close_requested = true;
        Ok(())
    }

    pub fn abort(&mut self) {
        if !matches!(self.state, State::Closed | State::TimeWait) {
            let mut segment = self.template(self.last_clock);
            segment.control = Control::Rst;
            segment.payload = Default::default();
            segment.sacks = [None; 3];
            self.exceptional = Some(TcpPacket {
                source: self.local,
                destination: self.remote,
                segment,
            });
        }
        self.fail(Error::Reset);
    }

    fn acceptable<P: Deref<Target = [u8]>>(&self, segment: &SegmentData<P>) -> bool {
        let receive = self.receive.as_ref().unwrap();
        let start = distance(segment.sequence, receive.ack());
        let limit = if self.scaling {
            usize::MAX
        } else {
            u16::MAX as usize
        };
        let window = receive.window().min(limit) as i64;
        if window == 0 {
            return segment.sequence_len() == 0 && start == 0;
        }
        if segment.sequence_len() == 0 {
            start >= 0 && start < window
        } else {
            start < window && start + segment.sequence_len() as i64 > 0
        }
    }

    pub fn receive(&mut self, now: Duration, packet: &TcpPacket) -> Result<(), Error> {
        self.receive_from(now, packet)
    }

    pub(crate) fn receive_from<P: Deref<Target = [u8]>>(
        &mut self,
        now: Duration,
        packet: &TcpPacketData<P>,
    ) -> Result<(), Error> {
        if packet.source != self.remote || packet.destination != self.local {
            return Err(Error::AddressMismatch);
        }
        self.clock(now)?;
        if self.state == State::Closed {
            return Ok(());
        }
        let segment = &packet.segment;
        if self.state == State::SynSent {
            return self.receive_syn_sent(now, packet);
        }
        // Duplicate SYN triggers SYN-ACK retransmission without reallocating buffers or changing negotiated options.
        if self.state == State::SynReceived
            && segment.control == Control::Syn
            && Some(segment.sequence) == self.peer_isn
        {
            if !self.passive
                && self.syn_sent
                && segment.acknowledgement == Some(self.isn.wrapping_add(1))
            {
                self.complete_handshake_rtt(now);
                self.state = State::Established;
                self.control_timer = None;
                self.syn_pending = false;
                self.ack_pending = true;
            } else if segment.acknowledgement.is_none() {
                self.syn_pending = true;
            }
            self.last_activity = now;
            return Ok(());
        }
        // Challenge ACKs for SYN do not depend on guessed sequence numbers or options and share connection-level rate limiting.
        if segment.control == Control::Syn {
            self.challenge(now);
            return Ok(());
        }
        // PAWS runs before sequence-window validation; RST bypasses timestamp checks and must never update TS.Recent.
        if self.timestamps && segment.control != Control::Rst {
            let Some(timestamp) = segment.timestamp else {
                return Ok(());
            };
            if self.peer_timestamp.is_some_and(|(recent, at)| {
                now - at < Duration::from_secs(24 * 24 * 3600)
                    && distance(timestamp.value, recent) < 0
            }) {
                self.ack_pending = true;
                self.ack_merge = false;
                return Ok(());
            }
        }
        // Duplicate FIN in TIME-WAIT must be ACKed and restart the timer rather than being dropped by zero-window checks.
        if self.state == State::TimeWait
            && segment.control == Control::Fin
            && segment.sequence.wrapping_add(segment.sequence_len() as u32)
                == self.receive.as_ref().unwrap().ack()
        {
            self.ack_pending = true;
            self.ack_merge = false;
            self.time_wait_until = Some(now + self.config.time_wait);
            return Ok(());
        }
        // Keep the TIME-WAIT tuple alive so delayed resets cannot prematurely lift isolation of the old connection.
        if self.state == State::TimeWait && segment.control == Control::Rst {
            return Ok(());
        }
        if !self.acceptable(segment) {
            if segment.control != Control::Rst {
                self.ack_pending = true;
                self.ack_merge = false;
            }
            // Zero-window probes and keepalives require an ACK reply without advancing the receive point.
            // A probe adjacent to the window with a valid ACK still proves peer liveness, preventing idle-timeout drops under sustained backpressure.
            let next = self.receive.as_ref().unwrap().ack();
            let probe_sequence = segment.sequence == next
                || segment
                    .sequence
                    .wrapping_add(segment.payload.len().max(1) as u32)
                    == next;
            let max_ack = self
                .fin_sequence
                .map_or(self.send.next_sequence(), |seq| seq.wrapping_add(1));
            if segment.control == Control::None
                && segment.payload.len() <= 1
                && probe_sequence
                && segment.acknowledgement.is_some_and(|ack| {
                    distance(ack, max_ack) <= 0
                        && distance(ack, self.send.oldest_sequence())
                            >= -(self.max_peer_window as i64)
                })
            {
                self.last_activity = now;
            }
            return Ok(());
        }
        if segment.control == Control::Rst {
            // RFC 5961: an in-window guessed sequence number cannot reset the connection; only an exact RCV.NXT is accepted.
            if segment.sequence == self.receive.as_ref().unwrap().ack() {
                self.fail(Error::Reset);
            } else {
                self.challenge(now);
            }
            return Ok(());
        }
        let Some(ack) = segment.acknowledgement else {
            return Ok(());
        };
        if self.state == State::SynReceived {
            if !self.syn_sent || ack != self.isn.wrapping_add(1) {
                self.exceptional = reset_reply_from(packet);
                return Ok(());
            }
            self.complete_handshake_rtt(now);
            self.state = State::Established;
            self.syn_pending = false;
            self.control_timer = None;
        }
        if self.state == State::TimeWait {
            return Ok(());
        }
        let max_ack = self
            .fin_sequence
            .map_or(self.send.next_sequence(), |seq| seq.wrapping_add(1));
        if distance(ack, max_ack) > 0
            || distance(ack, self.send.oldest_sequence()) < -(self.max_peer_window as i64)
        {
            self.challenge(now);
            return Ok(());
        }
        // Update TS.Recent only after sequence, PAWS, and ACK checks pass so invalid ACKs cannot poison future timestamp validation.
        if self.timestamps && distance(segment.sequence, self.last_ack_sent) <= 0 {
            self.peer_timestamp = segment.timestamp.map(|ts| (ts.value, now));
        }
        let scaled_window = usize::from(segment.window) << self.peer_scale;
        let old_window = self.peer_window;
        if distance(segment.sequence, self.window_sequence) > 0
            || (segment.sequence == self.window_sequence && distance(ack, self.window_ack) >= 0)
        {
            self.peer_window = scaled_window;
            self.max_peer_window = self.max_peer_window.max(scaled_window);
            self.peer_right = ack.wrapping_add(scaled_window as u32);
            self.window_sequence = segment.sequence;
            self.window_ack = ack;
            if scaled_window > 0 {
                self.persist = None;
            }
        }
        let data_ack = if self
            .fin_sequence
            .is_some_and(|seq| ack == seq.wrapping_add(1))
        {
            ack.wrapping_sub(1)
        } else {
            ack
        };
        if distance(data_ack, self.send.oldest_sequence()) >= 0 {
            let flight_before_ack = self.send.bytes_in_flight();
            self.record_window_limit(self.payload_mss());
            let was_recovering = self.send.in_recovery();
            let sacks = if self.sack { segment.sacks } else { [None; 3] };
            let eligible = segment.payload.is_empty()
                && segment.control == Control::None
                && old_window == scaled_window;
            if let Ok(result) = self
                .send
                .acknowledge_eligible(now, data_ack, &sacks, eligible)
            {
                let probe_loss =
                    self.send
                        .process_probe_ack(ack, eligible && result.duplicate, &sacks);
                if result.bytes > 0 {
                    self.limited_events = 0;
                    self.limited_credit = 0;
                    self.limited_sent = 0;
                } else if eligible
                    && self.send.bytes_in_flight() > 0
                    && (!self.sack || result.sack_progress)
                    && !self.send.in_recovery()
                    && self.limited_events < 2
                    && self.config.congestion != Congestion::None
                {
                    // RFC 3042: each of the first two valid duplicate ACKs allows one new segment without raising cwnd.
                    self.limited_events += 1;
                    self.limited_credit += self.payload_mss();
                }
                let sack_loss = self.send.detect_sack_loss(self.payload_mss());
                let congestion_loss = probe_loss || sack_loss || (!was_recovering && self.send.in_recovery());
                if congestion_loss {
                    self.on_loss(false);
                }
                let mss = self.payload_mss();
                if !self.send.recovery_sending() {
                    self.prr = None;
                } else if let Some(prr) = &mut self.prr {
                    prr.acknowledge(result.delivered, self.send.pipe(mss), self.ssthresh, mss);
                }
                if result.bytes > 0 {
                    self.retransmissions = 0;
                    self.on_ack(
                        result.bytes,
                        probe_loss
                            || was_recovering
                            || self.send.in_recovery()
                            || (self.ecn && segment.ece)
                            || self
                                .ecn_growth_end
                                .is_some_and(|end| distance(data_ack, end) <= 0),
                    );
                    if self.send.bytes_in_flight() == 0 && self.send.unsent_len() == 0 {
                        self.cubic.pause(now);
                        self.cwnd_limited_until = None;
                    }
                }
                if self.ecn
                    && segment.ece
                    && flight_before_ack > 0
                    && !probe_loss
                    && !sack_loss
                    && !was_recovering
                    && !self.send.recovery_sending()
                    && self
                        .ecn_recovery_end
                        .is_none_or(|end| distance(data_ack, end) > 0)
                {
                    self.statistics.ecn_responses += 1;
                    let mss = self.payload_mss();
                    let reduced = if self.config.congestion == Congestion::Cubic {
                        self.cwnd.saturating_mul(7) / 10
                    } else {
                        self.cwnd / 2
                    };
                    self.ssthresh = if self.config.congestion == Congestion::Cubic {
                        self.cubic.loss(self.cwnd, flight_before_ack, mss, false)
                    } else {
                        (self.cwnd / 2).max(2 * mss)
                    };
                    self.cwnd = self.ssthresh.min(reduced.max(mss));
                    self.avoidance_credit = 0;
                    self.limited_credit = 0;
                    self.limited_sent = 0;
                    self.limited_events = 0;
                    self.ecn_recovery_end = Some(self.send.next_sequence());
                    self.ecn_growth_end = self.ecn_recovery_end;
                    self.cwr_pending = true;
                    self.send.note_congestion();
                    if self.cwnd == mss {
                        self.ecn_backoff = if self.ecn_backoff.is_zero() {
                            self.send
                                .smoothed_rtt()
                                .unwrap_or(Duration::from_millis(100))
                                .max(Duration::from_millis(1))
                        } else {
                            (self.ecn_backoff * 2).min(Duration::from_secs(60))
                        };
                        self.next_data_at = Some(now + self.ecn_backoff);
                    } else {
                        self.ecn_backoff = Duration::ZERO;
                    }
                } else if result.bytes > 0
                    && !segment.ece
                    && self
                        .ecn_growth_end
                        .is_none_or(|end| distance(data_ack, end) > 0)
                {
                    self.ecn_backoff = Duration::ZERO;
                }
            }
        }
        if self.ecn {
            if segment.cwr
                && self
                    .ce_end
                    .is_none_or(|end| distance(segment.sequence, end) >= 0)
            {
                self.ece_pending = false;
            }
            if segment.ecn == 3 {
                self.ece_pending = true;
                let end = segment.sequence.wrapping_add(segment.sequence_len() as u32);
                if self.ce_end.is_none_or(|old| distance(end, old) > 0) {
                    self.ce_end = Some(end);
                }
                self.ack_now();
            }
        }
        if self
            .fin_sequence
            .is_some_and(|seq| ack == seq.wrapping_add(1))
        {
            self.control_timer = None;
            match self.state {
                State::FinWait1 => self.state = State::FinWait2,
                State::Closing => self.enter_time_wait(now),
                State::LastAck => self.state = State::Closed,
                _ => (),
            }
        }
        self.last_activity = now;
        if !segment.payload.is_empty() || segment.control == Control::Fin {
            let receive = self.receive.as_mut().unwrap();
            let previously_finished = receive.is_finished();
            let before = receive.ack();
            let received = receive.insert(
                segment.sequence,
                &segment.payload,
                segment.control == Control::Fin,
            );
            receive.trim_capacity(now);
            let newly_finished = !previously_finished && receive.is_finished();
            let short = segment.payload.len() < self.receive_mss;
            self.receive_mss = self.receive_mss.max(segment.payload.len());
            let urgent = segment.control == Control::Fin
                || short
                || segment.sequence != before
                || received.is_err()
                || received.as_ref().is_ok_and(|result| {
                    result.duplicate || result.advanced != segment.payload.len() as u64
                })
                || receive.sack_count() > 0
                || receive.window() == 0
                || self.ece_pending
                || (self.ack_pending && self.ack_deadline.is_none() && !self.ack_merge);
            self.ack_segments = self.ack_segments.saturating_add(1);
            self.ack_pending = true;
            if urgent || self.config.ack_delay.is_zero() || self.ack_segments >= 2 {
                self.ack_deadline = None;
                self.ack_merge = !urgent
                    && !self.config.ack_delay.is_zero()
                    && self.ack_segments < MERGED_ACK_SEGMENTS;
            } else {
                self.ack_deadline.get_or_insert(now + self.config.ack_delay);
            }
            if newly_finished {
                match self.state {
                    State::Established => self.state = State::CloseWait,
                    State::FinWait1 => self.state = State::Closing,
                    State::FinWait2 => self.enter_time_wait(now),
                    _ => (),
                }
            }
        }
        Ok(())
    }

    fn receive_syn_sent<P: Deref<Target = [u8]>>(
        &mut self,
        now: Duration,
        packet: &TcpPacketData<P>,
    ) -> Result<(), Error> {
        let segment = &packet.segment;
        if let Some(ack) = segment.acknowledgement
            && (!self.syn_sent || ack != self.isn.wrapping_add(1))
        {
            self.exceptional = reset_reply_from(packet);
            return Ok(());
        }
        if segment.control == Control::Rst {
            if segment.acknowledgement.is_some() {
                self.fail(Error::Reset);
            }
            return Ok(());
        }
        if segment.control != Control::Syn {
            return Ok(());
        }
        self.learn_syn(now, segment);
        self.last_activity = now;
        if segment.acknowledgement.is_some() {
            self.complete_handshake_rtt(now);
            self.state = State::Established;
            self.syn_pending = false;
            self.control_timer = None;
            self.ack_pending = true;
        } else {
            self.state = State::SynReceived;
            self.syn_pending = true;
        }
        Ok(())
    }

    fn enter_time_wait(&mut self, now: Duration) {
        self.state = State::TimeWait;
        self.time_wait_until = Some(now + self.config.time_wait);
        self.control_timer = None;
    }

    fn complete_handshake_rtt(&mut self, now: Duration) {
        if let Some(sent) = self.syn_sample.take() {
            self.send.record_rtt(now - sent);
        }
    }

    fn on_loss(&mut self, timeout: bool) {
        self.ecn_growth_end = None;
        if self.ecn {
            self.ecn_recovery_end = Some(self.send.next_sequence());
            self.cwr_pending = true;
        }
        self.prr = None;
        if !timeout {
            self.statistics.fast_responses += 1;
        }
        self.send.note_congestion();
        let flight = self
            .send
            .bytes_in_flight()
            .saturating_sub(self.limited_sent);
        self.limited_events = 0;
        self.limited_credit = 0;
        self.limited_sent = 0;
        if self.config.congestion == Congestion::None {
            return;
        }
        let mss = self.payload_mss();
        self.ssthresh = if self.config.congestion == Congestion::Cubic {
            self.cubic.loss(self.cwnd, flight, mss, timeout)
        } else {
            (flight / 2).max(2 * mss)
        };
        self.cwnd = if timeout { mss } else { self.ssthresh };
        self.avoidance_credit = 0;
        if !timeout && self.send.recovery_sending() {
            self.prr = Some(crate::prr::Prr::new(self.send.bytes_in_flight(), mss));
        }
    }

    fn on_ack(&mut self, bytes: usize, was_recovering: bool) {
        let limited = self
            .cwnd_limited_until
            .is_some_and(|end| distance(self.send.oldest_sequence(), end) <= 0)
            && self.peer_window > 0
            && self.peer_window >= self.cwnd.saturating_sub(self.payload_mss());
        if self.config.congestion == Congestion::Cubic && !limited {
            self.cubic.pause(self.last_clock);
        }
        if self.config.congestion == Congestion::None || was_recovering {
            return;
        }
        let mss = self.payload_mss();
        if self.config.congestion == Congestion::Cubic && !limited {
            return;
        }
        let mut bytes = bytes;
        if self.cwnd < self.ssthresh {
            // Grow cwnd by newly ACKed bytes (like Linux `tcp_slow_start`) without RFC 3465's per-ACK cap:
            // stretch ACKs from batch merging or receiver aggregation do not throttle slow start, while split or duplicate ACKs add no new bytes.
            // Growth stops at ssthresh with any remainder applied to congestion avoidance. After an RTO, a cumulative ACK may jump over previously
            // received out-of-order data, so cap growth to at most 1 MSS per ACK during timeout recovery.
            let timeout = self.send.recovery_sending();
            let step =
                bytes
                    .min(self.ssthresh - self.cwnd)
                    .min(if timeout { mss } else { usize::MAX });
            self.cwnd += step;
            bytes = if timeout { 0 } else { bytes - step };
        }
        if bytes == 0 || self.cwnd < self.ssthresh {
            // Still in slow start below ssthresh, or all newly ACKed bytes were consumed.
        } else if self.config.congestion == Congestion::Cubic {
            self.cwnd = self.cubic.ack(
                self.last_clock,
                bytes,
                self.cwnd,
                mss,
                self.send
                    .smoothed_rtt()
                    .unwrap_or(Duration::from_millis(100)),
                limited,
            );
        } else {
            self.avoidance_credit = self.avoidance_credit.saturating_add(bytes);
            if self.avoidance_credit >= self.cwnd {
                self.avoidance_credit -= self.cwnd;
                self.cwnd = self.cwnd.saturating_add(mss);
            }
        }
        self.cwnd = self.cwnd.min((1 << 30) - 1);
    }

    fn record_window_limit(&mut self, mss: usize) {
        if self.config.congestion == Congestion::Cubic
            && self.send.bytes_in_flight() > 0
            && self.send.bytes_in_flight() >= self.cwnd.saturating_sub(mss)
        {
            self.cwnd_limited_until = Some(self.send.next_sequence());
        }
    }

    fn expire(&mut self, now: Duration) {
        if matches!(self.state, State::SynSent | State::SynReceived)
            && now - self.created >= self.config.connect_timeout
        {
            self.fail(Error::TimedOut);
        } else if self.state == State::TimeWait {
            if self.time_wait_until.is_some_and(|until| now >= until) {
                self.state = State::Closed;
                self.ack_pending = false;
            }
        } else if self.state != State::Closed
            && now - self.last_activity >= self.config.idle_timeout
        {
            self.fail(Error::TimedOut);
        }
    }

    fn keepalive_at(&self) -> Option<Duration> {
        if !matches!(
            self.state,
            State::Established | State::CloseWait | State::FinWait2
        ) || self.send.bytes_in_flight() > 0
        {
            return None;
        }
        self.config.keep_alive.map(|interval| {
            self.last_activity
                .max(self.last_keepalive.unwrap_or(self.last_activity))
                + interval
        })
    }

    pub fn poll_transmit(&mut self, now: Duration) -> Result<Option<TcpPacket>, Error> {
        Ok(self
            .poll_outgoing(now)?
            .map(|outgoing| self.materialize(outgoing)))
    }

    pub(crate) fn poll_outgoing(&mut self, now: Duration) -> Result<Option<Outgoing>, Error> {
        self.clock(now)?;
        self.expire(now);
        if let Some(packet) = self.exceptional.take() {
            return Ok(Some(Outgoing::control(packet)));
        }
        if self.state == State::Closed {
            return Ok(None);
        }
        if matches!(self.state, State::SynSent | State::SynReceived) {
            let expired = self
                .control_timer
                .as_ref()
                .is_some_and(|timer| now >= timer.deadline);
            if self.syn_pending || expired {
                if expired {
                    let timer = self.control_timer.as_mut().unwrap();
                    if timer.attempts >= self.config.max_retransmissions {
                        self.fail(Error::TimedOut);
                        return Ok(None);
                    }
                    timer.backoff(now);
                } else if self.control_timer.is_none() {
                    self.control_timer = Some(ControlTimer::new(now, Duration::from_secs(1)));
                }
                self.syn_pending = false;
                // Any repeated SYN/SYN-ACK—even if not triggered by RTO—makes handshake RTT ambiguous.
                self.syn_sample = (!self.syn_sent).then_some(now);
                self.syn_sent = true;
                let mut segment = self.template(now);
                if self.state == State::SynSent {
                    let offer =
                        self.config.ecn && self.config.congestion != Congestion::None && !expired;
                    // Remember that ECN was offered during this handshake so a delayed original SYN-ACK after fallback can still negotiate it.
                    self.ecn_offered |= offer;
                    segment.ece = offer;
                    segment.cwr = offer;
                } else {
                    segment.ece = self.ecn;
                    segment.cwr = false;
                }
                segment.sequence = self.isn;
                segment.control = Control::Syn;
                segment.window = self.config.receive_capacity.min(u16::MAX as usize) as u16;
                segment.max_segment_size = Some(self.advertised_mss() as u16);
                segment.window_scale = (self.config.window_scaling
                    && (self.state == State::SynSent || self.scaling))
                    .then_some(self.local_scale);
                segment.sack_permitted =
                    self.config.sack && (self.state == State::SynSent || self.sack);
                segment.sacks = [None; 3];
                segment.timestamp = (self.config.timestamps
                    && (self.state == State::SynSent || self.timestamps))
                    .then(|| Timestamp {
                        value: now.as_millis() as u32,
                        echo: self.peer_timestamp.map_or(0, |ts| ts.0),
                    });
                return Ok(Some(self.packet(segment, None)));
            }
            return Ok(None);
        }
        let mut segment = self.template(now);
        let paced = self.next_data_at.is_some_and(|at| now < at);
        if self.state != State::TimeWait {
            let mut mss = self.payload_mss();
            if self.sack {
                let (entered, retransmission) = self
                    .send
                    .detect_time_loss(now)
                    .map_err(|_| Error::ClockWentBackwards)?;
                if retransmission {
                    self.statistics.retransmission_losses += 1;
                    self.on_loss(self.config.congestion != Congestion::Cubic);
                } else if entered {
                    self.on_loss(false);
                }
            }
            if self.sack && self.peer_window > 0 && !paced {
                let window = distance(self.peer_right, self.send.next_sequence()).max(0) as usize;
                if let Some(probe) = self
                    .send
                    .probe_span(now, mss, window)
                    .map_err(|_| Error::ClockWentBackwards)?
                {
                    self.statistics.probes += 1;
                    if probe.retransmission {
                        self.statistics.retransmitted_bytes += probe.len() as u64;
                    } else if self.ecn {
                        segment.ecn = 2;
                        segment.cwr = std::mem::take(&mut self.cwr_pending);
                    }
                    return Ok(Some(self.packet(segment, Some(probe))));
                }
            }
            let timeout = !paced && self.send.deadline().is_some_and(|deadline| now >= deadline);
            if timeout && self.peer_window > 0 {
                if self.retransmissions >= self.config.max_retransmissions {
                    self.fail(Error::TimedOut);
                    return Ok(None);
                }
                self.retransmissions += 1;
                self.statistics.rto += 1;
                if self.config.pmtu_blackhole && self.retransmissions >= 2 {
                    let sequence = self.send.oldest_sequence();
                    let packet_len = self.send.flight_wire_len(sequence).unwrap_or(0);
                    let floor = if self.local.is_ipv6() { 1280 } else { 68 };
                    if let Some(mtu) = [1280, 1006, 576, 296, 68]
                        .into_iter()
                        .find(|&mtu| mtu >= floor && mtu < self.path_mtu() && mtu < packet_len)
                    {
                        self.reduce_path_mtu(now, mtu, sequence);
                        self.send.resegment_timeout(now);
                        self.statistics.pmtu_blackholes += 1;
                        mss = self.payload_mss();
                    }
                }
                self.on_loss(true);
            }
            let repair_budget = if paced {
                0
            } else if timeout
                || self.config.congestion == Congestion::None
                || self.send.needs_initial_retransmission()
            {
                mss
            } else {
                mss.min(self.prr.as_ref().map_or_else(
                    || self.cwnd.saturating_sub(self.send.pipe(mss)),
                    |prr| prr.allowance(),
                ))
            };
            if let Some(retransmission) = self
                .send
                .retransmit_span(
                    now,
                    if self.peer_window == 0 {
                        1
                    } else {
                        repair_budget
                    },
                    mss,
                )
                .map_err(|_| Error::ClockWentBackwards)?
            {
                self.statistics.retransmitted_bytes += retransmission.len() as u64;
                if let Some(prr) = &mut self.prr {
                    prr.transmit(retransmission.len());
                }
                return Ok(Some(self.packet(segment, Some(retransmission))));
            }
            if self.fin_sequence.is_some()
                && self
                    .control_timer
                    .as_ref()
                    .is_some_and(|timer| now >= timer.deadline)
            {
                let timer = self.control_timer.as_mut().unwrap();
                if timer.attempts >= self.config.max_retransmissions {
                    self.fail(Error::TimedOut);
                    return Ok(None);
                }
                timer.backoff(now);
                segment.control = Control::Fin;
                segment.sequence = self.fin_sequence.unwrap();
                return Ok(Some(self.packet(segment, None)));
            }
            if let Some(outgoing) = self.new_data(now, mss, paced, &segment)? {
                return Ok(Some(outgoing));
            }
            let window_budget =
                distance(self.peer_right, self.send.next_sequence()).max(0) as usize;
            if self.sack && self.peer_window > 0 && !paced {
                let budget = mss.min(self.prr.as_ref().map_or_else(
                    || self.cwnd.saturating_sub(self.send.pipe(mss)),
                    |prr| prr.allowance(),
                ));
                if let Some(repair) = self
                    .send
                    .fallback_span(now, budget)
                    .map_err(|_| Error::ClockWentBackwards)?
                {
                    self.statistics.retransmitted_bytes += repair.len() as u64;
                    if let Some(prr) = &mut self.prr {
                        prr.transmit(repair.len());
                    }
                    return Ok(Some(self.packet(segment, Some(repair))));
                }
            }
            if self.close_requested
                && self.fin_sequence.is_none()
                && self.send.buffered_len() == 0
                && window_budget > 0
            {
                let seq = self.send.next_sequence();
                self.fin_sequence = Some(seq);
                segment.sequence = seq;
                segment.control = Control::Fin;
                self.control_timer =
                    Some(ControlTimer::new(now, self.send.retransmission_timeout()));
                self.state = if self.state == State::CloseWait {
                    State::LastAck
                } else {
                    State::FinWait1
                };
                return Ok(Some(self.packet(segment, None)));
            }
            if self.peer_window == 0
                && self.send.bytes_in_flight() == 0
                && (self.send.unsent_len() > 0
                    || (self.close_requested && self.fin_sequence.is_none()))
            {
                if self.persist.is_none() {
                    self.persist = Some(ControlTimer::new(now, Duration::from_secs(1)));
                }
                if self
                    .persist
                    .as_ref()
                    .is_some_and(|timer| now >= timer.deadline)
                {
                    self.persist.as_mut().unwrap().backoff(now);
                    if self.send.bytes_in_flight() == 0 {
                        let probe = self
                            .send
                            .transmit_span(now, 1)
                            .map_err(|_| Error::ClockWentBackwards)?;
                        if probe.is_some() {
                            // Once the probe byte enters the send queue, RTO takes over; clear the earlier stale persist timer.
                            self.persist = None;
                        } else {
                            segment.sequence = self.send.oldest_sequence().wrapping_sub(1);
                        }
                        return Ok(Some(self.packet(segment, probe)));
                    }
                }
            } else {
                self.persist = None;
            }
        }
        if self.ack_pending && self.ack_deadline.is_none_or(|at| now >= at) {
            return Ok(Some(self.packet(segment, None)));
        }
        if self.keepalive_at().is_some_and(|at| now >= at) {
            // Release buffer capacity only when idle through the keepalive interval; draining or ACKs during active transfer do not churn allocations.
            self.send.release_idle_capacity();
            if let Some(receive) = &mut self.receive {
                receive.release_idle_capacity();
            }
            segment.sequence = segment.sequence.wrapping_sub(1);
            self.last_keepalive = Some(now);
            return Ok(Some(self.packet(segment, None)));
        }
        Ok(None)
    }

    /// Sends one new data segment bounded by the receive window, congestion window, and recovery allowance.
    fn new_data(
        &mut self,
        now: Duration,
        mss: usize,
        paced: bool,
        segment: &Segment,
    ) -> Result<Option<Outgoing>, Error> {
        let window_budget = distance(self.peer_right, self.send.next_sequence()).max(0) as usize;
        let regular_budget = self.prr.as_ref().map_or_else(
            || self.cwnd.saturating_sub(self.send.pipe(mss)),
            |prr| prr.allowance(),
        );
        let congestion_budget = if self.config.congestion == Congestion::None {
            usize::MAX
        } else if self.send.recovery_sending() {
            regular_budget
        } else {
            regular_budget.saturating_add(self.limited_credit).min(
                self.cwnd
                    .saturating_add(2 * mss)
                    .saturating_sub(self.send.bytes_in_flight()),
            )
        };
        let available = if paced {
            0
        } else {
            window_budget.min(congestion_budget)
        };
        let budget = mss.min(available);
        let Some(transmission) = self
            .send
            .transmit_span(now, budget)
            .map_err(|_| Error::ClockWentBackwards)?
        else {
            return Ok(None);
        };
        if self.config.congestion != Congestion::None {
            let extra = transmission.len().saturating_sub(regular_budget);
            self.limited_credit -= extra;
            self.limited_sent += extra;
        }
        if let Some(prr) = &mut self.prr {
            prr.transmit(transmission.len());
        }
        let mut segment = segment.clone();
        if self.ecn {
            segment.ecn = 2;
            segment.cwr = std::mem::take(&mut self.cwr_pending);
        }
        self.record_window_limit(mss);
        let full = transmission.len() == mss;
        let mut outgoing = self.packet(segment, Some(transmission));
        outgoing.burst =
            full && !self.config.pacing && !self.send.recovery_sending() && self.prr.is_none();
        Ok(Some(outgoing))
    }

    /// Appends up to `more` full new segments right after a full-sized segment at the same timestamp for batched egress (TSO-style segmentation).
    /// Because no ingress or application I/O occurs in between, probe/timeout/retransmit/FIN conditions remain unchanged and segments share one header;
    /// budgeting receive window and congestion allowance once produces the same result as per-segment checks.
    pub(crate) fn extend_burst(&mut self, now: Duration, outgoing: &mut Outgoing, more: usize) {
        let Some(span) = &mut outgoing.span else {
            return;
        };
        let mss = self.payload_mss();
        if !outgoing.burst || more == 0 || span.len() != mss * outgoing.segments {
            return;
        }
        let window_budget = distance(self.peer_right, self.send.next_sequence()).max(0) as usize;
        let regular_budget = self.cwnd.saturating_sub(self.send.pipe(mss));
        let congestion_budget = if self.config.congestion == Congestion::None {
            usize::MAX
        } else {
            regular_budget.saturating_add(self.limited_credit).min(
                self.cwnd
                    .saturating_add(2 * mss)
                    .saturating_sub(self.send.bytes_in_flight()),
            )
        };
        let available = window_budget
            .min(congestion_budget)
            .min(self.send.unsent_len());
        let bytes = (available / mss).min(more) * mss;
        if bytes == 0 || !self.send.extend_span(now, span, bytes) {
            return;
        }
        if self.config.congestion != Congestion::None {
            let extra = bytes.saturating_sub(regular_budget);
            self.limited_credit -= extra;
            self.limited_sent += extra;
        }
        self.record_window_limit(mss);
        outgoing.segments += bytes / mss;
    }

    /// Pure ACKs that must be emitted immediately within the ingress batch: out-of-order and gap-filling feedback go out per segment,
    /// as do consecutive full-sized segments once they hit the merge cap. Count-only ACKs wait for end-of-batch scheduling to coalesce into one
    /// cumulative ACK; handshakes, exceptional replies, and data are still handled by send scheduling.
    pub(crate) fn ack_due(&self, now: Duration) -> bool {
        !matches!(
            self.state,
            State::Closed | State::SynSent | State::SynReceived
        ) && self.exceptional.is_none()
            && self.ack_pending
            && !self.ack_merge
            && self.ack_deadline.is_none_or(|at| now >= at)
    }

    pub(crate) fn poll_ack(&mut self, now: Duration) -> Option<TcpPacket> {
        self.ack_due(now)
            .then(|| self.template(now))
            .map(|segment| self.packet(segment, None).packet)
    }

    /// Next required timer event; ingress, application I/O, and egress capacity recovery must separately mark the connection ready.
    pub fn deadline(&self) -> Option<Duration> {
        if self.state == State::Closed {
            return None;
        }
        if self.state == State::TimeWait {
            return self.time_wait_until;
        }
        let mut deadline = self.last_activity + self.config.idle_timeout;
        if let Some(at) = self.ack_deadline {
            deadline = deadline.min(at);
        }
        let paced = self.next_data_at.filter(|&at| at > self.last_clock);
        if let Some(at) = paced {
            deadline = deadline.min(at);
        }
        if matches!(self.state, State::SynSent | State::SynReceived) {
            deadline = deadline.min(self.created + self.config.connect_timeout);
        }
        if let Some(timer) = &self.control_timer {
            deadline = deadline.min(timer.deadline);
        }
        if let Some(timer) = &self.persist {
            deadline = deadline.min(timer.deadline);
        }
        if let Some(timer) = self.send.deadline() {
            deadline = deadline.min(paced.map_or(timer, |at| timer.max(at)));
        }
        if self.sack
            && self.peer_window > 0
            && let Some(timer) = self.send.probe_deadline(self.payload_mss())
        {
            deadline = deadline.min(paced.map_or(timer, |at| timer.max(at)));
        }
        if self.sack
            && self.peer_window > 0
            && let Some(timer) = self.send.rack_deadline()
        {
            deadline = deadline.min(timer);
        }
        if let Some(keepalive) = self.keepalive_at() {
            deadline = deadline.min(keepalive);
        }
        Some(deadline)
    }

    /// Lifetime expiration does not depend on lower-layer send capacity; half-open timeouts and TIME-WAIT reclamation must proceed even when egress is blocked.
    pub fn lifetime_deadline(&self) -> Option<Duration> {
        match self.state {
            State::Closed => None,
            State::TimeWait => self.time_wait_until,
            State::SynSent | State::SynReceived => Some(
                (self.created + self.config.connect_timeout)
                    .min(self.last_activity + self.config.idle_timeout),
            ),
            _ => Some(self.last_activity + self.config.idle_timeout),
        }
    }

    pub fn expire_time(&mut self, now: Duration) -> Result<(), Error> {
        self.clock(now)?;
        self.expire(now);
        Ok(())
    }
}
