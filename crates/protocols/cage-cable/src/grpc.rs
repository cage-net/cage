//! Strict gRPC-over-H2/H3 message transceiver with inner AEAD adaptation.
//!
//! Unlike the generic `crates/transport/src/grpc.rs`, this module enforces `grpc-status: 0` response trailers,
//! rejects non-zero compression flags, distinguishes mid-record truncation from clean record-boundary EOF, and strictly serializes terminal events and trailers on the write path.

use crate::crypto::{RecordOpener, RecordSealer, TAG_LEN};
use crate::proto::{self, Event, GRPC_HEADER_LEN, PreparedData};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::future::poll_fn;
use http::{HeaderMap, HeaderValue};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UdpDelivery {
    Sent,
    Dropped,
    Reliable,
}

// Never promote large PMTU probes to a reliable stream. Preserve the
// minimum QUIC Initial size even on a path with little encapsulation room.
fn oversized_udp(packet: &[u8], multi: bool) -> io::Result<UdpDelivery> {
    // Only inspect a TargetBlock on the slow path. The 1200-byte floor
    // applies to the inner UDP payload, not the encapsulated packet.
    let payload = if multi {
        cage_proto::target::TargetBlock::decode_prefix(packet)?.1
    } else {
        packet
    };
    Ok(if payload.len() <= 1200 {
        UdpDelivery::Reliable
    } else {
        UdpDelivery::Dropped
    })
}

pub(crate) fn send_udp(
    conn: &quinn::Connection,
    qsid: u64,
    packet: &[u8],
    multi: bool,
) -> io::Result<UdpDelivery> {
    use quinn::SendDatagramError;
    let Some(limit) = conn.max_datagram_size() else {
        return Ok(UdpDelivery::Reliable);
    };
    if packet.len() >= limit {
        return oversized_udp(packet, multi);
    }
    let frame = proto::encode_h3_datagram(qsid, packet)?;
    if frame.len() > limit {
        return oversized_udp(packet, multi);
    }
    match conn.send_datagram(frame) {
        Ok(()) => Ok(UdpDelivery::Sent),
        Err(SendDatagramError::TooLarge) => oversized_udp(packet, multi),
        Err(SendDatagramError::UnsupportedByPeer | SendDatagramError::Disabled) => {
            Ok(UdpDelivery::Reliable)
        }
        Err(SendDatagramError::ConnectionLost(e)) => {
            Err(io::Error::new(io::ErrorKind::ConnectionAborted, e))
        }
    }
}

/// No entry means the stream is unknown or has already closed. Unsupported
/// is an explicit decision for a live request, not an unknown stream ID.
pub(crate) enum DatagramRoute<T> {
    Active(T),
    Unsupported(std::sync::Arc<crate::state::SharedStreamState>),
}

impl<T> DatagramRoute<T> {
    pub(crate) fn resolve(&mut self, conn: &quinn::Connection, qsid: u64) -> Option<&mut T> {
        match self {
            Self::Active(route) => Some(route),
            Self::Unsupported(state) => {
                let reject = state.update(|st| {
                    if st.remote_fin || st.phase != crate::state::Phase::Established {
                        return false;
                    }
                    st.phase = crate::state::Phase::Aborted;
                    true
                });
                if reject {
                    conn.abort_bi(
                        quinn::StreamId::new(quinn::Side::Client, quinn::Dir::Bi, qsid),
                        quinn::VarInt::from_u32(proto::H3_DATAGRAM_ERROR),
                    );
                }
                None
            }
        }
    }
}

/// A flow fault must reach both halves even while the application queue is full.
/// Unregistering a route normally (e.g. FIN) does not signal a fault.
#[derive(Clone, Default)]
pub(crate) struct DatagramFault(Option<tokio::sync::watch::Receiver<bool>>);

impl DatagramFault {
    pub(crate) fn channel() -> (tokio::sync::watch::Sender<bool>, Self) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        (tx, Self(Some(rx)))
    }

    pub(crate) async fn wait(&mut self) {
        if let Some(rx) = &mut self.0
            && rx.wait_for(|failed| *failed).await.is_ok()
        {
            return;
        }
        std::future::pending().await
    }
}

/// Per-flow upload accounting. Only the receiver knows the original encoded
/// length, including optional TLVs skipped during decoding.
#[derive(Default)]
pub(crate) struct UploadBudget {
    data: usize,
    units: usize,
    padding: usize,
    encoded: usize,
    record_len: usize,
    record_skipped_tlvs: usize,
    direct_upload: bool,
}

impl UploadBudget {
    pub(crate) fn record(&mut self, len: usize, opener: Option<&RecordOpener>) {
        // AEAD_END has no plaintext and consumes no payload budget.
        self.record_len = if opener.is_some() {
            len.saturating_sub(crate::crypto::TAG_LEN)
        } else {
            len
        };
        self.record_skipped_tlvs = 0;
        self.direct_upload = opener.is_some_and(RecordOpener::direct_upload);
    }

    pub(crate) fn add_skipped_tlvs(&mut self, bytes: usize) {
        self.record_skipped_tlvs = self.record_skipped_tlvs.saturating_add(bytes);
    }

    fn check_raw(&mut self, len: usize) -> io::Result<()> {
        if len > crate::state::MAX_PRE_OPEN_BYTES.saturating_sub(self.data) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "raw upload exceeds pre-open budget",
            ));
        }
        self.data += len;
        Ok(())
    }

    pub(crate) fn check(&mut self, events: &[Event], opening: bool) -> io::Result<()> {
        let skipped = std::mem::take(&mut self.record_skipped_tlvs);
        if !opening && !self.direct_upload {
            return Ok(());
        }
        self.padding = self.padding.saturating_add(skipped);
        let mut terminal = false;
        let mut meaningful = false;
        for event in events {
            match event {
                Event::Data(bytes) | Event::Datagram(bytes) | Event::MultiDatagram(bytes) => {
                    self.data = self.data.saturating_add(bytes.len());
                    self.units = self.units.saturating_add(1);
                }
                Event::Fin | Event::Abort { .. } => terminal = true,
                Event::Padding(bytes) => {
                    self.padding = self.padding.saturating_add(bytes.len());
                    continue;
                }
                Event::Open(_) => {}
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
            meaningful = true;
        }
        self.encoded += self.record_len;
        const MAX_ENCODED: usize = 256 * 1024;
        let limit = if terminal {
            MAX_ENCODED
        } else {
            MAX_ENCODED - 16
        };
        if !meaningful
            || self.units > crate::state::MAX_PRE_OPEN_MSGS
            || self.data > crate::state::MAX_PRE_OPEN_BYTES
            || self.padding > crate::state::MAX_PRE_OPEN_PADDING
            || self.encoded > limit
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Cable pre-open batch",
            ));
        }
        Ok(())
    }
}

pub trait BatchReceiver: Send + 'static {
    /// Called after the terminal response is complete. Dropping the HTTP
    /// receive half stops only this stream (H3ServerReceiver uses H3_NO_ERROR).
    fn finish_terminal(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::ready(()))
    }

    fn expect_initial_open(&mut self, _policy: proto::OpenPolicy) {}
    fn check_early_raw(&mut self, _len: usize) -> io::Result<()> {
        Err(io::ErrorKind::InvalidData.into())
    }
    fn check_upload(&mut self, _events: &[Event], _opening: bool) -> io::Result<()> {
        Ok(())
    }
    fn enter_raw(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::InvalidData.into())
    }

    fn validate_eof(
        &self,
        state: &mut crate::state::StreamState,
        trailers_ok: bool,
    ) -> io::Result<()> {
        state.on_transport_eof(trailers_ok)
    }

    /// Poll the raw direction after its validated Raw transition. The framing cursor
    /// still owns any payload received in the same DATA frame as the marker.
    fn poll_raw(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<RecvItem>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }

    /// Fill a nonempty application buffer, or return the next item if the
    /// receiver uses the grouped interface.
    fn poll_raw_into(
        &mut self,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<RawRead>> {
        self.poll_raw(cx).map_ok(RawRead::Item)
    }

    fn cancel_raw(&mut self) {}

    fn cancel_inbound(&mut self) {
        self.cancel_raw();
    }

    fn next_batch(&mut self) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>>;
}

pub trait ServerBatchSender: Send + 'static {
    fn cancel(&mut self) {}

    fn enter_raw(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::InvalidData.into())
    }

    fn send_raw_data<'a>(
        &'a mut self,
        _data: Bytes,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
    fn send_batch<'a>(
        &'a mut self,
        events: &'a [Event],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
    fn send_open_ok<'a>(
        &'a mut self,
        events: &'a [Event],
        initial_data: Option<Bytes>,
        raw: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send_batch(events).await?;
            if raw {
                self.enter_raw()?;
            }
            if let Some(data) = initial_data.filter(|b| !b.is_empty()) {
                if raw {
                    self.send_raw_data(data).await?;
                } else {
                    for chunk in data.chunks(proto::MAX_DATA_LEN) {
                        self.send_prepared_data(PreparedData::new(chunk)?, None)
                            .await?;
                    }
                }
            }
            Ok(())
        })
    }
    fn send_prepared_data(
        &mut self,
        data: PreparedData,
        padding: Option<Bytes>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(async move {
            let mut events = vec![Event::Data(data.into_payload())];
            if let Some(padding) = padding {
                events.push(Event::Padding(padding));
            }
            self.send_batch(&events).await
        })
    }
    fn finish_trailers(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>>;
}

pub fn grpc_ok_trailers() -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    trailers
}

/// Strictly validate gRPC response trailers: `grpc-status` must appear exactly once with value `"0"`.
pub fn verify_grpc_ok_trailers(trailers: Option<&HeaderMap>) -> bool {
    let Some(map) = trailers else {
        return false;
    };
    let mut all = map.get_all("grpc-status").iter();
    let Some(first) = all.next() else {
        return false;
    };
    if all.next().is_some() {
        return false;
    }
    first.as_bytes() == b"0"
}

/// Encode a batch of flow events into a bare message body without the 5-byte gRPC header (protected record or plain binary message, shared by WSS and gRPC).
pub fn encode_wire_body(events: &[Event], sealer: Option<&mut RecordSealer>) -> io::Result<Bytes> {
    match sealer {
        Some(sealer) => proto::encode_encrypted_batch(events, sealer, false),
        None => proto::encode_batch(events).map(Bytes::from),
    }
}

/// Encode a batch of flow events into a 5-byte gRPC frame (wrapping with an inner AEAD record when needed).
pub fn encode_wire_batch(events: &[Event], sealer: Option<&mut RecordSealer>) -> io::Result<Bytes> {
    match sealer {
        Some(sealer) => proto::encode_encrypted_batch(events, sealer, true),
        None => proto::encode_grpc_batch_direct(events),
    }
}

/// Coalesce complete gRPC messages, retaining a header, sequence and tag per record.
fn encode_grpc_open(
    records: &crate::client::OpeningRecords,
    sealer: &mut Option<RecordSealer>,
) -> io::Result<Bytes> {
    let sealer = sealer.as_mut().ok_or(io::ErrorKind::InvalidData)?;
    let mut out = Vec::new();
    for batch in records.batches() {
        proto::append_encrypted_batch(&mut out, batch, sealer, true)?;
    }
    Ok(out.into())
}

pub(crate) fn is_valid_open_ok_batch(events: &[Event]) -> bool {
    matches!(
        events,
        [Event::OpenOk(_), rest @ ..]
            if rest
                .iter()
                .all(|e| matches!(e, Event::Timing(_) | Event::Padding(_)))
    )
}

/// Coalesce the standalone OPEN_OK record with any ready initial download bytes.
fn encode_grpc_open_ok(
    events: &[Event],
    initial_data: Option<&Bytes>,
    raw: bool,
    sealer: &mut Option<RecordSealer>,
) -> io::Result<Bytes> {
    let initial_data = initial_data.filter(|data| !data.is_empty());
    let Some(data) = initial_data else {
        return encode_wire_batch(events, sealer.as_mut());
    };
    let mut out = Vec::new();
    match sealer.as_mut() {
        Some(sealer) => proto::append_encrypted_batch(&mut out, events, sealer, true)?,
        None => out.extend_from_slice(&proto::encode_grpc_batch_direct(events)?),
    }
    if raw {
        out.extend_from_slice(data);
    } else {
        for chunk in data.chunks(proto::MAX_DATA_LEN) {
            let batch = [Event::Data(data.slice_ref(chunk))];
            if let Some(sealer) = sealer.as_mut() {
                proto::append_encrypted_batch(&mut out, &batch, sealer, true)?;
            } else {
                out.extend_from_slice(&proto::encode_grpc_batch_direct(&batch)?);
            }
        }
    }
    Ok(out.into())
}

/// Zero-copy decode a batch of flow events from a single complete message body (unwrapping inner AEAD records when needed).
pub fn decode_wire_batch(body: Bytes, opener: Option<&mut RecordOpener>) -> io::Result<Vec<Event>> {
    decode_wire_batch_with_open(body, opener, None)
}

fn decode_wire_batch_with_open(
    body: Bytes,
    opener: Option<&mut RecordOpener>,
    policy: Option<proto::OpenPolicy>,
) -> io::Result<Vec<Event>> {
    match opener {
        Some(opener) => match body.try_into_mut() {
            Ok(body) => decode_wire_batch_mut(body, opener, policy),
            Err(body) => decode_wire_batch_mut(BytesMut::from(body.as_ref()), opener, policy),
        },
        None => proto::decode_batch_with_open(body, policy),
    }
}

/// Receive-side buffer segments are exclusively mutable even if other disjoint
/// segments share the same allocation; decrypt them without copying ciphertext.
pub(crate) fn decode_wire_batch_mut(
    body: BytesMut,
    opener: &mut RecordOpener,
    initial_policy: Option<proto::OpenPolicy>,
) -> io::Result<Vec<Event>> {
    match decode_record(body, opener, initial_policy)? {
        (RecvItem::Batch(events), _) => Ok(events),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

pub(crate) fn finish_protection(sealer: &mut Option<RecordSealer>, events: &[Event]) {
    if sealer.as_ref().is_some_and(|s| s.direct) && events.iter().any(|e| matches!(e, Event::Fin)) {
        *sealer = None;
    }
}

pub(crate) fn aead_end_record(sealer: &mut Option<RecordSealer>) -> io::Result<[u8; TAG_LEN]> {
    sealer
        .as_mut()
        .ok_or(io::ErrorKind::InvalidData)?
        .seal_aead_end()
}

// The gRPC length covers just the tag. The next bytes are already in
// the negotiated format, whether HTTP splits the write or not.
fn first_regular_frame(sealer: &mut Option<RecordSealer>, payload: &[u8]) -> io::Result<Bytes> {
    if payload.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let tag = aead_end_record(sealer)?;
    let mut frame = Vec::with_capacity(GRPC_HEADER_LEN + tag.len() + payload.len());
    frame.push(0);
    frame.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    frame.extend_from_slice(&tag);
    frame.extend_from_slice(payload);
    Ok(frame.into())
}

#[cfg(test)]
pub(crate) fn decode_protected(
    body: BytesMut,
    opener: &mut Option<RecordOpener>,
    initial_policy: Option<proto::OpenPolicy>,
) -> io::Result<RecvItem> {
    decode_protected_with_stats(body, opener, initial_policy).map(|(item, _)| item)
}

pub(crate) fn decode_protected_with_stats(
    body: BytesMut,
    opener: &mut Option<RecordOpener>,
    initial_policy: Option<proto::OpenPolicy>,
) -> io::Result<(RecvItem, usize)> {
    let key = opener.as_mut().ok_or(io::ErrorKind::InvalidData)?;
    let (item, skipped) = decode_record(body, key, initial_policy)?;
    if key.direct_upload()
        && match &item {
            RecvItem::AeadEnd => true,
            RecvItem::Batch(events) => events.iter().any(|e| matches!(e, Event::Fin)),
            _ => false,
        }
    {
        *opener = None;
    }
    Ok((item, skipped))
}

fn decode_record(
    mut body: BytesMut,
    opener: &mut RecordOpener,
    initial_policy: Option<proto::OpenPolicy>,
) -> io::Result<(RecvItem, usize)> {
    let result = (|| {
        if body.len() > proto::MAX_OUTER_MSG_LEN {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let salt = if opener.expects_first_salt() {
            let salt = body
                .get(..crate::crypto::NONCE_LEN)
                .ok_or(io::ErrorKind::InvalidData)?
                .try_into()
                .unwrap();
            body.advance(crate::crypto::NONCE_LEN);
            Some(salt)
        } else {
            None
        };
        let first = opener.seq() == 0;
        let len = opener.open_in_place_with_salt(&mut body, salt)?;
        body.truncate(len);
        if body.is_empty() {
            if !opener.direct_upload() || first || initial_policy.is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok((RecvItem::AeadEnd, 0));
        }
        if salt.is_some() && !matches!(body.first(), Some(&proto::MSG_RESULT | &proto::MSG_ABORT)) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let (events, skipped) = proto::decode_record_plain_with_stats(body.freeze(), initial_policy)?;
        if salt.is_some()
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
            return Err(io::ErrorKind::InvalidData.into());
        }
        if salt.is_some()
            && events.iter().any(|e| matches!(e, Event::OpenOk(_)))
            && !is_valid_open_ok_batch(&events)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((RecvItem::Batch(events), skipped))
    })();
    if result.is_err() {
        opener.invalidate();
    }
    result
}

// After sealing, cancelling an in-flight send must reset the transport even
// when the caller keeps the sender. It may have written part of the frame.
struct PendingFrame<'a, S> {
    send: &'a mut S,
    sealer: &'a mut Option<RecordSealer>,
    ended: &'a mut bool,
    reset: fn(&mut S),
    committed: bool,
}

impl<S> Drop for PendingFrame<'_, S> {
    fn drop(&mut self) {
        if let Some(sealer) = &mut self.sealer
            && (!self.committed || sealer.exhausted())
        {
            sealer.invalidate();
            *self.ended = true;
            (self.reset)(self.send);
        }
    }
}

enum H2Target {
    Deferred {
        respond: h2::server::SendResponse<Bytes>,
        headers: http::Response<()>,
    },
    Stream(h2::SendStream<Bytes>),
    Closed,
}

impl H2Target {
    fn ensure_stream(&mut self) -> io::Result<&mut h2::SendStream<Bytes>> {
        if matches!(self, Self::Deferred { .. }) {
            let Self::Deferred {
                mut respond,
                headers,
            } = std::mem::replace(self, Self::Closed)
            else {
                unreachable!()
            };
            let stream = respond
                .send_response(headers, false)
                .map_err(io::Error::other)?;
            *self = Self::Stream(stream);
        }
        match self {
            Self::Stream(stream) => Ok(stream),
            Self::Closed => Err(io::ErrorKind::BrokenPipe.into()),
            Self::Deferred { .. } => unreachable!(),
        }
    }

    fn reset(&mut self) {
        match std::mem::replace(self, Self::Closed) {
            Self::Deferred { mut respond, .. } => respond.send_reset(h2::Reason::CANCEL),
            Self::Stream(mut send) => send.send_reset(h2::Reason::CANCEL),
            Self::Closed => {}
        }
    }
}

/// H2 send half: single writer that serializes gRPC frames and terminates with `END_STREAM` or trailers.
pub struct H2Sender {
    send: H2Target,
    sealer: Option<RecordSealer>,
    ended: bool,
    raw: bool,
}

impl H2Sender {
    pub fn new(send: h2::SendStream<Bytes>, sealer: Option<RecordSealer>) -> Self {
        Self {
            send: H2Target::Stream(send),
            sealer,
            ended: false,
            raw: false,
        }
    }

    /// Defer sending HTTP 200 response headers until the first downlink response batch (or teardown) is written, avoiding a fixed-length header frame before target dialing.
    pub(crate) fn new_deferred(
        respond: h2::server::SendResponse<Bytes>,
        headers: http::Response<()>,
        sealer: Option<RecordSealer>,
    ) -> Self {
        Self {
            send: H2Target::Deferred { respond, headers },
            sealer,
            ended: false,
            raw: false,
        }
    }

    pub(crate) fn protecting(&self) -> bool {
        self.sealer.as_ref().is_some_and(|s| s.direct)
    }

    pub(crate) fn is_raw(&self) -> bool {
        self.raw
    }

    pub(crate) async fn send_open(
        &mut self,
        records: &crate::client::OpeningRecords,
    ) -> io::Result<()> {
        let frame = encode_grpc_open(records, &mut self.sealer)?;
        self.send_framed(frame).await
    }

    pub(crate) async fn send_first_regular(&mut self, raw: bool, payload: &[u8]) -> io::Result<()> {
        let frame = first_regular_frame(&mut self.sealer, payload)?;
        self.send_framed(frame).await?;
        self.sealer = None;
        self.raw = raw;
        Ok(())
    }

    pub async fn send_raw_data(&mut self, data: Bytes) -> io::Result<()> {
        if !self.raw || self.ended {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let stream = self.send.ensure_stream()?;
        send_h2_bytes(stream, data, false).await
    }

    pub async fn send_prepared_data(
        &mut self,
        data: PreparedData,
        padding: Option<Bytes>,
    ) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.raw {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let frame = data
            .encode(self.sealer.as_mut(), true, padding.as_deref())?
            .into_bytes();
        self.send_framed(frame).await
    }

    async fn send_framed(&mut self, frame: Bytes) -> io::Result<()> {
        let mut write = PendingFrame {
            send: &mut self.send,
            ended: &mut self.ended,
            sealer: &mut self.sealer,
            reset: H2Target::reset,
            committed: false,
        };
        let stream = write.send.ensure_stream()?;
        send_h2_bytes(stream, frame, false).await?;
        write.committed = true;
        Ok(())
    }

    pub(crate) async fn send_open_ok(
        &mut self,
        events: &[Event],
        initial_data: Option<Bytes>,
        raw: bool,
    ) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.raw || !is_valid_open_ok_batch(events) || (raw && self.sealer.is_some()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut write = PendingFrame {
            send: &mut self.send,
            ended: &mut self.ended,
            sealer: &mut self.sealer,
            reset: H2Target::reset,
            committed: false,
        };
        let frame = encode_grpc_open_ok(events, initial_data.as_ref(), raw, write.sealer)?;
        let stream = write.send.ensure_stream()?;
        send_h2_bytes(stream, frame, false).await?;
        write.committed = true;
        drop(write);
        finish_protection(&mut self.sealer, events);
        if raw {
            if self.sealer.is_some() || self.ended || self.raw {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.raw = true;
        }
        Ok(())
    }

    pub async fn send_batch(&mut self, events: &[Event]) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.raw {
            return match events {
                [Event::Data(bytes)] => {
                    let stream = self.send.ensure_stream()?;
                    send_h2_bytes(stream, bytes.clone(), false).await
                }
                // A logical FIN ends the HTTP direction without a payload.
                [Event::Abort { .. }] => {
                    self.cancel();
                    Ok(())
                }
                [Event::Fin] => Ok(()),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid raw-phase send",
                )),
            };
        }
        let frame = encode_wire_batch(events, self.sealer.as_mut())?;
        self.send_framed(frame).await?;
        finish_protection(&mut self.sealer, events);
        Ok(())
    }

    pub fn cancel(&mut self) {
        if !self.ended {
            self.ended = true;
            self.send.reset();
        }
    }

    /// End the client request direction (send `END_STREAM`).
    pub async fn finish_request(&mut self) -> io::Result<()> {
        if !self.ended {
            self.ended = true;
            self.send
                .ensure_stream()?
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// End the server response direction (send standard `grpc-status: 0` trailers).
    pub fn finish_response_trailers(&mut self) -> io::Result<()> {
        if !self.ended {
            self.ended = true;
            self.send
                .ensure_stream()?
                .send_trailers(grpc_ok_trailers())
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

async fn send_h2_bytes(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> io::Result<()> {
    while !data.is_empty() {
        let wanted = data.len().min(proto::MAX_OUTER_MSG_LEN + GRPC_HEADER_LEN);
        send.reserve_capacity(wanted);
        let available = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
            .map_err(io::Error::other)?;
        if available == 0 {
            continue;
        }
        // Positive capacity means h2 can still accept data; under multi-stream contention a single wakeup may only grant a few bytes.
        // Submit a bounded chunk and let h2 frame it according to the peer's window. The next iteration still waits for positive capacity, queuing at most one extra 64 KiB chunk.
        let chunk = data.split_to(wanted);
        let last = end_stream && data.is_empty();
        send.send_data(chunk, last).map_err(io::Error::other)?;
    }
    Ok(())
}

/// Receive outcome: either a complete event batch or underlying stream EOF (carrying `trailers_ok` for state-machine truncation checks).
#[derive(Debug)]
pub enum RecvItem {
    AeadEnd,
    Batch(Vec<Event>),
    RawData(ReadData),
    Eof { trailers_ok: bool },
}

pub enum RawRead {
    /// Bytes copied to the caller. Transport completion is returned as an item.
    Copied(usize),
    Item(RecvItem),
}

/// Payload owned by one receive-channel slot. Framed messages and individual
/// raw fragments stay inline. Only fragmented raw reads allocate a chunk list.
#[derive(Debug)]
pub struct ReadData(Chunks);

#[derive(Debug)]
enum Chunks {
    Single(Bytes),
    Multiple { chunks: VecDeque<Bytes>, len: usize },
}

impl From<Bytes> for ReadData {
    fn from(chunk: Bytes) -> Self {
        Self(Chunks::Single(chunk))
    }
}

impl Default for ReadData {
    fn default() -> Self {
        Bytes::new().into()
    }
}

/// A pump owns the transport chunks until its consumer reads them. An application
/// polling the transport itself can copy directly into the final destination.
trait RawDestination {
    fn capacity(&self) -> usize;
    fn append(&mut self, source: &mut Bytes, n: usize);
}

impl RawDestination for ReadData {
    fn capacity(&self) -> usize {
        proto::MAX_DATA_LEN
    }

    fn append(&mut self, source: &mut Bytes, n: usize) {
        self.push(source.split_to(n));
    }
}

impl RawDestination for ReadBuf<'_> {
    fn capacity(&self) -> usize {
        self.remaining().min(proto::MAX_DATA_LEN)
    }

    fn append(&mut self, source: &mut Bytes, n: usize) {
        self.put_slice(&source[..n]);
        source.advance(n);
    }
}

fn poll_raw_group(
    poll: impl FnOnce(&mut ReadData) -> Poll<io::Result<RawRead>>,
) -> Poll<io::Result<RecvItem>> {
    let mut group = ReadData::default();
    poll(&mut group).map_ok(|read| match read {
        RawRead::Copied(_) => RecvItem::RawData(group),
        RawRead::Item(item) => item,
    })
}

impl ReadData {
    pub fn len(&self) -> usize {
        match &self.0 {
            Chunks::Single(chunk) => chunk.len(),
            Chunks::Multiple { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn push(&mut self, chunk: Bytes) {
        debug_assert!(!chunk.is_empty());
        match &mut self.0 {
            Chunks::Single(first) if first.is_empty() => *first = chunk,
            Chunks::Single(first) => {
                self.0 = Chunks::Multiple {
                    len: first.len() + chunk.len(),
                    chunks: VecDeque::from([std::mem::take(first), chunk]),
                };
            }
            Chunks::Multiple { chunks, len } => {
                *len += chunk.len();
                chunks.push_back(chunk);
            }
        }
    }

    /// Fill the caller's buffer directly from the transport chunks, retaining
    /// the unread suffix when the buffer ends partway through a chunk.
    pub fn read_into(&mut self, buf: &mut ReadBuf<'_>) {
        match &mut self.0 {
            Chunks::Single(chunk) => {
                let n = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..n]);
                chunk.advance(n);
            }
            Chunks::Multiple { chunks, len } => {
                while buf.remaining() != 0
                    && let Some(chunk) = chunks.front_mut()
                {
                    if buf.remaining() < chunk.len() {
                        let n = buf.remaining();
                        buf.put_slice(&chunk[..n]);
                        chunk.advance(n);
                        *len -= n;
                        break;
                    }
                    buf.put_slice(chunk);
                    *len -= chunk.len();
                    chunks.pop_front();
                }
            }
        }
    }

    // Datagram channel entries always carry exactly one message, including empty datagrams.
    pub(crate) fn into_datagram(self) -> io::Result<Bytes> {
        match self.0 {
            Chunks::Single(packet) => Ok(packet),
            Chunks::Multiple { .. } => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

/// H2 receive half: supports strict trailers verification (enabled on client responses) and mid-record truncation detection.
pub struct H2Receiver {
    recv: h2::RecvStream,
    opener: Option<RecordOpener>,
    records: GrpcRecords,
    require_ok_trailers: bool,
    eof: bool,
}

impl H2Receiver {
    pub fn new(
        recv: h2::RecvStream,
        opener: Option<RecordOpener>,
        require_ok_trailers: bool,
    ) -> Self {
        Self {
            recv,
            opener,
            records: GrpcRecords::default(),
            require_ok_trailers,
            eof: false,
        }
    }

    fn poll_body(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        let mut consumed = 0;
        let result = loop {
            match self.records.next_body() {
                Ok(Some(body)) => break Poll::Ready(Ok(Some(body))),
                Err(error) => break Poll::Ready(Err(error)),
                Ok(None) => {}
            }
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    consumed += chunk.len();
                    self.records.chunk = chunk;
                }
                Poll::Ready(Some(Err(error))) => break Poll::Ready(Err(io::Error::other(error))),
                Poll::Ready(None) => break Poll::Ready(self.records.finish().map(|()| None)),
                Poll::Pending => break Poll::Pending,
            }
        };
        // Release flow-control capacity in one batch for all DATA read in this turn. Capacity must be released before suspending even if the last record is incomplete,
        // otherwise a flow-control window smaller than the record length would stall reception of the remaining bytes.
        if consumed != 0 {
            self.recv
                .flow_control()
                .release_capacity(consumed)
                .map_err(io::Error::other)?;
        }
        result
    }

    fn poll_raw_to(
        &mut self,
        cx: &mut Context<'_>,
        dest: &mut impl RawDestination,
    ) -> Poll<io::Result<RawRead>> {
        let mut consumed = 0;
        let result = self
            .records
            .poll_raw_to(cx, dest, |cx| match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    consumed += chunk.len();
                    Poll::Ready(Ok(Some(chunk)))
                }
                Poll::Ready(Some(Err(error))) => Poll::Ready(Err(io::Error::other(error))),
                Poll::Ready(None) => Poll::Ready(Ok(None)),
                Poll::Pending => Poll::Pending,
            });
        if consumed != 0
            && let Err(error) = self.recv.flow_control().release_capacity(consumed)
        {
            let error = io::Error::other(error);
            if matches!(result, Poll::Ready(Ok(n)) if n != 0) {
                // The caller already owns this poll's bytes. Report the failure
                // on the next poll, just as with an error from poll_data.
                self.records.raw_error = Some(error);
            } else {
                return Poll::Ready(Err(error));
            }
        }
        let copied = std::task::ready!(result)?;
        if copied != 0 {
            return Poll::Ready(Ok(RawRead::Copied(copied)));
        }
        let trailers = std::task::ready!(self.recv.poll_trailers(cx)).map_err(io::Error::other)?;
        let valid = if self.require_ok_trailers {
            verify_grpc_ok_trailers(trailers.as_ref())
        } else {
            // Server ignores HTTP request trailers arriving at END_STREAM.
            true
        };
        self.eof = true;
        Poll::Ready(Ok(RawRead::Item(raw_end(valid))))
    }

    pub async fn next_batch(&mut self) -> io::Result<RecvItem> {
        if self.eof {
            return Ok(RecvItem::Eof { trailers_ok: true });
        }
        if self.records.raw {
            return poll_fn(|cx| poll_raw_group(|dest| self.poll_raw_to(cx, dest))).await;
        } else if let Some(body) = poll_fn(|cx| self.poll_body(cx)).await? {
            return self.records.decode(body, &mut self.opener);
        }
        let trailers = poll_fn(|cx| self.recv.poll_trailers(cx))
            .await
            .map_err(io::Error::other)?;
        let trailers_ok = if self.require_ok_trailers {
            verify_grpc_ok_trailers(trailers.as_ref())
        } else {
            true
        };
        self.eof = true;
        Ok(RecvItem::Eof { trailers_ok })
    }
}

/// H3 send half (generic adapter for the send side of `h3::client::RequestStream` and `h3::server::RequestStream`).
pub struct H3ClientSender<S> {
    send: h3::client::RequestStream<S, Bytes>,
    sealer: Option<RecordSealer>,
    ended: bool,
    raw: bool,
}

impl<S: h3::quic::SendStream<Bytes>> H3ClientSender<S> {
    pub fn new(send: h3::client::RequestStream<S, Bytes>, sealer: Option<RecordSealer>) -> Self {
        Self {
            send,
            sealer,
            ended: false,
            raw: false,
        }
    }

    pub(crate) fn protecting(&self) -> bool {
        self.sealer.as_ref().is_some_and(|s| s.direct)
    }

    pub(crate) fn is_raw(&self) -> bool {
        self.raw
    }

    pub(crate) async fn send_open(
        &mut self,
        records: &crate::client::OpeningRecords,
    ) -> io::Result<()> {
        let frame = encode_grpc_open(records, &mut self.sealer)?;
        self.send_framed(frame).await
    }

    pub(crate) async fn send_first_regular(&mut self, raw: bool, payload: &[u8]) -> io::Result<()> {
        let frame = first_regular_frame(&mut self.sealer, payload)?;
        self.send_framed(frame).await?;
        self.sealer = None;
        self.raw = raw;
        Ok(())
    }

    pub async fn send_raw_data(&mut self, data: Bytes) -> io::Result<()> {
        if !self.raw || self.ended {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.send.send_data(data).await.map_err(io::Error::other)
    }

    pub async fn send_prepared_data(
        &mut self,
        data: PreparedData,
        padding: Option<Bytes>,
    ) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.raw {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let frame = data
            .encode(self.sealer.as_mut(), true, padding.as_deref())?
            .into_bytes();
        self.send_framed(frame).await
    }

    async fn send_framed(&mut self, frame: Bytes) -> io::Result<()> {
        let mut write = PendingFrame {
            send: &mut self.send,
            ended: &mut self.ended,
            sealer: &mut self.sealer,
            reset: |send| send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
            committed: false,
        };
        write
            .send
            .send_data(frame)
            .await
            .map_err(io::Error::other)?;
        write.committed = true;
        Ok(())
    }

    pub async fn send_batch(&mut self, events: &[Event]) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.raw {
            return match events {
                [Event::Data(bytes)] => self
                    .send
                    .send_data(bytes.clone())
                    .await
                    .map_err(io::Error::other),
                // A logical FIN ends the HTTP direction without a payload.
                [Event::Fin] => Ok(()),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid raw-phase send",
                )),
            };
        }
        let frame = encode_wire_batch(events, self.sealer.as_mut())?;
        self.send_framed(frame).await?;
        finish_protection(&mut self.sealer, events);
        Ok(())
    }

    pub fn cancel(&mut self) {
        if !self.ended {
            self.ended = true;
            self.send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }

    pub async fn finish_request(&mut self) -> io::Result<()> {
        if !self.ended {
            self.ended = true;
            self.send.finish().await.map_err(io::Error::other)?;
        }
        Ok(())
    }
}

pub struct H3ClientReceiver<S> {
    recv: h3::client::RequestStream<S, Bytes>,
    opener: Option<RecordOpener>,
    records: GrpcRecords,
    eof: bool,
    stopped: bool,
}

impl<S: h3::quic::RecvStream> H3ClientReceiver<S> {
    pub fn new(recv: h3::client::RequestStream<S, Bytes>, opener: Option<RecordOpener>) -> Self {
        Self {
            recv,
            opener,
            records: GrpcRecords::default(),
            eof: false,
            stopped: false,
        }
    }

    /// Cancel the receive stream with standard `H3_REQUEST_CANCELLED` (`0x010c`) per RFC 9114 §4.1.1.
    pub fn cancel(&mut self) {
        if !self.eof && !self.stopped {
            self.stopped = true;
            self.recv
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }

    fn poll_raw_to(
        &mut self,
        cx: &mut Context<'_>,
        dest: &mut impl RawDestination,
    ) -> Poll<io::Result<RawRead>> {
        let copied = std::task::ready!(self.records.poll_raw_to(cx, dest, |cx| {
            self.recv.poll_recv_data(cx).map(|result| {
                result
                    .map(|chunk| chunk.map(|mut chunk| chunk.copy_to_bytes(chunk.remaining())))
                    .map_err(io::Error::other)
            })
        }))?;
        if copied != 0 {
            return Poll::Ready(Ok(RawRead::Copied(copied)));
        }
        let trailers =
            std::task::ready!(self.recv.poll_recv_trailers(cx)).map_err(io::Error::other)?;
        self.eof = true;
        Poll::Ready(Ok(RawRead::Item(raw_end(verify_grpc_ok_trailers(
            trailers.as_ref(),
        )))))
    }

    pub async fn next_batch(&mut self) -> io::Result<RecvItem> {
        loop {
            if self.eof {
                return Ok(RecvItem::Eof { trailers_ok: true });
            }
            if self.records.raw {
                return poll_fn(|cx| poll_raw_group(|dest| self.poll_raw_to(cx, dest))).await;
            }
            if let Some(body) = self.records.next_body()? {
                return self.records.decode(body, &mut self.opener);
            }
            match self.recv.recv_data().await.map_err(io::Error::other)? {
                Some(mut chunk) => {
                    self.records.chunk = chunk.copy_to_bytes(chunk.remaining());
                }
                None => {
                    self.records.finish()?;
                    let trailers = self.recv.recv_trailers().await.map_err(io::Error::other)?;
                    self.eof = true;
                    let trailers_ok = verify_grpc_ok_trailers(trailers.as_ref());
                    return Ok(RecvItem::Eof { trailers_ok });
                }
            }
        }
    }
}

pub struct H3ServerSender<S> {
    send: h3::server::RequestStream<S, Bytes>,
    pending_headers: Option<http::Response<()>>,
    sealer: Option<RecordSealer>,
    ended: bool,
    raw: bool,
}

impl<S: h3::quic::SendStream<Bytes>> H3ServerSender<S> {
    pub fn new(send: h3::server::RequestStream<S, Bytes>, sealer: Option<RecordSealer>) -> Self {
        Self {
            send,
            pending_headers: None,
            sealer,
            ended: false,
            raw: false,
        }
    }

    /// Defer sending HTTP 200 response headers until the first downlink response batch is written, avoiding a standalone fixed-length header packet before target dialing.
    pub(crate) fn new_deferred(
        send: h3::server::RequestStream<S, Bytes>,
        headers: http::Response<()>,
        sealer: Option<RecordSealer>,
    ) -> Self {
        Self {
            send,
            pending_headers: Some(headers),
            sealer,
            ended: false,
            raw: false,
        }
    }

    pub async fn send_raw_data(&mut self, data: Bytes) -> io::Result<()> {
        if !self.raw || self.ended {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if let Some(headers) = self.pending_headers.take() {
            self.send
                .send_response(headers)
                .await
                .map_err(io::Error::other)?;
        }
        self.send.send_data(data).await.map_err(io::Error::other)
    }

    pub async fn send_prepared_data(
        &mut self,
        data: PreparedData,
        padding: Option<Bytes>,
    ) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.raw {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let frame = data
            .encode(self.sealer.as_mut(), true, padding.as_deref())?
            .into_bytes();
        self.send_framed(frame).await
    }

    async fn send_framed(&mut self, frame: Bytes) -> io::Result<()> {
        let pending_headers = self.pending_headers.take();
        let mut write = PendingFrame {
            send: &mut self.send,
            ended: &mut self.ended,
            sealer: &mut self.sealer,
            reset: |send| send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
            committed: false,
        };
        if let Some(headers) = pending_headers {
            write
                .send
                .send_response(headers)
                .await
                .map_err(io::Error::other)?;
        }
        write
            .send
            .send_data(frame)
            .await
            .map_err(io::Error::other)?;
        write.committed = true;
        Ok(())
    }

    pub(crate) async fn send_open_ok(
        &mut self,
        events: &[Event],
        initial_data: Option<Bytes>,
        raw: bool,
    ) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.raw || !is_valid_open_ok_batch(events) || (raw && self.sealer.is_some()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let pending_headers = self.pending_headers.take();
        let mut write = PendingFrame {
            send: &mut self.send,
            ended: &mut self.ended,
            sealer: &mut self.sealer,
            reset: |send| send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
            committed: false,
        };
        let frame = encode_grpc_open_ok(events, initial_data.as_ref(), raw, write.sealer)?;
        if let Some(headers) = pending_headers {
            write
                .send
                .send_response(headers)
                .await
                .map_err(io::Error::other)?;
        }
        write
            .send
            .send_data(frame)
            .await
            .map_err(io::Error::other)?;
        write.committed = true;
        drop(write);
        finish_protection(&mut self.sealer, events);
        if raw {
            if self.sealer.is_some() || self.ended || self.raw {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.raw = true;
        }
        Ok(())
    }

    pub async fn send_batch(&mut self, events: &[Event]) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.raw {
            return match events {
                [Event::Data(bytes)] => self
                    .send
                    .send_data(bytes.clone())
                    .await
                    .map_err(io::Error::other),
                // A logical FIN ends the HTTP direction without a payload.
                [Event::Abort { .. }] => {
                    self.cancel();
                    Ok(())
                }
                [Event::Fin] => Ok(()),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid raw-phase send",
                )),
            };
        }
        let frame = encode_wire_batch(events, self.sealer.as_mut())?;
        self.send_framed(frame).await?;
        finish_protection(&mut self.sealer, events);
        Ok(())
    }

    pub fn cancel(&mut self) {
        if !self.ended {
            self.ended = true;
            self.pending_headers = None;
            self.send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }

    pub async fn finish_response_trailers(&mut self) -> io::Result<()> {
        if !self.ended {
            self.ended = true;
            if let Some(headers) = self.pending_headers.take() {
                self.send
                    .send_response(headers)
                    .await
                    .map_err(io::Error::other)?;
            }
            self.send
                .send_trailers(grpc_ok_trailers())
                .await
                .map_err(io::Error::other)?;
            self.send.finish().await.map_err(io::Error::other)?;
        }
        Ok(())
    }
}

pub struct H3ServerReceiver<S: h3::quic::RecvStream> {
    recv: h3::server::RequestStream<S, Bytes>,
    opener: Option<RecordOpener>,
    records: GrpcRecords,
    eof: bool,
    stopped: bool,
}

impl<S: h3::quic::RecvStream> H3ServerReceiver<S> {
    pub fn new(recv: h3::server::RequestStream<S, Bytes>, opener: Option<RecordOpener>) -> Self {
        Self {
            recv,
            opener,
            records: GrpcRecords::default(),
            eof: false,
            stopped: false,
        }
    }

    fn poll_raw_to(
        &mut self,
        cx: &mut Context<'_>,
        dest: &mut impl RawDestination,
    ) -> Poll<io::Result<RawRead>> {
        let copied = std::task::ready!(self.records.poll_raw_to(cx, dest, |cx| {
            self.recv.poll_recv_data(cx).map(|result| {
                result
                    .map(|chunk| chunk.map(|mut chunk| chunk.copy_to_bytes(chunk.remaining())))
                    .map_err(io::Error::other)
            })
        }))?;
        if copied != 0 {
            return Poll::Ready(Ok(RawRead::Copied(copied)));
        }
        let _trailers =
            std::task::ready!(self.recv.poll_recv_trailers(cx)).map_err(io::Error::other)?;
        self.eof = true;
        Poll::Ready(Ok(RawRead::Item(raw_end(true))))
    }

    pub async fn next_batch(&mut self) -> io::Result<RecvItem> {
        loop {
            if self.eof {
                return Ok(RecvItem::Eof { trailers_ok: true });
            }
            if self.records.raw {
                return poll_fn(|cx| poll_raw_group(|dest| self.poll_raw_to(cx, dest))).await;
            }
            if let Some(body) = self.records.next_body()? {
                return self.records.decode(body, &mut self.opener);
            }
            match self.recv.recv_data().await.map_err(io::Error::other)? {
                Some(mut chunk) => {
                    self.records.chunk = chunk.copy_to_bytes(chunk.remaining());
                }
                None => {
                    self.records.finish()?;
                    let _trailers = self.recv.recv_trailers().await.map_err(io::Error::other)?;
                    self.eof = true;
                    return Ok(RecvItem::Eof { trailers_ok: true });
                }
            }
        }
    }
}

impl<S: h3::quic::RecvStream> Drop for H3ServerReceiver<S> {
    fn drop(&mut self) {
        if !self.eof && !self.stopped {
            self.stopped = true;
            self.recv.stop_sending(h3::error::Code::H3_NO_ERROR);
        }
    }
}

/// A raw FIN is a local state-machine event. It is synthesized only after
/// the direction ends cleanly, including trailer validation and H3 stream FIN.
fn raw_end(valid: bool) -> RecvItem {
    if valid {
        RecvItem::Batch(vec![Event::Fin])
    } else {
        RecvItem::Eof { trailers_ok: false }
    }
}

pub(crate) struct DirectRawReader {
    receiver: Box<dyn BatchReceiver>,
    state: std::sync::Arc<crate::state::SharedStreamState>,
    finished: bool,
    /// Grouped receivers may return more than fits in one application read.
    remainder: Option<Box<ReadData>>,
}

impl DirectRawReader {
    pub(crate) fn new<R: BatchReceiver>(
        receiver: R,
        state: std::sync::Arc<crate::state::SharedStreamState>,
    ) -> Self {
        Self {
            receiver: Box::new(receiver),
            state,
            finished: false,
            remainder: None,
        }
    }

    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<usize>> {
        if self.finished || buf.remaining() == 0 {
            return Poll::Ready(Ok(0));
        }
        let result = self.poll_read_inner(cx, buf);
        if matches!(&result, Poll::Ready(Err(_))) {
            // A transport failure (including RST or malformed trailers)
            // invalidates the whole flow, not just this application's read.
            // Publish the terminal state before returning the original error
            // so the opposite direction cannot keep using an atomic DATA permit.
            self.abort_state();
        }
        result
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<usize>> {
        // Validate each application poll, including after a Pending or partial read.
        // Once filled, the application buffer already contains the delivered data.
        self.state.apply_inbound_raw_data()?;
        let before = buf.filled().len();
        if let Some(tail) = &mut self.remainder {
            tail.read_into(buf);
            if tail.is_empty() {
                self.remainder = None;
            }
            return Poll::Ready(Ok(buf.filled().len() - before));
        }
        let item = match std::task::ready!(self.receiver.poll_raw_into(cx, buf))? {
            RawRead::Copied(n) => return Poll::Ready(Ok(n)),
            RawRead::Item(item) => item,
        };
        match item {
            RecvItem::AeadEnd => Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
            RecvItem::RawData(mut data) => {
                if data.is_empty() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                data.read_into(buf);
                if !data.is_empty() {
                    self.remainder = Some(Box::new(data));
                }
                Poll::Ready(Ok(buf.filled().len() - before))
            }
            RecvItem::Batch(events) => {
                if !matches!(events.as_slice(), [Event::Fin]) {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                self.state.update(|state| {
                    state.apply_inbound_batch(&events)?;
                    self.receiver.validate_eof(state, true)
                })?;
                self.finished = true;
                Poll::Ready(Ok(0))
            }
            RecvItem::Eof { trailers_ok } => {
                self.state
                    .update(|state| self.receiver.validate_eof(state, trailers_ok))?;
                self.finished = true;
                Poll::Ready(Ok(0))
            }
        }
    }

    fn abort_state(&self) {
        self.state.abort();
    }
}

impl Drop for DirectRawReader {
    fn drop(&mut self) {
        if !self.finished
            && self
                .state
                .inspect(|st| st.phase == crate::state::Phase::Aborted || !st.local_fin)
        {
            self.abort_state();
            self.receiver.cancel_raw();
        }
    }
}

impl BatchReceiver for H2Receiver {
    fn enter_raw(&mut self) -> io::Result<()> {
        self.records.enter_raw(self.opener.as_ref())
    }
    fn expect_initial_open(&mut self, policy: proto::OpenPolicy) {
        self.records.initial_policy = Some(policy);
        self.records.upload = UploadBudget::default();
    }

    fn check_early_raw(&mut self, len: usize) -> io::Result<()> {
        self.records.upload.check_raw(len)
    }
    fn check_upload(&mut self, events: &[Event], opening: bool) -> io::Result<()> {
        self.records.upload.check(events, opening)
    }

    fn poll_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<RecvItem>> {
        poll_raw_group(|dest| self.poll_raw_to(cx, dest))
    }

    fn poll_raw_into(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<RawRead>> {
        self.poll_raw_to(cx, buf)
    }
    fn next_batch(&mut self) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
        Box::pin(H2Receiver::next_batch(self))
    }
}

impl ServerBatchSender for H2Sender {
    fn cancel(&mut self) {
        H2Sender::cancel(self);
    }

    fn enter_raw(&mut self) -> io::Result<()> {
        if self.sealer.is_some() || self.ended || self.raw {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.raw = true;
        Ok(())
    }

    fn send_raw_data<'a>(
        &'a mut self,
        data: Bytes,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(H2Sender::send_raw_data(self, data))
    }

    fn send_prepared_data(
        &mut self,
        data: PreparedData,
        padding: Option<Bytes>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(H2Sender::send_prepared_data(self, data, padding))
    }

    fn send_batch<'a>(
        &'a mut self,
        events: &'a [Event],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send_batch(events).await?;
            if self.raw && matches!(events.last(), Some(Event::Fin)) {
                self.finish_response_trailers()?;
            }
            Ok(())
        })
    }

    fn send_open_ok<'a>(
        &'a mut self,
        events: &'a [Event],
        initial_data: Option<Bytes>,
        raw: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(H2Sender::send_open_ok(self, events, initial_data, raw))
    }

    fn finish_trailers(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(async move { self.finish_response_trailers() })
    }
}

// Keep the bounded, application-polled group for both H3 receivers. Filling
// ReadBuf between QUIC fragments regressed the default 64 KiB configuration
// under contention; it is not needed to bypass the pump.
impl<S: h3::quic::RecvStream + Send + 'static> BatchReceiver for H3ClientReceiver<S> {
    fn enter_raw(&mut self) -> io::Result<()> {
        self.records.enter_raw(self.opener.as_ref())
    }
    fn poll_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<RecvItem>> {
        poll_raw_group(|dest| self.poll_raw_to(cx, dest))
    }

    fn cancel_raw(&mut self) {
        if !self.eof && !self.stopped {
            self.stopped = true;
            self.recv
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
    fn next_batch(&mut self) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
        Box::pin(H3ClientReceiver::next_batch(self))
    }
}

impl<S: h3::quic::RecvStream + Send + 'static> BatchReceiver for H3ServerReceiver<S> {
    fn enter_raw(&mut self) -> io::Result<()> {
        self.records.enter_raw(self.opener.as_ref())
    }
    fn expect_initial_open(&mut self, policy: proto::OpenPolicy) {
        self.records.initial_policy = Some(policy);
        self.records.upload = UploadBudget::default();
    }

    fn check_early_raw(&mut self, len: usize) -> io::Result<()> {
        self.records.upload.check_raw(len)
    }
    fn check_upload(&mut self, events: &[Event], opening: bool) -> io::Result<()> {
        self.records.upload.check(events, opening)
    }

    fn poll_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<RecvItem>> {
        poll_raw_group(|dest| self.poll_raw_to(cx, dest))
    }

    fn cancel_raw(&mut self) {
        if !self.eof && !self.stopped {
            self.stopped = true;
            self.recv
                .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
    fn next_batch(&mut self) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
        Box::pin(H3ServerReceiver::next_batch(self))
    }
}

impl<S: h3::quic::SendStream<Bytes> + Send + 'static> ServerBatchSender for H3ServerSender<S> {
    fn cancel(&mut self) {
        H3ServerSender::cancel(self);
    }

    fn enter_raw(&mut self) -> io::Result<()> {
        if self.sealer.is_some() || self.ended || self.raw {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.raw = true;
        Ok(())
    }

    fn send_raw_data<'a>(
        &'a mut self,
        data: Bytes,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(H3ServerSender::send_raw_data(self, data))
    }

    fn send_prepared_data(
        &mut self,
        data: PreparedData,
        padding: Option<Bytes>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(H3ServerSender::send_prepared_data(self, data, padding))
    }

    fn send_batch<'a>(
        &'a mut self,
        events: &'a [Event],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send_batch(events).await?;
            if self.raw && matches!(events.last(), Some(Event::Fin)) {
                self.finish_response_trailers().await?;
            }
            Ok(())
        })
    }

    fn send_open_ok<'a>(
        &'a mut self,
        events: &'a [Event],
        initial_data: Option<Bytes>,
        raw: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(H3ServerSender::send_open_ok(
            self,
            events,
            initial_data,
            raw,
        ))
    }

    fn finish_trailers(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(H3ServerSender::finish_response_trailers(self))
    }
}

/// HTTP DATA chunks may end partway through a gRPC record or contain multiple consecutive records.
#[derive(Default)]
struct GrpcRecords {
    upload: UploadBudget,
    initial_policy: Option<proto::OpenPolicy>,
    chunk: Bytes,
    header: [u8; GRPC_HEADER_LEN],
    header_used: usize,
    body_len: usize,
    partial: BytesMut,
    raw: bool,
    raw_eof: bool,
    raw_error: Option<io::Error>,
}

impl GrpcRecords {
    fn enter_raw(&mut self, opener: Option<&RecordOpener>) -> io::Result<()> {
        if opener.is_some() || self.raw || self.header_used != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.raw = true;
        Ok(())
    }

    /// Drain only currently ready DATA, without waiting for a record-sized read.
    /// Transfer the original fragments together to amortize state checks and
    /// channel wakeups. A bound on bytes and polls preserves fairness.
    fn poll_raw_to(
        &mut self,
        cx: &mut Context<'_>,
        dest: &mut impl RawDestination,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<Option<Bytes>>>,
    ) -> Poll<io::Result<usize>> {
        debug_assert!(self.raw);
        let capacity = dest.capacity();
        debug_assert_ne!(capacity, 0);
        let mut copied = 0;
        let mut pending = false;
        for _ in 0..64 {
            if self.chunk.is_empty() {
                if self.raw_eof || self.raw_error.is_some() {
                    break;
                }
                match poll(cx) {
                    Poll::Ready(Ok(Some(chunk))) => self.chunk = chunk,
                    Poll::Ready(Ok(None)) => {
                        self.raw_eof = true;
                        break;
                    }
                    Poll::Ready(Err(error)) => {
                        self.raw_error = Some(error);
                        break;
                    }
                    Poll::Pending => {
                        pending = true;
                        break;
                    }
                }
            }
            if self.chunk.is_empty() {
                continue;
            }
            let n = self.chunk.len().min(capacity - copied);
            dest.append(&mut self.chunk, n);
            copied += n;
            if copied == capacity {
                break;
            }
        }
        if copied != 0 {
            return Poll::Ready(Ok(copied));
        }
        if let Some(error) = self.raw_error.take() {
            return Poll::Ready(Err(error));
        }
        if self.raw_eof {
            return Poll::Ready(Ok(0));
        }
        if !pending {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn next_body(&mut self) -> io::Result<Option<Bytes>> {
        debug_assert!(!self.raw);
        if self.chunk.is_empty() {
            return Ok(None);
        }
        if self.header_used < GRPC_HEADER_LEN {
            let n = self.chunk.len().min(GRPC_HEADER_LEN - self.header_used);
            self.chunk
                .copy_to_slice(&mut self.header[self.header_used..self.header_used + n]);
            self.header_used += n;
            if self.header_used < GRPC_HEADER_LEN {
                return Ok(None);
            }
            self.body_len = proto::decode_grpc_header(&self.header)?;
        }

        if self.partial.is_empty() && self.chunk.len() >= self.body_len {
            self.header_used = 0;
            return Ok(Some(self.chunk.split_to(self.body_len)));
        }
        let n = self.chunk.len().min(self.body_len - self.partial.len());
        let received = self.partial.len() + n;
        if received > self.partial.capacity() {
            // Grow capacity as bytes arrive, capped at the validated record length.
            let capacity = (received * 2).min(self.body_len);
            self.partial.reserve(capacity - self.partial.len());
        }
        self.partial.extend_from_slice(&self.chunk[..n]);
        self.chunk.advance(n);
        if received < self.body_len {
            return Ok(None);
        }
        self.header_used = 0;
        Ok(Some(std::mem::take(&mut self.partial).freeze()))
    }

    fn decode(&mut self, body: Bytes, opener: &mut Option<RecordOpener>) -> io::Result<RecvItem> {
        debug_assert!(!self.raw);
        self.upload.record(body.len(), opener.as_ref());
        let policy = self.initial_policy.take();
        if opener.is_some() {
            let body = body
                .try_into_mut()
                .unwrap_or_else(|b| BytesMut::from(b.as_ref()));
            let (item, skipped) = decode_protected_with_stats(body, opener, policy)?;
            self.upload.add_skipped_tlvs(skipped);
            Ok(item)
        } else {
            let (events, skipped) = proto::decode_batch_with_open_stats(body, policy)?;
            self.upload.add_skipped_tlvs(skipped);
            Ok(RecvItem::Batch(events))
        }
    }

    fn finish(&self) -> io::Result<()> {
        if self.header_used == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "gRPC record truncated mid-frame",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Direction;

    #[test]
    fn oversized_quic_initial_remains_deliverable_but_larger_probes_do_not_promote() {
        let mut multi = vec![1, 1, 1, 1, 1, 1, 187];
        multi.resize(1207, 0);
        assert_eq!(oversized_udp(&multi, true).unwrap(), UdpDelivery::Reliable);
        assert_eq!(oversized_udp(&multi, false).unwrap(), UdpDelivery::Dropped);
        multi.push(0);
        assert_eq!(oversized_udp(&multi, true).unwrap(), UdpDelivery::Dropped);
    }

    impl GrpcRecords {
        fn poll_raw(
            &mut self,
            cx: &mut Context<'_>,
            poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<Option<Bytes>>>,
        ) -> Poll<io::Result<Option<ReadData>>> {
            let mut group = ReadData::default();
            self.poll_raw_to(cx, &mut group, poll)
                .map_ok(|copied| (copied != 0).then_some(group))
        }
    }

    #[test]
    fn direct_raw_transport_failure_and_drop_revoke_both_data_permissions() {
        use crate::proto::{FlowMode, OpenRequest};
        use crate::state::{Phase, Role, SharedStreamState, StreamState};
        use std::sync::Arc;

        struct ResetReceiver;
        impl BatchReceiver for ResetReceiver {
            fn next_batch(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
                Box::pin(async { Err(io::ErrorKind::ConnectionReset.into()) })
            }
            fn poll_raw(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<RecvItem>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }

        for poll_error in [true, false] {
            let mut state =
                StreamState::for_http(Role::Client, crate::Mode::Direct, http::Version::HTTP_2);
            state
                .apply_outbound_batch(&[Event::Open(OpenRequest {
                    mode: FlowMode::Tcp,
                    target: outbound::Target {
                        host: "local".into(),
                        port: 80,
                    },

                    capabilities: 0,
                })])
                .unwrap();
            state.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
            state.proof_ready = true;
            assert!(state.end_aead().unwrap());
            let state = Arc::new(SharedStreamState::new(state));
            assert!(state.apply_outbound_raw_data().is_ok());
            let mut reader = DirectRawReader::new(ResetReceiver, state.clone());
            if poll_error {
                let mut cx = Context::from_waker(std::task::Waker::noop());
                assert!(
                    matches!(reader.poll_read(&mut cx, &mut ReadBuf::new(&mut [0; 1])), Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::ConnectionReset)
                );
                assert!(state.apply_outbound_raw_data().is_err());
                assert_eq!(state.inspect(|st| st.phase), Phase::Aborted);
            }
            drop(reader);
            assert!(state.apply_outbound_raw_data().is_err());
            assert!(state.apply_inbound_raw_data().is_err());
            assert_eq!(state.inspect(|st| st.phase), Phase::Aborted);
        }
    }

    fn ready_data(result: Poll<io::Result<Option<ReadData>>>) -> ReadData {
        match result {
            Poll::Ready(Ok(Some(data))) => data,
            other => panic!("expected ready raw data, got {other:?}"),
        }
    }

    fn read_part(data: &mut ReadData, size: usize) -> Vec<u8> {
        let mut output = vec![0; size];
        let mut buf = ReadBuf::new(&mut output);
        data.read_into(&mut buf);
        let filled = buf.filled().len();
        output.truncate(filled);
        output
    }

    #[test]
    fn raw_readbuf_retains_partial_chunks_and_defers_eof_or_reset() {
        for reset in [false, true] {
            let mut records = GrpcRecords {
                raw: true,
                chunk: Bytes::from_static(b"abc"),
                ..Default::default()
            };
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut first = [0; 6];
            let mut buf = ReadBuf::new(&mut first);
            buf.put_slice(b"!");
            let mut next = Some(Bytes::from_static(b"defgh"));
            let read = records.poll_raw_to(&mut cx, &mut buf, |_| {
                Poll::Ready(Ok(Some(
                    next.take()
                        .expect("polled beyond a full application buffer"),
                )))
            });
            assert!(matches!(read, Poll::Ready(Ok(5))));
            assert_eq!(buf.filled(), b"!abcde");
            assert_eq!(&records.chunk[..], b"fgh");

            let mut second = [0; 10];
            let mut buf = ReadBuf::new(&mut second);
            let read = records.poll_raw_to(&mut cx, &mut buf, |_| {
                if reset {
                    Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
                } else {
                    Poll::Ready(Ok(None))
                }
            });
            assert!(matches!(read, Poll::Ready(Ok(3))));
            assert_eq!(buf.filled(), b"fgh");
            let end = records.poll_raw_to(&mut cx, &mut buf, |_| unreachable!());
            if reset {
                assert!(
                    matches!(end, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset)
                );
            } else {
                assert!(matches!(end, Poll::Ready(Ok(0))));
            }
            assert_eq!(buf.filled(), b"fgh");
        }
    }

    #[test]
    fn direct_read_validates_before_polling_into_application_memory() {
        use crate::state::{Role, SharedStreamState, StreamState};

        struct UnswitchedReceiver;
        impl BatchReceiver for UnswitchedReceiver {
            fn next_batch(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
                unreachable!()
            }
            fn poll_raw(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<RecvItem>> {
                unreachable!("raw reader exposed a destination before Raw transition");
            }
        }
        let state = SharedStreamState::new(StreamState::new(Role::Client));
        let mut reader = DirectRawReader::new(UnswitchedReceiver, std::sync::Arc::new(state));
        let mut bytes = [0; 8];
        let mut buf = ReadBuf::new(&mut bytes);
        buf.put_slice(b"x");
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            reader.poll_read(&mut cx, &mut buf),
            Poll::Ready(Err(_))
        ));
        assert_eq!(buf.filled(), b"x");
    }

    #[test]
    fn protected_upload_counts_unknown_tlvs_in_pre_open_padding_budget_and_caps_fin() {
        use crate::crypto::Direction::ClientToServer;

        // 1. Unknown optional TLV exceeding 4096 B is rejected immediately by parse_tlvs.
        let mut oversized_open = proto::encode_batch(&[Event::Open(proto::OpenRequest {
            mode: proto::FlowMode::UdpFixed,
            target: outbound::Target {
                host: "1.1.1.1".into(),
                port: 53,
            },
            capabilities: 0,
        })])
        .unwrap();
        proto::put_tlv(&mut oversized_open, 0x20, &vec![0; proto::MAX_PADDING_LEN + 1]).unwrap();
        assert!(proto::decode_batch(&oversized_open).is_err());

        // 2. MSG_FIN allows small unknown optional TLVs (<= 64 encoded bytes) and rejects > 64 B.
        let mut ok_fin = vec![proto::MSG_FIN];
        proto::put_tlv(&mut ok_fin, 0x20, &[0; 62]).unwrap(); // 1 + 1 + 62 = 64 B
        assert_eq!(proto::decode_batch(&ok_fin).unwrap(), vec![Event::Fin]);

        let mut bad_fin = vec![proto::MSG_FIN];
        proto::put_tlv(&mut bad_fin, 0x20, &[0; 63]).unwrap(); // 1 + 1 + 63 = 65 B > 64 B
        assert!(proto::decode_batch(&bad_fin).is_err());

        // 33 zero-length unknown optional TLVs (33 * 2 = 66 B > 64 B) also rejected on FIN.
        let mut zero_tlvs_fin = vec![proto::MSG_FIN];
        for tag in 0x20..0x41 {
            proto::put_tlv(&mut zero_tlvs_fin, tag, &[]).unwrap();
        }
        assert!(proto::decode_batch(&zero_tlvs_fin).is_err());

        // 3. Unknown optional TLVs on OPEN count toward MAX_PRE_OPEN_PADDING (16,384 B) together with 0x7F PADDING.
        let key = [7; 32];
        let mut tx = RecordSealer::new(&key, ClientToServer).for_direct(true);
        let mut rx = Some(RecordOpener::new(&key, ClientToServer).for_direct(true));
        let mut records = GrpcRecords::default();
        let mut send_plain = |plain: Vec<u8>, opening: bool| -> io::Result<()> {
            let body = Bytes::from(tx.seal(&plain).unwrap());
            let RecvItem::Batch(events) = records.decode(body, &mut rx)? else {
                panic!("expected a batch");
            };
            records.upload.check(&events, opening)
        };

        let mut open = proto::encode_batch(&[Event::Open(proto::OpenRequest {
            mode: proto::FlowMode::UdpFixed,
            target: outbound::Target {
                host: "1.1.1.1".into(),
                port: 53,
            },
            capabilities: 0,
        })])
        .unwrap();
        // 3 unknown optional TLVs of 4000 B each -> 3 * (1 + 2 + 4000) = 12,009 B
        for tag in [0x20u8, 0x21, 0x22] {
            proto::put_tlv(&mut open, tag, &vec![0; 4000]).unwrap();
        }
        send_plain(open, true).unwrap();

        // Adding 4,096 B of 0x7F PADDING reaches 16,105 B <= 16,384 B -> succeeds.
        let ok_batch = [
            Event::Datagram(Bytes::from_static(b"ok")),
            Event::Padding(Bytes::from(vec![0; 4096])),
        ];
        send_plain(proto::encode_batch(&ok_batch).unwrap(), true).unwrap();

        // Adding 280 B of 0x7F PADDING exceeds 16,384 B (16,385 B) -> rejected!
        let over_batch = [
            Event::Datagram(Bytes::from_static(b"no")),
            Event::Padding(Bytes::from(vec![0; 280])),
        ];
        assert!(send_plain(proto::encode_batch(&over_batch).unwrap(), true).is_err());

        // 3b. Verify the exact 16,384 B boundary between known TLV_PADDING (0x7F, value_len only)
        //     and unknown optional TLV (0x20, full encoded length `1 + qvarint + value_len`).
        for (tag, expect_ok) in [(proto::EXT_PADDING, true), (0x20u8, false)] {
            let mut tx2 = RecordSealer::new(&key, ClientToServer).for_direct(true);
            let mut rx2 = Some(RecordOpener::new(&key, ClientToServer).for_direct(true));
            let mut records2 = GrpcRecords::default();
            let mut open2 = proto::encode_batch(&[Event::Open(proto::OpenRequest {
                mode: proto::FlowMode::UdpFixed,
                target: outbound::Target {
                    host: "1.1.1.1".into(),
                    port: 53,
                },
                capabilities: 0,
            })])
            .unwrap();
            proto::put_tlv(&mut open2, tag, &vec![0; 4096]).unwrap();
            let open_body = Bytes::from(tx2.seal(&open2).unwrap());
            let RecvItem::Batch(open_events) = records2.decode(open_body, &mut rx2).unwrap() else {
                panic!("expected a batch");
            };
            records2.upload.check(&open_events, true).unwrap();

            let pad_batch = proto::encode_batch(&[
                Event::Datagram(Bytes::from_static(b"p")),
                Event::Padding(Bytes::from(vec![0; 4096])),
            ])
            .unwrap();
            let mut last = Ok(());
            for _ in 0..3 {
                let body = Bytes::from(tx2.seal(&pad_batch).unwrap());
                let RecvItem::Batch(events) = records2.decode(body, &mut rx2).unwrap() else {
                    panic!("expected a batch");
                };
                last = records2.upload.check(&events, true);
            }
            assert_eq!(last.is_ok(), expect_ok, "tag={tag:#x}");
        }

        // 4. CONTROL with only unknown optional TLV (`05 06 00`) decodes cleanly post-open,
        //    but is rejected pre-open!
        let control_unknown = vec![proto::MSG_CONTROL, 0x06, 0x00];
        let decoded_ctrl = proto::decode_batch(&control_unknown).unwrap();
        assert_eq!(decoded_ctrl, vec![Event::Padding(Bytes::new())]);
        let mut post_open_budget = UploadBudget::default();
        assert!(post_open_budget.check(&decoded_ctrl, false).is_ok());
        let mut pre_open_budget = UploadBudget::default();
        assert!(pre_open_budget.check(&decoded_ctrl, true).is_err());
    }

    #[test]
    fn pre_open_padding_and_empty_datagrams_have_independent_limits() {
        let mut budget = UploadBudget::default();
        let packet = Event::Datagram(Bytes::new());
        let pad = Event::Padding(Bytes::from(vec![0; 4096]));
        for _ in 0..4 {
            budget.check(&[packet.clone(), pad.clone()], true).unwrap();
        }
        for _ in 4..16 {
            budget.check(std::slice::from_ref(&packet), true).unwrap();
        }
        assert!(budget.check(&[packet.clone()], true).is_err());
        let mut budget = UploadBudget::default();
        let mut events = vec![pad.clone(); 4];
        events.push(packet.clone());
        budget.check(&events, true).unwrap();
        assert!(
            budget
                .check(&[packet, Event::Padding(Bytes::from_static(&[0]))], true)
                .is_err()
        );
        let mut budget = UploadBudget::default();
        assert!(budget.check(std::slice::from_ref(&pad), true).is_err());
        assert!(budget.check(&vec![pad; 5], false).is_ok());
    }

    #[test]
    fn only_authenticated_empty_direct_upload_records_end_protection() {
        use crate::crypto::Direction::{ClientToServer, ServerToClient};
        let key = [4; 32];
        for (direct, dir, first, plain, corrupt, valid) in [
            (true, ClientToServer, false, &[][..], false, true),
            (true, ClientToServer, false, &[0xff], false, false),
            (
                true,
                ClientToServer,
                false,
                &[0xff, 0xaa, 0xbb],
                false,
                false,
            ),
            (true, ClientToServer, false, &[], true, false),
            (true, ClientToServer, true, &[], false, false),
            (false, ClientToServer, false, &[], false, false),
            (true, ServerToClient, false, &[], false, false),
        ] {
            let mut tx = RecordSealer::new(&key, dir);
            let mut opener = RecordOpener::new(&key, dir).for_direct(direct);
            if !first {
                opener.open(&tx.seal(&[3]).unwrap()).unwrap();
            }
            let mut rx = Some(opener);
            let mut wire = tx.seal(plain).unwrap();
            if corrupt {
                wire[1] ^= 1;
            }
            let item = decode_protected(BytesMut::from(wire.as_slice()), &mut rx, None);
            if valid {
                assert!(matches!(item, Ok(RecvItem::AeadEnd)));
                assert!(rx.is_none());
            } else {
                assert!(item.is_err());
            }
            assert!(decode_protected(BytesMut::from(wire.as_slice()), &mut rx, None).is_err());
        }
        let mut tx = Some(RecordSealer::new(&key, ClientToServer).for_direct(true));
        let mut rx = Some(RecordOpener::new(&key, ClientToServer).for_direct(true));
        let wire = encode_wire_body(&[Event::Fin], tx.as_mut()).unwrap();
        finish_protection(&mut tx, &[Event::Fin]);
        assert!(aead_end_record(&mut tx).is_err());
        assert!(
            matches!(decode_protected(BytesMut::from(wire.as_ref()), &mut rx, None), Ok(RecvItem::Batch(e)) if e == [Event::Fin])
        );
        assert!(rx.is_none());
    }

    #[test]
    fn decrypt_disjoint_grpc_records_in_place() {
        let key = [0x42; 32];
        let mut sealer = RecordSealer::new(&key, Direction::ClientToServer);
        let mut opener = RecordOpener::new(&key, Direction::ClientToServer);
        let first = [Event::Data(Bytes::from_static(b"first"))];
        let second = [Event::Data(Bytes::from_static(b"second"))];
        let frame = encode_wire_batch(&first, Some(&mut sealer)).unwrap();
        let split = frame.len();
        let mut buf = BytesMut::from(&frame[..]);
        buf.extend_from_slice(&encode_wire_batch(&second, Some(&mut sealer)).unwrap());
        let mut first_body = buf.split_to(split);
        first_body.advance(GRPC_HEADER_LEN);
        buf.advance(GRPC_HEADER_LEN);
        assert_eq!(
            decode_wire_batch_mut(first_body, &mut opener, None).unwrap(),
            first
        );
        assert_eq!(
            decode_wire_batch_mut(buf, &mut opener, None).unwrap(),
            second
        );
    }

    #[test]
    fn direct_tcp_boundary_preserves_coalesced_and_fragmented_payload() {
        let frame = encode_wire_batch(&[Event::open_ok(0)], None).unwrap();
        let tail = b"\x00\x00\x00\x00\x00not-a-grpc-record";
        for split in 0..=frame.len() {
            let mut records = GrpcRecords::default();
            records.chunk = frame.slice(..split);
            let first = records.next_body().unwrap();
            let mut following = BytesMut::from(&frame[split..]);
            following.extend_from_slice(tail);
            records.chunk = following.freeze();
            let body = first.or_else(|| records.next_body().unwrap()).unwrap();
            let RecvItem::Batch(events) = records.decode(body, &mut None).unwrap() else {
                panic!()
            };
            assert_eq!(events, [Event::open_ok(0)]);
            records.enter_raw(None).unwrap();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut data = ready_data(records.poll_raw(&mut cx, |_| Poll::Pending));
            assert_eq!(read_part(&mut data, tail.len() + 1), tail);
            assert!(records.poll_raw(&mut cx, |_| Poll::Pending).is_pending());
        }
    }

    #[test]
    fn raw_drain_retains_original_chunks_and_reads_across_their_boundaries() {
        let first = Bytes::from(b"tail".to_vec());
        let next = Bytes::from(b"-next".to_vec());
        let ptrs = [first.as_ptr(), next.as_ptr()];
        let mut records = GrpcRecords {
            raw: true,
            chunk: first,
            ..Default::default()
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut input = [Bytes::new(), next].into_iter();
        let result = records.poll_raw(&mut cx, |_| match input.next() {
            Some(data) => Poll::Ready(Ok(Some(data))),
            None => Poll::Pending,
        });
        let mut data = ready_data(result);
        let Chunks::Multiple { chunks, len } = &data.0 else {
            panic!("expected the two original raw chunks");
        };
        assert_eq!(*len, 9);
        assert!(chunks.iter().map(|b| b.as_ptr()).eq(ptrs));
        assert!(read_part(&mut data, 0).is_empty());
        assert_eq!(read_part(&mut data, 2), b"ta");
        assert_eq!(data.len(), 7);
        assert_eq!(read_part(&mut data, 4), b"il-n");
        assert_eq!(read_part(&mut data, 8), b"ext");
        assert!(data.is_empty());
        let single = Bytes::from(vec![7; 500]);
        let ptr = single.as_ptr();
        let mut input = Some(single);
        let result = records.poll_raw(&mut cx, |_| match input.take() {
            Some(data) => Poll::Ready(Ok(Some(data))),
            None => Poll::Pending,
        });
        assert!(
            matches!(ready_data(result).0, Chunks::Single(b) if b.as_ptr() == ptr && b.len() == 500)
        );
    }

    #[test]
    fn raw_drain_bounds_batches_and_delivers_data_before_terminal_status() {
        let mut records = GrpcRecords {
            raw: true,
            ..Default::default()
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut input = Some(Bytes::from(vec![8; proto::MAX_DATA_LEN + 1]));
        let result = records.poll_raw(&mut cx, |_| Poll::Ready(Ok(input.take())));
        assert!(matches!(result, Poll::Ready(Ok(Some(data))) if data.len() == proto::MAX_DATA_LEN));
        let mut last = ready_data(records.poll_raw(&mut cx, |_| {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }));
        assert_eq!(read_part(&mut last, 2), [8]);
        assert!(matches!(
            records.poll_raw(&mut cx, |_| unreachable!()),
            Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::ConnectionReset
        ));
        let mut input = Some(Bytes::from_static(b"last"));
        let mut last = ready_data(records.poll_raw(&mut cx, |_| Poll::Ready(Ok(input.take()))));
        assert_eq!(read_part(&mut last, 4), b"last");
        assert!(matches!(
            records.poll_raw(&mut cx, |_| unreachable!()),
            Poll::Ready(Ok(None))
        ));
    }

    #[test]
    fn raw_drain_bounds_ready_fragment_count() {
        let mut records = GrpcRecords {
            raw: true,
            ..Default::default()
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut input = (0..80).map(|i| Bytes::from(vec![i]));
        let mut next = || ready_data(records.poll_raw(&mut cx, |_| Poll::Ready(Ok(input.next()))));
        let mut first = next();
        let mut last = next();
        assert_eq!(read_part(&mut first, 128), (0..64).collect::<Vec<_>>());
        assert_eq!(read_part(&mut last, 128), (64..80).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn raw_h2_handoff_keeps_payload_before_checked_response_end() {
        use crate::proto::{FlowMode, OpenOk, OpenRequest};
        use crate::state::{Phase, Role, SharedStreamState, StreamState};
        use std::sync::Arc;

        for status in [Some("0"), Some("7"), None] {
            let (client_io, server_io) = tokio::io::duplex(4096);
            let server = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                let (_, mut respond) = conn.accept().await.unwrap().unwrap();
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                let events = [Event::OpenOk(OpenOk {
                    capabilities: 0,
                    ..Default::default()
                })];
                let mut wire = BytesMut::from(encode_wire_batch(&events, None).unwrap().as_ref());
                wire.extend_from_slice(b"coalesced tail");
                send.send_data(wire.freeze(), false).unwrap();
                send.send_data(Bytes::from(vec![0xa5; 4096]), status.is_none())
                    .unwrap();
                if let Some(status) = status {
                    let mut trailers = HeaderMap::new();
                    trailers.insert("grpc-status", HeaderValue::from_static(status));
                    send.send_trailers(trailers).unwrap();
                }
                while conn.accept().await.is_some() {}
            });
            let (mut client, conn) = h2::client::Builder::new()
                .initial_window_size(512)
                .handshake::<_, Bytes>(client_io)
                .await
                .unwrap();
            let driver = tokio::spawn(conn);
            let req = http::Request::get("https://localhost/").body(()).unwrap();
            let (res, mut upload) = client.send_request(req, false).unwrap();
            let mut receiver = H2Receiver::new(res.await.unwrap().into_body(), None, true);
            let mut state =
                StreamState::for_http(Role::Client, crate::Mode::Direct, http::Version::HTTP_2);
            state
                .apply_outbound_batch(&[Event::Open(OpenRequest {
                    mode: FlowMode::Tcp,
                    target: outbound::Target {
                        host: "local".into(),
                        port: 80,
                    },

                    capabilities: 0,
                })])
                .unwrap();
            let RecvItem::Batch(events) = receiver.next_batch().await.unwrap() else {
                panic!("missing initial control batch");
            };
            state.apply_inbound_batch(&events).unwrap();
            receiver.enter_raw().unwrap();
            let state = Arc::new(SharedStreamState::new(state));
            let mut direct = DirectRawReader::new(receiver, state.clone());
            let mut output = [0; 14];
            for slice in output.chunks_mut(3) {
                let mut buf = ReadBuf::new(slice);
                let count = poll_fn(|cx| direct.poll_read(cx, &mut buf)).await.unwrap();
                assert_eq!(count, buf.capacity());
            }
            assert_eq!(&output, b"coalesced tail");
            // More bytes than the stream window must reach the application
            // before the terminal trailer status can be observed.
            let mut body = [0; 4096];
            let mut buf = ReadBuf::new(&mut body);
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while buf.remaining() != 0 {
                    assert_ne!(
                        poll_fn(|cx| direct.poll_read(cx, &mut buf)).await.unwrap(),
                        0
                    );
                }
            })
            .await
            .expect("direct H2 read stopped returning stream credit");
            assert_eq!(body, [0xa5; 4096]);
            let mut dst = [0; 2];
            let mut buf = ReadBuf::new(&mut dst);
            let end = poll_fn(|cx| direct.poll_read(cx, &mut buf)).await;
            if status == Some("0") {
                assert_eq!(end.unwrap(), 0);
                assert!(state.inspect(|state| state.remote_fin));
                upload
                    .send_data(Bytes::from_static(b"still open"), true)
                    .unwrap();
            } else {
                assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                assert_eq!(state.inspect(|state| state.phase), Phase::Aborted);
            }
            driver.abort();
            server.abort();
        }
    }

    #[tokio::test]
    async fn h2_returns_credit_before_the_record_is_complete() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let payload = Bytes::from(vec![0x5a; proto::MAX_DATA_LEN]);
        let wire = proto::encode_grpc_batch_direct(&[Event::Data(payload.clone())]).unwrap();
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(wire, false).unwrap();
            send.send_trailers(grpc_ok_trailers()).unwrap();
            while conn.accept().await.is_some() {}
        });
        let (mut client, conn) = h2::client::Builder::new()
            .initial_window_size(1024)
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let driver = tokio::spawn(conn);
        let req = http::Request::get("https://localhost/").body(()).unwrap();
        let (response, _) = client.send_request(req, true).unwrap();
        let mut recv = H2Receiver::new(response.await.unwrap().into_body(), None, true);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let RecvItem::Batch(events) = recv.next_batch().await.unwrap() else {
                panic!("did not receive DATA");
            };
            assert_eq!(events, [Event::Data(payload)]);
            assert!(matches!(
                recv.next_batch().await.unwrap(),
                RecvItem::Eof { trailers_ok: true }
            ));
        })
        .await
        .unwrap();
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn small_send_capacity_keeps_data_together_and_waits_for_the_peer() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (blocked_tx, blocked_rx) = tokio::sync::oneshot::channel();
        let server = async {
            let mut conn = h2::server::Builder::new()
                .max_send_buffer_size(64)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (_, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            send_h2_bytes(&mut send, Bytes::from(vec![1; 1024]), false)
                .await
                .unwrap();
            let next = send_h2_bytes(&mut send, Bytes::from(vec![2; 1024]), true);
            tokio::pin!(next);
            assert!(futures_util::poll!(&mut next).is_pending());
            blocked_tx.send(()).unwrap();
            next.await.unwrap();
            driver.await.unwrap();
        };
        let client = async {
            let (mut client, conn) = h2::client::Builder::new()
                .initial_window_size(1024)
                .handshake::<_, Bytes>(client_io)
                .await
                .unwrap();
            let driver = tokio::spawn(conn);
            let req = http::Request::get("https://localhost/").body(()).unwrap();
            let (response, _) = client.send_request(req, true).unwrap();
            let mut recv = response.await.unwrap().into_body();
            blocked_rx.await.unwrap();
            let first = recv.data().await.unwrap().unwrap();
            assert_eq!(first.as_ref(), &[1; 1024]);
            recv.flow_control().release_capacity(first.len()).unwrap();
            assert_eq!(recv.data().await.unwrap().unwrap().as_ref(), &[2; 1024]);
            assert!(recv.data().await.is_none());
            driver.abort();
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }

    #[test]
    fn grpc_records_preserve_payloads_across_chunk_boundaries() {
        let first = proto::encode_grpc_frame(b"first").unwrap();
        let second = proto::encode_grpc_frame(b"second").unwrap();
        let wire = Bytes::from([first, second].concat());
        for split in 0..=wire.len() {
            let mut records = GrpcRecords::default();
            let mut bodies = Vec::new();
            for chunk in [wire.slice(..split), wire.slice(split..)] {
                records.chunk = chunk;
                while let Some(body) = records.next_body().unwrap() {
                    bodies.push(body);
                }
            }
            records.finish().unwrap();
            assert_eq!(bodies, [b"first".as_slice(), b"second".as_slice()]);
            if split == 0 {
                assert_eq!(bodies[0].as_ptr(), wire[GRPC_HEADER_LEN..].as_ptr());
            }
        }

        for end in 1..wire.len() {
            let mut records = GrpcRecords {
                chunk: wire.slice(..end),
                ..Default::default()
            };
            while records.next_body().unwrap().is_some() {}
            assert_eq!(
                records.finish().is_ok(),
                end == GRPC_HEADER_LEN + b"first".len()
            );
        }
    }

    #[test]
    fn encode_and_decode_isolated_open_ok_with_coalesced_initial_data() {
        use crate::crypto::{self, InnerCipher, RecordOpener, RecordSealer};

        let user = [0x11; crypto::KEY_LEN];
        let nonce = [0x22; crypto::NONCE_LEN];
        let salt = [0x33; crypto::NONCE_LEN];
        let ctx = [0x44; crypto::KEY_LEN];
        let timestamp_s = 1_700_000_000;
        let banner = Bytes::from_static(b"hello banner");
        let ok_batch = vec![Event::open_ok(0), Event::Timing(Box::default())];

        // Direct responses rely on the authenticated outer transport.
        let wire = encode_grpc_open_ok(&ok_batch, Some(&banner), true, &mut None).unwrap();
        let len = proto::decode_grpc_header(wire[..GRPC_HEADER_LEN].try_into().unwrap()).unwrap();
        assert_eq!(
            decode_wire_batch(wire.slice(GRPC_HEADER_LEN..GRPC_HEADER_LEN + len), None).unwrap(),
            ok_batch
        );
        assert_eq!(&wire[GRPC_HEADER_LEN + len..], banner.as_ref());

        // 2. CDN TCP (raw = false): one buffer with two protected gRPC messages
        // (OPEN_OK at seq=0 and 0x10 DATA at seq=1).
        let cdn_secret = crypto::s2c_key_hash(
            &user,
            &nonce,
            &salt,
            &ctx,
            crypto::cdn_record_binding(InnerCipher::Chacha20),
            timestamp_s,
        );
        let mut sealer = Some(RecordSealer::new_s2c_with_salt(&cdn_secret, salt));
        let wire = encode_grpc_open_ok(&ok_batch, Some(&banner), false, &mut sealer).unwrap();
        let mut records = GrpcRecords {
            chunk: wire,
            ..Default::default()
        };
        let mut opener = Some(RecordOpener::new_deferred_s2c_with_hash(
            user,
            nonce,
            ctx,
            timestamp_s,
            InnerCipher::Chacha20,
        ));
        let first_body = records.next_body().unwrap().unwrap();
        let RecvItem::Batch(first_cdn) = records.decode(first_body, &mut opener).unwrap() else {
            panic!("expected CDN OPEN_OK batch");
        };
        assert_eq!(first_cdn, ok_batch);
        assert!(opener.is_some());
        let second_body = records.next_body().unwrap().unwrap();
        // A protected 0x10 DATA record has a 1-byte kind, payload and a 16-byte tag.
        assert_eq!(second_body.len(), 1 + banner.len() + TAG_LEN);
        let RecvItem::Batch(second_cdn) = records.decode(second_body, &mut opener).unwrap() else {
            panic!("expected CDN DATA batch");
        };
        assert_eq!(second_cdn, vec![Event::Data(banner.clone())]);
        records.finish().unwrap();

        // 3. First S2C record rejects non-RESULT/ABORT records or malformed RESULT flags and invalidates the opener.
        for bad_plain in [
            vec![proto::MSG_DATA, b'x'],
            vec![proto::MSG_FIN],
            vec![proto::MSG_CONTROL, proto::EXT_TIMING, 1, 0],
            vec![proto::MSG_OPEN_RESPONSE, 0, 0, 0x80], // reserved critical response_flag bit
        ] {
            let mut sealer = RecordSealer::new_s2c_with_salt(&cdn_secret, salt);
            let (ciphertext, first_salt) = sealer.seal_with_salt(&bad_plain).unwrap();
            let mut body = first_salt.unwrap().to_vec();
            body.extend_from_slice(&ciphertext);
            let mut opener = Some(RecordOpener::new_deferred_s2c_with_hash(
                user,
                nonce,
                ctx,
                timestamp_s,
                InnerCipher::Chacha20,
            ));
            assert!(
                decode_protected(BytesMut::from(body.as_slice()), &mut opener, None).is_err(),
                "must reject invalid first S2C record: {bad_plain:?}"
            );
            assert!(opener.is_some());
            // Opener is invalidated even for a subsequent record.
            let next = encode_wire_body(&[Event::Fin], Some(&mut sealer)).unwrap();
            assert!(decode_protected(BytesMut::from(next.as_ref()), &mut opener, None).is_err());
        }
    }
}
