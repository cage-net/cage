//! Cage Cable v1 flat binary wire codec:
//! 5-byte gRPC message headers, inner AEAD records, binary control messages, and data messages.
//!
//! Protected record plaintext (excluding the 0-byte `AEAD_END`) and unencrypted regular framed messages (Direct WSS,
//! Direct H2/H3 initial open responses, and reliable UDP channels) share the exact same 1-byte `MSG_*` message syntax.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use cage_proto::target::TargetBlock;
use outbound::Target;
use std::io;

/// 5-byte gRPC Length-Prefixed Message header: `compressed(1B=0x00) | len(4B BE)`.
pub const GRPC_HEADER_LEN: usize = 5;
/// Hard upper bound for a single outer gRPC / WSS message body (136 KiB).
pub const MAX_OUTER_MSG_LEN: usize = 136 * 1024;
/// Hard upper bound for a single encoded plaintext message (132 KiB).
pub const MAX_PLAIN_MSG_LEN: usize = 132 * 1024;
/// Maximum number of datagrams carried in a single batched UDP message (`2..=16`).
pub const MAX_EVENTS_PER_BATCH: usize = 16;
/// Maximum payload size of a single `DATA` chunk (128 KiB).
pub const MAX_DATA_LEN: usize = 128 * 1024;
/// Maximum payload size of a single `DATAGRAM` (65,507 B).
pub use cage_proto::flow::MAX_DATAGRAM_LEN;
/// Maximum payload size of a single `TLV_TIMING` extension (`1 + 6 * 8 = 49` B).
pub const MAX_TIMING_LEN: usize = 49;
/// Maximum padding length per message (4,096 B).
pub const MAX_PADDING_LEN: usize = 4096;
/// Maximum total encoded unknown optional TLV bytes allowed on `MSG_FIN` (64 B).
pub const MAX_FIN_UNKNOWN_TLV_BYTES: usize = 64;

// --- Flat binary message type bytes (MsgType: 0x0* session control, 0x1* application payload) ---

/// `OpenRequest` (`OPEN`): `0x01 || mode(1B) || open_flags(2B BE) || [TargetBlock] || TLVs`
pub const MSG_OPEN: u8 = 0x01;
/// `OpenResponse`: `0x02 || status(1B) || response_flags(2B BE) || TLVs`
pub const MSG_OPEN_RESPONSE: u8 = 0x02;
pub const MSG_RESULT: u8 = MSG_OPEN_RESPONSE;
/// `FIN`: `0x03 || TLVs` (only downlink may carry `TLV_TIMING`; `TLV_PADDING` is strictly forbidden)
pub const MSG_FIN: u8 = 0x03;
/// `ABORT`: `0x04 || code(1B, 1..=0xFF) || TLVs` (shares code `0x04` with Wire `ABORT`)
pub const MSG_ABORT: u8 = 0x04;
/// `CONTROL` (standalone post-open timing or padding): `0x05 || TLVs+`
pub const MSG_CONTROL: u8 = 0x05;

/// `DATA`: `0x10 || payload(1..=131,072)`
pub const MSG_DATA: u8 = 0x10;
/// `PADDED_DATA`: `0x11 || pad_len(2B BE) || payload(1..=131,072) || padding(pad_len)`
pub const MSG_PADDED_DATA: u8 = 0x11;
/// `DATAGRAM` (single fixed-target packet): `0x12 || payload(0..=65,507)`
pub const MSG_DATAGRAM: u8 = 0x12;
/// `PADDED_DATAGRAM`: `0x13 || pad_len(2B BE) || payload(0..=65,507) || padding(pad_len)`
pub const MSG_PADDED_DATAGRAM: u8 = 0x13;
/// `MULTI_DATAGRAM` (single multi-target packet): `0x14 || TargetBlock || payload(0..=65,507)`
pub const MSG_MULTI_DATAGRAM: u8 = 0x14;
/// `PADDED_MULTI_DATAGRAM`: `0x15 || pad_len(2B BE) || TargetBlock || payload || padding`
pub const MSG_PADDED_MULTI_DATAGRAM: u8 = 0x15;
/// `DATAGRAM_BATCH` (fixed-target batch of `2..=16` packets): `0x16 || (len(2B BE) || payload)+`
pub const MSG_DATAGRAM_BATCH: u8 = 0x16;
/// `MULTI_DATAGRAM_BATCH` (2 to 16 packets): `0x17 || (len(2B BE) || TargetBlock || payload)+`
pub const MSG_MULTI_DATAGRAM_BATCH: u8 = 0x17;

// --- Protocol-family shared `FlowMode`, 16-bit flags, and `qvarint` TLVs ---

pub use cage_proto::flow::{
    FlowMode, OPEN_H3_DATAGRAM, OPEN_H3_DATAGRAM as CAP_H3_DATAGRAM,
    OPEN_OPTIONAL_MASK as OPTIONAL_CAPABILITIES, OPEN_REQUIRED_MASK as REQUIRED_CAPABILITIES,
    RESP_ADVISORY_HINT_MASK, RESP_CRITICAL_RESERVED_MASK, RESP_DRAINING,
    RESP_DRAINING as SERVER_DRAINING, RESP_H3_DATAGRAM_ACK, RESP_NO_TARGET_ATTEMPT,
    RESP_NO_TARGET_ATTEMPT as RESULT_NO_TARGET_ATTEMPT, RESP_RESOLVED_FAMILY_MASK, ResolvedFamily,
    validate_response_flags,
};
pub use cage_proto::tlv::{
    TLV_CRITICAL_BIT as EXT_CRITICAL_BIT, TLV_LOAD_HINT as EXT_LOAD_HINT,
    TLV_PADDING as EXT_PADDING, TLV_TIMING as EXT_TIMING, TlvScanner, is_critical_tlv, put_tlv,
};
pub const KNOWN_CAPABILITIES: u16 = OPEN_H3_DATAGRAM;

pub use cage_proto::status::StatusCode;
pub use cage_proto::target::MAX_TARGET_BLOCK_LEN;
pub const MAX_MULTI_DATAGRAM_LEN: usize = MAX_DATAGRAM_LEN + MAX_TARGET_BLOCK_LEN;

/// RFC 9297 HTTP/3 Datagram error code.
pub const H3_DATAGRAM_ERROR: u32 = 0x33;

const QUARTER_STREAM_ID_MAX: u64 = (1 << 60) - 1;

/// Flow-mode policy checked before admitting the server's initial `OPEN`.
#[derive(Debug, Clone, Copy)]
pub struct OpenPolicy {
    pub allow_udp_multi_target: bool,
}

impl OpenPolicy {
    pub const fn new(allow_udp_multi_target: bool) -> Self {
        Self {
            allow_udp_multi_target,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRequest {
    pub mode: FlowMode,
    pub target: Target,
    /// 16-bit `open_flags` (low 8 bits optional, high 8 bits required).
    pub capabilities: u16,
}

impl OpenRequest {
    pub(crate) fn validate_mode_and_flags(&self) -> io::Result<()> {
        if self.mode == FlowMode::TcpChunked {
            return Err(unsupported("Cable does not use TcpChunked mode"));
        }
        if self.capabilities & REQUIRED_CAPABILITIES & !KNOWN_CAPABILITIES != 0 {
            return Err(unsupported("unsupported required Cable capability"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenOk {
    pub capabilities: u16,
    pub load_hint: Option<u8>,
    pub server_flags: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Data(Bytes),
    Open(OpenRequest),
    OpenOk(OpenOk),
    OpenError {
        code: StatusCode,
        no_target_attempt: bool,
        load_hint: Option<u8>,
        /// Address-family and draining hints. The no-target-attempt guarantee is represented separately by `no_target_attempt`.
        server_flags: u16,
    },
    Fin,
    Abort {
        code: StatusCode,
    },
    Datagram(Bytes),
    /// Canonical TargetBlock followed by the datagram payload.
    MultiDatagram(Bytes),
    Timing(Box<crate::timing::TimingSummary>),
    Padding(Bytes),
}

impl Event {
    pub fn open_ok(capabilities: u16) -> Self {
        Self::OpenOk(OpenOk {
            capabilities,
            ..OpenOk::default()
        })
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn unsupported(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, msg)
}

/// Encode an RFC 9297 HTTP/3 Datagram: `quic_varint(quarter_stream_id) || udp_payload`.
pub fn encode_h3_datagram(quarter_stream_id: u64, payload: &[u8]) -> io::Result<Bytes> {
    if quarter_stream_id > QUARTER_STREAM_ID_MAX {
        return Err(invalid("quarter_stream_id exceeds HTTP/3 Datagram limit"));
    }
    if payload.len() > MAX_MULTI_DATAGRAM_LEN {
        return Err(invalid("H3 DATAGRAM payload exceeds limit"));
    }
    let mut out = BytesMut::with_capacity(8 + payload.len());
    if quarter_stream_id < (1 << 6) {
        out.put_u8(quarter_stream_id as u8);
    } else if quarter_stream_id < (1 << 14) {
        out.put_u16((quarter_stream_id as u16) | 0x4000);
    } else if quarter_stream_id < (1 << 30) {
        out.put_u32((quarter_stream_id as u32) | 0x8000_0000);
    } else {
        out.put_u64(quarter_stream_id | 0xc000_0000_0000_0000);
    }
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

/// Zero-copy decode an RFC 9297 HTTP/3 Datagram, returning `(quarter_stream_id, udp_payload)`.
pub fn decode_h3_datagram(frame: Bytes) -> io::Result<(u64, Bytes)> {
    if frame.is_empty() {
        return Err(invalid("H3 DATAGRAM is empty"));
    }
    let first = frame[0];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if frame.len() < len {
        return Err(invalid("H3 DATAGRAM quarter_stream_id truncated"));
    }
    let qsid = match len {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first & 0x3f, frame[1]])),
        4 => u64::from(u32::from_be_bytes([
            first & 0x3f,
            frame[1],
            frame[2],
            frame[3],
        ])),
        8 => u64::from_be_bytes([
            first & 0x3f,
            frame[1],
            frame[2],
            frame[3],
            frame[4],
            frame[5],
            frame[6],
            frame[7],
        ]),
        _ => unreachable!(),
    };
    if qsid > QUARTER_STREAM_ID_MAX {
        return Err(invalid("quarter_stream_id exceeds HTTP/3 Datagram limit"));
    }
    Ok((qsid, frame.slice(len..)))
}

// --- 5-byte gRPC framing ---

/// Validate and decode a 5-byte gRPC frame header (rejects compression flags and oversized lengths).
pub fn decode_grpc_header(hdr: &[u8; GRPC_HEADER_LEN]) -> io::Result<usize> {
    if hdr[0] != 0x00 {
        return Err(invalid("Cage Cable forbids non-zero gRPC compression flags"));
    }
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len == 0 || len > MAX_OUTER_MSG_LEN {
        return Err(invalid("gRPC message body length is invalid or exceeds 136 KiB limit"));
    }
    Ok(len)
}

/// Encode a 5-byte gRPC frame header followed by the message body.
pub fn encode_grpc_frame(body: &[u8]) -> io::Result<Vec<u8>> {
    if body.is_empty() || body.len() > MAX_OUTER_MSG_LEN {
        return Err(invalid("gRPC message body length out of range"));
    }
    let mut out = Vec::with_capacity(GRPC_HEADER_LEN + body.len());
    out.push(0x00);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

// --- Multi-target UDP TargetBlock packing and unpacking ---

pub fn pack_multi_datagram(target: &Target, payload: &[u8]) -> io::Result<Bytes> {
    pack_packet(TargetBlock::from_input(&target.host, target.port)?, payload)
}

pub(crate) fn pack_multi_reply(source: &Target, payload: &[u8]) -> io::Result<Bytes> {
    let block = TargetBlock::from_input(&source.host, source.port)?.require_ip()?;
    pack_packet(block, payload)
}

fn pack_packet(block: TargetBlock<'_>, payload: &[u8]) -> io::Result<Bytes> {
    if payload.len() > MAX_DATAGRAM_LEN {
        return Err(invalid("invalid datagram length"));
    }
    let mut out = BytesMut::with_capacity(block.encoded_len() + payload.len());
    block.encode(&mut out);
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

fn multi_target(packet: &[u8]) -> io::Result<TargetBlock<'_>> {
    let (block, payload) = TargetBlock::decode_prefix(packet)?;
    if payload.len() > MAX_DATAGRAM_LEN {
        return Err(invalid("invalid datagram length"));
    }
    Ok(block)
}

pub(crate) fn validate_packet(input: &[u8], multi: bool, reply: bool) -> io::Result<()> {
    if multi {
        let target = multi_target(input)?;
        if reply {
            target.require_ip()?;
        }
    } else if input.len() > MAX_DATAGRAM_LEN {
        return Err(invalid("invalid datagram length"));
    }
    Ok(())
}

pub fn unpack_multi_datagram(input: Bytes) -> io::Result<(Target, Bytes)> {
    Ok(split_packet(&input, multi_target(&input)?))
}

pub(crate) fn unpack_multi_reply(input: Bytes) -> io::Result<(Target, Bytes)> {
    Ok(split_packet(&input, multi_target(&input)?.require_ip()?))
}

fn split_packet(input: &Bytes, block: TargetBlock<'_>) -> (Target, Bytes) {
    let header = block.encoded_len();
    let (host, port) = block.into_parts();
    (Target { host, port }, input.slice(header..))
}

pub fn datagram_event(multi: bool, packet: Bytes) -> Event {
    if multi {
        Event::MultiDatagram(packet)
    } else {
        Event::Datagram(packet)
    }
}

// --- TLV extension parsing (reuses `cage_proto::tlv`) ---

#[derive(Default)]
struct ParsedTlvs {
    load_hint: Option<u8>,
    timing: Option<Box<crate::timing::TimingSummary>>,
    padding: Option<Bytes>,
    skipped_optional_bytes: usize,
    saw_any: bool,
    unknown_critical: bool,
}

fn parse_tlvs(
    input: Bytes,
    allow_load_hint: bool,
    allow_timing: bool,
    allow_padding: bool,
) -> io::Result<ParsedTlvs> {
    let mut out = ParsedTlvs::default();
    let mut scan = TlvScanner::new(&input);
    while let Some((ext_type, value)) = scan.next_tlv()? {
        out.saw_any = true;
        let ext_len = value.len();
        match ext_type {
            EXT_LOAD_HINT => {
                if !allow_load_hint || ext_len != 1 {
                    return Err(invalid("invalid TLV_LOAD_HINT"));
                }
                out.load_hint = Some(value[0]);
            }
            EXT_TIMING => {
                if !allow_timing || ext_len > MAX_TIMING_LEN {
                    return Err(invalid("invalid TLV_TIMING"));
                }
                out.timing = Some(Box::new(crate::timing::TimingSummary::decode(value)?));
            }
            EXT_PADDING => {
                if !allow_padding || ext_len > MAX_PADDING_LEN {
                    return Err(invalid("invalid TLV_PADDING"));
                }
                out.padding = Some(input.slice_ref(value));
            }
            t if is_critical_tlv(t) => {
                out.unknown_critical = true;
            }
            _ => {
                if ext_len > MAX_PADDING_LEN {
                    return Err(invalid("unknown optional TLV exceeds 4096-byte limit"));
                }
                let qlen = if ext_len <= 63 { 1 } else { 2 };
                out.skipped_optional_bytes =
                    out.skipped_optional_bytes.saturating_add(1 + qlen + ext_len);
                if !allow_padding && out.skipped_optional_bytes > MAX_FIN_UNKNOWN_TLV_BYTES {
                    return Err(invalid("FIN unknown optional TLVs exceed 64-byte limit"));
                }
            }
        }
    }
    Ok(out)
}

// --- In-place zero-copy DATA framing with reserved headroom ---

// Space for the largest RFC6455 header (14B), gRPC header (5B), first S2C nonce (16B),
// and PADDED_DATA header (`0x11 || u16_be(pad_len)`, 3B).
const DATA_HEADROOM: usize = 14 + GRPC_HEADER_LEN + crate::crypto::NONCE_LEN + 3;

/// An owned TCP DATA payload with space for its final wire headers and tag.
/// This is intentionally unsealed: only the ordered carrier writer may use
/// the direction's RecordSealer and consume a nonce/sequence number.
pub struct PreparedData {
    buf: BytesMut,
}

impl PreparedData {
    pub fn new(payload: &[u8]) -> io::Result<Self> {
        if payload.is_empty() || payload.len() > MAX_DATA_LEN {
            return Err(invalid("invalid DATA length"));
        }
        let mut buf =
            BytesMut::with_capacity(DATA_HEADROOM + payload.len() + crate::crypto::TAG_LEN);
        buf.resize(DATA_HEADROOM, 0);
        buf.extend_from_slice(payload);
        Ok(Self { buf })
    }

    pub fn len(&self) -> usize {
        self.buf.len() - DATA_HEADROOM
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn into_payload(mut self) -> Bytes {
        self.buf.advance(DATA_HEADROOM);
        self.buf.freeze()
    }

    pub(crate) fn encode(
        mut self,
        sealer: Option<&mut crate::crypto::RecordSealer>,
        grpc: bool,
        padding: Option<&[u8]>,
    ) -> io::Result<PreparedWire> {
        let mut start = DATA_HEADROOM;
        if let Some(padding) = padding {
            if padding.len() > MAX_PADDING_LEN {
                return Err(invalid("PADDING length exceeds limit"));
            }
            if 3 + self.len() + padding.len() > MAX_PLAIN_MSG_LEN {
                return Err(invalid("plaintext message exceeds 132 KiB limit"));
            }
            start -= 3;
            self.buf[start] = MSG_PADDED_DATA;
            self.buf[start + 1..start + 3].copy_from_slice(&(padding.len() as u16).to_be_bytes());
            self.buf.reserve(padding.len() + crate::crypto::TAG_LEN);
            self.buf.extend_from_slice(padding);
        } else {
            start -= 1;
            self.buf[start] = MSG_DATA;
        }

        if let Some(sealer) = sealer {
            let salt = sealer.first_salt();
            let tag_at = self.buf.len();
            let body_len = tag_at - start
                + salt.map_or(0, |_| crate::crypto::NONCE_LEN)
                + crate::crypto::TAG_LEN;
            if body_len > MAX_OUTER_MSG_LEN {
                return Err(invalid("record exceeds outer limit"));
            }
            let (tag, actual_salt) =
                sealer.seal_in_place_with_salt(&mut self.buf[start..tag_at])?;
            debug_assert_eq!(salt, actual_salt);
            self.buf.extend_from_slice(&tag);
            if let Some(salt) = salt {
                start -= crate::crypto::NONCE_LEN;
                self.buf[start..start + crate::crypto::NONCE_LEN].copy_from_slice(&salt);
            }
        }

        if grpc {
            let body_len = self.buf.len() - start;
            start -= GRPC_HEADER_LEN;
            self.buf[start] = 0;
            self.buf[start + 1..start + GRPC_HEADER_LEN]
                .copy_from_slice(&(body_len as u32).to_be_bytes());
        }
        Ok(PreparedWire {
            buf: self.buf,
            start,
        })
    }
}

/// Encoded body in the original application-owned allocation. WSS can also
/// fill the preceding WebSocket header and mask the body in place.
pub(crate) struct PreparedWire {
    pub(crate) buf: BytesMut,
    pub(crate) start: usize,
}

impl PreparedWire {
    pub(crate) fn into_bytes(mut self) -> Bytes {
        self.buf.advance(self.start);
        self.buf.freeze()
    }
}

// --- Flat binary message encoding and encrypted wrapping ---

fn validate_open_ok(ok: OpenOk) -> io::Result<u16> {
    if ok.capabilities & !KNOWN_CAPABILITIES != 0 {
        return Err(invalid("invalid OPEN_OK capabilities"));
    }
    let (mut flags, _) = validate_response_flags(0, ok.server_flags, 0)?;
    if ok.capabilities & OPEN_H3_DATAGRAM != 0 {
        flags |= RESP_H3_DATAGRAM_ACK;
    }
    Ok(flags)
}

pub(crate) fn encode_open_body(open: &OpenRequest, padding: Option<&[u8]>) -> io::Result<Vec<u8>> {
    open.validate_mode_and_flags()?;
    if open.mode.is_multi_udp() {
        if open.target.port != 0 || !open.target.host.is_empty() {
            return Err(invalid("invalid multi-target OPEN"));
        }
    } else if open.target.port == 0 || open.target.host.is_empty() {
        return Err(invalid("invalid fixed-target OPEN"));
    }
    if let Some(pad) = padding
        && pad.len() > MAX_PADDING_LEN
    {
        return Err(invalid("PADDING length exceeds limit"));
    }
    let mut out = Vec::with_capacity(32 + padding.map_or(0, <[u8]>::len));
    out.push(MSG_OPEN);
    out.push(open.mode as u8);
    out.extend_from_slice(&(open.capabilities & KNOWN_CAPABILITIES).to_be_bytes());
    if !open.mode.is_multi_udp() {
        let block = TargetBlock::from_input(&open.target.host, open.target.port)?;
        block.encode(&mut out);
    }
    if let Some(pad) = padding {
        put_tlv(&mut out, EXT_PADDING, pad)?;
    }
    if out.len() > MAX_PLAIN_MSG_LEN {
        return Err(invalid("plaintext message exceeds 132 KiB limit"));
    }
    Ok(out)
}

/// Encode a semantic event combination directly into `out` as a single flat binary message.
/// Each message permits only one primary operation; UDP batching is restricted to datagrams of the same mode.
fn append_plain_message(out: &mut Vec<u8>, events: &[Event]) -> io::Result<()> {
    let start = out.len();
    match events {
        [Event::Data(bytes)] => {
            if bytes.is_empty() || bytes.len() > MAX_DATA_LEN {
                return Err(invalid("invalid DATA length"));
            }
            out.reserve(1 + bytes.len());
            out.push(MSG_DATA);
            out.extend_from_slice(bytes);
        }
        [Event::Data(bytes), Event::Padding(pad)] => {
            if bytes.is_empty() || bytes.len() > MAX_DATA_LEN {
                return Err(invalid("invalid DATA length"));
            }
            if pad.len() > MAX_PADDING_LEN {
                return Err(invalid("PADDING length exceeds limit"));
            }
            out.reserve(3 + bytes.len() + pad.len());
            out.push(MSG_PADDED_DATA);
            out.extend_from_slice(&(pad.len() as u16).to_be_bytes());
            out.extend_from_slice(bytes);
            out.extend_from_slice(pad);
        }
        [Event::Datagram(bytes)] => {
            if bytes.len() > MAX_DATAGRAM_LEN {
                return Err(invalid("DATAGRAM length exceeds limit"));
            }
            out.reserve(1 + bytes.len());
            out.push(MSG_DATAGRAM);
            out.extend_from_slice(bytes);
        }
        [Event::Datagram(bytes), Event::Padding(pad)] => {
            if bytes.len() > MAX_DATAGRAM_LEN {
                return Err(invalid("DATAGRAM length exceeds limit"));
            }
            if pad.len() > MAX_PADDING_LEN {
                return Err(invalid("PADDING length exceeds limit"));
            }
            out.reserve(3 + bytes.len() + pad.len());
            out.push(MSG_PADDED_DATAGRAM);
            out.extend_from_slice(&(pad.len() as u16).to_be_bytes());
            out.extend_from_slice(bytes);
            out.extend_from_slice(pad);
        }
        [Event::MultiDatagram(packet)] => {
            multi_target(packet)?;
            out.reserve(1 + packet.len());
            out.push(MSG_MULTI_DATAGRAM);
            out.extend_from_slice(packet);
        }
        [Event::MultiDatagram(packet), Event::Padding(pad)] => {
            multi_target(packet)?;
            if pad.len() > MAX_PADDING_LEN {
                return Err(invalid("PADDING length exceeds limit"));
            }
            out.reserve(3 + packet.len() + pad.len());
            out.push(MSG_PADDED_MULTI_DATAGRAM);
            out.extend_from_slice(&(pad.len() as u16).to_be_bytes());
            out.extend_from_slice(packet);
            out.extend_from_slice(pad);
        }
        [Event::Open(open)] => {
            out.extend_from_slice(&encode_open_body(open, None)?);
        }
        [Event::Open(open), Event::Padding(pad)] => {
            out.extend_from_slice(&encode_open_body(open, Some(pad))?);
        }
        [Event::OpenOk(ok), rest @ ..] => {
            let flags = validate_open_ok(*ok)?;
            let mut timing = None;
            let mut padding = None;
            for ev in rest {
                match ev {
                    Event::Timing(t) if timing.is_none() => timing = Some(t.as_ref()),
                    Event::Padding(p) if padding.is_none() => padding = Some(p.as_ref()),
                    _ => return Err(invalid("invalid trailing event combination for OPEN_RESPONSE(OPEN_OK)")),
                }
            }
            out.push(MSG_OPEN_RESPONSE);
            out.push(0x00);
            out.extend_from_slice(&flags.to_be_bytes());
            if let Some(hint) = ok.load_hint {
                put_tlv(out, EXT_LOAD_HINT, &[hint])?;
            }
            if let Some(t) = timing {
                let bytes = t.encode();
                if bytes.len() > MAX_TIMING_LEN {
                    return Err(invalid("invalid TIMING length"));
                }
                put_tlv(out, EXT_TIMING, &bytes)?;
            }
            if let Some(pad) = padding {
                if pad.len() > MAX_PADDING_LEN {
                    return Err(invalid("PADDING length exceeds limit"));
                }
                put_tlv(out, EXT_PADDING, pad)?;
            }
        }
        [Event::Fin] => {
            out.push(MSG_FIN);
        }
        [Event::Timing(t), Event::Fin] => {
            let bytes = t.encode();
            if bytes.len() > MAX_TIMING_LEN {
                return Err(invalid("invalid TIMING length"));
            }
            out.push(MSG_FIN);
            put_tlv(out, EXT_TIMING, &bytes)?;
        }
        _ if events.len() >= 2
            && events.len() <= MAX_EVENTS_PER_BATCH
            && events.iter().all(|e| matches!(e, Event::Datagram(_))) =>
        {
            out.push(MSG_DATAGRAM_BATCH);
            for ev in events {
                let Event::Datagram(bytes) = ev else {
                    unreachable!()
                };
                if bytes.len() > MAX_DATAGRAM_LEN {
                    return Err(invalid("DATAGRAM length exceeds limit"));
                }
                out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(bytes);
            }
        }
        _ if events.len() >= 2
            && events.len() <= MAX_EVENTS_PER_BATCH
            && events.iter().all(|e| matches!(e, Event::MultiDatagram(_))) =>
        {
            out.push(MSG_MULTI_DATAGRAM_BATCH);
            for ev in events {
                let Event::MultiDatagram(packet) = ev else {
                    unreachable!()
                };
                let head = multi_target(packet)?.encoded_len();
                out.extend_from_slice(&((packet.len() - head) as u16).to_be_bytes());
                out.extend_from_slice(packet);
            }
        }
        _ => {
            // OPEN_ERROR, ABORT, or pure CONTROL (TIMING / PADDING)
            let mut open_err = None;
            let mut abort_code = None;
            let mut timing = None;
            let mut padding = None;
            for ev in events {
                match ev {
                    Event::OpenError {
                        code,
                        no_target_attempt,
                        load_hint,
                        server_flags,
                    } if open_err.is_none() && abort_code.is_none() => {
                        open_err = Some((*code, *no_target_attempt, *load_hint, *server_flags));
                    }
                    Event::Abort { code } if abort_code.is_none() && open_err.is_none() => {
                        abort_code = Some(*code);
                    }
                    Event::Timing(t) if timing.is_none() => timing = Some(t.as_ref()),
                    Event::Padding(p) if padding.is_none() => padding = Some(p.as_ref()),
                    _ => return Err(invalid("unsupported binary control message combination")),
                }
            }
            if let Some((code, no_target_attempt, load_hint, server_flags)) = open_err {
                code.validate_open_error()?;
                // As for OPEN_OK, server_flags cannot supply a grant or retry evidence.
                let (mut flags, _) = validate_response_flags(0, server_flags, 0)?;
                if no_target_attempt {
                    flags |= RESP_NO_TARGET_ATTEMPT;
                }
                out.push(MSG_OPEN_RESPONSE);
                out.push(code.number());
                out.extend_from_slice(&flags.to_be_bytes());
                if let Some(hint) = load_hint {
                    put_tlv(out, EXT_LOAD_HINT, &[hint])?;
                }
            } else if let Some(code) = abort_code {
                if code.number() == 0 {
                    return Err(invalid("ABORT status code must not be 0"));
                }
                out.push(MSG_ABORT);
                out.push(code.number());
            } else if timing.is_some() || padding.is_some() {
                out.push(MSG_CONTROL);
            } else {
                return Err(invalid("empty message or invalid event combination"));
            }
            if let Some(t) = timing {
                let bytes = t.encode();
                if bytes.len() > MAX_TIMING_LEN {
                    return Err(invalid("invalid TIMING length"));
                }
                put_tlv(out, EXT_TIMING, &bytes)?;
            }
            if let Some(pad) = padding {
                if pad.len() > MAX_PADDING_LEN {
                    return Err(invalid("PADDING length exceeds limit"));
                }
                put_tlv(out, EXT_PADDING, pad)?;
            }
        }
    }
    if out.len() - start > MAX_PLAIN_MSG_LEN {
        out.truncate(start);
        return Err(invalid("plaintext message exceeds 132 KiB limit"));
    }
    Ok(())
}

fn plain_len_hint(events: &[Event]) -> usize {
    match events {
        [Event::Data(b) | Event::Datagram(b) | Event::MultiDatagram(b)] => 1 + b.len(),
        [
            Event::Data(b) | Event::Datagram(b) | Event::MultiDatagram(b),
            Event::Padding(p),
        ] => 3 + b.len() + p.len(),
        _ if events.len() >= 2 => {
            let sum: usize = events
                .iter()
                .map(|ev| match ev {
                    Event::Datagram(b) | Event::MultiDatagram(b) => 2 + b.len(),
                    _ => 32,
                })
                .sum();
            1 + sum
        }
        _ => 64,
    }
}

/// Encode a single flat binary message body (without the 5-byte gRPC header or inner AEAD).
pub fn encode_batch(events: &[Event]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plain_len_hint(events));
    append_plain_message(&mut out, events)?;
    Ok(out)
}

/// Encode a message with a 5-byte gRPC frame header and no inner encryption.
pub fn encode_grpc_batch_direct(events: &[Event]) -> io::Result<Bytes> {
    let mut out = Vec::with_capacity(GRPC_HEADER_LEN + plain_len_hint(events));
    out.extend_from_slice(&[0; GRPC_HEADER_LEN]);
    append_plain_message(&mut out, events)?;
    let body_len = out.len() - GRPC_HEADER_LEN;
    if body_len == 0 || body_len > MAX_OUTER_MSG_LEN {
        return Err(invalid("gRPC message body length out of range"));
    }
    out[1..GRPC_HEADER_LEN].copy_from_slice(&(body_len as u32).to_be_bytes());
    Ok(Bytes::from(out))
}

/// Inner AEAD record: optional first-response nonce, encrypted binary message, tag.
pub(crate) fn encode_encrypted_batch(
    events: &[Event],
    sealer: &mut crate::crypto::RecordSealer,
    grpc: bool,
) -> io::Result<Bytes> {
    let overhead = usize::from(grpc) * GRPC_HEADER_LEN
        + sealer.first_salt().map_or(0, |_| crate::crypto::NONCE_LEN)
        + crate::crypto::TAG_LEN;
    let mut out = Vec::with_capacity(overhead + plain_len_hint(events));
    append_encrypted_batch(&mut out, events, sealer, grpc)?;
    Ok(Bytes::from(out))
}

pub(crate) fn append_encrypted_batch(
    out: &mut Vec<u8>,
    events: &[Event],
    sealer: &mut crate::crypto::RecordSealer,
    grpc: bool,
) -> io::Result<()> {
    let frame_start = out.len();
    let salt = sealer.first_salt();
    let overhead = usize::from(grpc) * GRPC_HEADER_LEN
        + salt.map_or(0, |_| crate::crypto::NONCE_LEN)
        + crate::crypto::TAG_LEN;
    out.reserve(overhead + plain_len_hint(events));
    if grpc {
        out.extend_from_slice(&[0; GRPC_HEADER_LEN]);
    }
    if let Some(salt) = salt {
        out.extend_from_slice(&salt);
    }
    let plain_start = out.len();
    if let Err(err) = append_plain_message(out, events) {
        out.truncate(frame_start);
        return Err(err);
    }
    let plain_len = out.len() - plain_start;
    let body_len =
        salt.map_or(0, |_| crate::crypto::NONCE_LEN) + plain_len + crate::crypto::TAG_LEN;
    if body_len > MAX_OUTER_MSG_LEN {
        out.truncate(frame_start);
        return Err(invalid("record exceeds outer limit"));
    }
    out.reserve(crate::crypto::TAG_LEN);
    let (tag, actual_salt) = match sealer.seal_in_place_with_salt(&mut out[plain_start..]) {
        Ok(res) => res,
        Err(err) => {
            out.truncate(frame_start);
            return Err(err);
        }
    };
    debug_assert_eq!(salt, actual_salt);
    out.extend_from_slice(&tag);
    if grpc {
        out[frame_start] = 0;
        out[frame_start + 1..frame_start + GRPC_HEADER_LEN]
            .copy_from_slice(&(body_len as u32).to_be_bytes());
    }
    Ok(())
}

// --- Zero-copy decoding for flat binary messages ---

fn split_padded_payload(
    mut body: Bytes,
    max_payload: usize,
    allow_empty: bool,
) -> io::Result<(Bytes, Bytes)> {
    if body.len() < 3 {
        return Err(invalid("padded payload header truncated"));
    }
    let pad_len = usize::from(u16::from_be_bytes([body[1], body[2]]));
    if pad_len > MAX_PADDING_LEN || body.len() < 3 + pad_len {
        return Err(invalid("padded payload length out of bounds"));
    }
    let payload_end = body.len() - pad_len;
    let payload_len = payload_end - 3;
    if (!allow_empty && payload_len == 0) || payload_len > max_payload {
        return Err(invalid("payload length outside protocol bounds"));
    }
    let pad = body.split_off(payload_end);
    body.advance(3);
    Ok((body, pad))
}

pub(crate) fn decode_record_plain_with_stats(
    plain: Bytes,
    initial_policy: Option<OpenPolicy>,
) -> io::Result<(Vec<Event>, usize)> {
    decode_batch_with_open_stats(plain, initial_policy)
}

pub(crate) fn decode_batch_with_open(
    input: Bytes,
    initial_policy: Option<OpenPolicy>,
) -> io::Result<Vec<Event>> {
    decode_batch_with_open_stats(input, initial_policy).map(|(events, _)| events)
}

pub(crate) fn decode_batch_with_open_stats(
    mut input: Bytes,
    initial_policy: Option<OpenPolicy>,
) -> io::Result<(Vec<Event>, usize)> {
    if input.is_empty() || input.len() > MAX_PLAIN_MSG_LEN {
        return Err(invalid("binary message is empty or exceeds 132 KiB plaintext limit"));
    }
    let kind = input[0];
    if initial_policy.is_some() && kind != MSG_OPEN {
        return Err(invalid("first message must be OPEN"));
    }
    match kind {
        MSG_OPEN => {
            if input.len() < 4 {
                return Err(invalid("OPEN message truncated"));
            }
            let raw_mode = input[1];
            let flags = u16::from_be_bytes([input[2], input[3]]);
            let Some(mode) = FlowMode::from_u8(raw_mode) else {
                return Err(unsupported("unsupported Cable OPEN mode"));
            };
            let (target, rest) = if mode.is_multi_udp() {
                (
                    Target {
                        host: String::new(),
                        port: 0,
                    },
                    input.slice(4..),
                )
            } else {
                let (block, rest_slice) = TargetBlock::decode_prefix(&input[4..])?;
                let (host, port) = block.into_parts();
                (Target { host, port }, input.slice_ref(rest_slice))
            };
            let tlvs = parse_tlvs(rest, false, false, true)?;
            if tlvs.unknown_critical {
                return Err(unsupported("unsupported critical OPEN TLV"));
            }
            let request = OpenRequest {
                mode,
                target,
                capabilities: flags,
            };
            request.validate_mode_and_flags()?;
            if mode.is_multi_udp() && initial_policy.is_some_and(|p| !p.allow_udp_multi_target) {
                return Err(unsupported("multi-target UDP disabled"));
            }
            let mut events = Vec::with_capacity(1 + usize::from(tlvs.padding.is_some()));
            events.push(Event::Open(request));
            if let Some(pad) = tlvs.padding {
                events.push(Event::Padding(pad));
            }
            Ok((events, tlvs.skipped_optional_bytes))
        }
        MSG_OPEN_RESPONSE => {
            if input.len() < 4 {
                return Err(invalid("OPEN_RESPONSE message truncated"));
            }
            let status = input[1];
            let raw_flags = u16::from_be_bytes([input[2], input[3]]);
            let tlvs = parse_tlvs(input.slice(4..), true, true, true)?;
            if tlvs.unknown_critical {
                return Err(invalid("OPEN_RESPONSE contains unknown critical TLV"));
            }
            let mut events = Vec::with_capacity(
                1 + usize::from(tlvs.timing.is_some()) + usize::from(tlvs.padding.is_some()),
            );
            if status == 0 {
                let (flags, _) = validate_response_flags(0, raw_flags, RESP_H3_DATAGRAM_ACK)?;
                let capabilities = if flags & RESP_H3_DATAGRAM_ACK != 0 {
                    OPEN_H3_DATAGRAM
                } else {
                    0
                };
                let server_flags = flags & !RESP_H3_DATAGRAM_ACK;
                events.push(Event::OpenOk(OpenOk {
                    capabilities,
                    load_hint: tlvs.load_hint,
                    server_flags,
                }));
                if let Some(t) = tlvs.timing {
                    events.push(Event::Timing(t));
                }
            } else {
                let code = StatusCode::from_u64(u64::from(status))?;
                code.validate_open_error()?;
                let (flags, _) = validate_response_flags(status, raw_flags, 0)?;
                if let Some(t) = tlvs.timing {
                    events.push(Event::Timing(t));
                }
                events.push(Event::OpenError {
                    code,
                    no_target_attempt: flags & RESP_NO_TARGET_ATTEMPT != 0,
                    load_hint: tlvs.load_hint,
                    server_flags: flags & !RESP_NO_TARGET_ATTEMPT,
                });
            }
            if let Some(pad) = tlvs.padding {
                events.push(Event::Padding(pad));
            }
            Ok((events, tlvs.skipped_optional_bytes))
        }
        MSG_DATA => {
            input.advance(1);
            if input.is_empty() || input.len() > MAX_DATA_LEN {
                return Err(invalid("invalid DATA length"));
            }
            Ok((vec![Event::Data(input)], 0))
        }
        MSG_PADDED_DATA => {
            let (payload, pad) = split_padded_payload(input, MAX_DATA_LEN, false)?;
            Ok((vec![Event::Data(payload), Event::Padding(pad)], 0))
        }
        MSG_DATAGRAM => {
            input.advance(1);
            if input.len() > MAX_DATAGRAM_LEN {
                return Err(invalid("DATAGRAM length exceeds limit"));
            }
            Ok((vec![Event::Datagram(input)], 0))
        }
        MSG_PADDED_DATAGRAM => {
            let (payload, pad) = split_padded_payload(input, MAX_DATAGRAM_LEN, true)?;
            Ok((vec![Event::Datagram(payload), Event::Padding(pad)], 0))
        }
        MSG_MULTI_DATAGRAM => {
            input.advance(1);
            multi_target(&input)?;
            Ok((vec![Event::MultiDatagram(input)], 0))
        }
        MSG_PADDED_MULTI_DATAGRAM => {
            let (packet, pad) = split_padded_payload(input, MAX_MULTI_DATAGRAM_LEN, false)?;
            multi_target(&packet)?;
            Ok((vec![Event::MultiDatagram(packet), Event::Padding(pad)], 0))
        }
        MSG_DATAGRAM_BATCH | MSG_MULTI_DATAGRAM_BATCH => {
            let multi = input[0] == MSG_MULTI_DATAGRAM_BATCH;
            let mut pos = 1;
            let mut events = Vec::new();
            while pos < input.len() {
                if events.len() >= MAX_EVENTS_PER_BATCH {
                    return Err(invalid("too many UDP batch entries"));
                }
                let end = pos + cage_proto::flow::datagram_frame_len(&input[pos..], multi)?;
                if end > input.len() {
                    return Err(invalid("truncated UDP batch entry"));
                }
                let packet = input.slice(pos + 2..end);
                events.push(if multi {
                    Event::MultiDatagram(packet)
                } else {
                    Event::Datagram(packet)
                });
                pos = end;
            }
            if events.len() < 2 {
                return Err(invalid("UDP batch requires at least two datagrams"));
            }
            Ok((events, 0))
        }
        MSG_FIN => {
            let tlvs = parse_tlvs(input.slice(1..), false, true, false)?;
            if tlvs.unknown_critical {
                return Err(invalid("FIN contains unknown critical TLV"));
            }
            let mut events = Vec::with_capacity(1 + usize::from(tlvs.timing.is_some()));
            if let Some(t) = tlvs.timing {
                events.push(Event::Timing(t));
            }
            events.push(Event::Fin);
            Ok((events, tlvs.skipped_optional_bytes))
        }
        MSG_ABORT => {
            if input.len() < 2 {
                return Err(invalid("ABORT message truncated"));
            }
            let raw_code = input[1];
            if raw_code == 0 {
                return Err(invalid("ABORT status code must not be 0"));
            }
            let code = StatusCode::from_u64(u64::from(raw_code))?;
            let tlvs = parse_tlvs(input.slice(2..), false, true, true)?;
            if tlvs.unknown_critical {
                return Err(invalid("ABORT contains unknown critical TLV"));
            }
            let mut events = Vec::with_capacity(
                1 + usize::from(tlvs.timing.is_some()) + usize::from(tlvs.padding.is_some()),
            );
            if let Some(t) = tlvs.timing {
                events.push(Event::Timing(t));
            }
            events.push(Event::Abort { code });
            if let Some(pad) = tlvs.padding {
                events.push(Event::Padding(pad));
            }
            Ok((events, tlvs.skipped_optional_bytes))
        }
        MSG_CONTROL => {
            let tlvs = parse_tlvs(input.slice(1..), false, true, true)?;
            if !tlvs.saw_any || tlvs.unknown_critical {
                return Err(invalid("empty CONTROL message or unknown critical TLV"));
            }
            let mut events = Vec::new();
            if let Some(t) = tlvs.timing {
                events.push(Event::Timing(t));
            }
            if let Some(pad) = tlvs.padding {
                events.push(Event::Padding(pad));
            }
            if events.is_empty() {
                events.push(Event::Padding(Bytes::new()));
            }
            Ok((events, tlvs.skipped_optional_bytes))
        }
        _ => Err(invalid("unknown binary message type byte")),
    }
}

/// Zero-copy decode a single flat binary message.
pub fn decode_batch_bytes(input: Bytes) -> io::Result<Vec<Event>> {
    decode_batch_with_open(input, None)
}

/// Decode a single flat binary message (copies the input slice into `Bytes`).
pub fn decode_batch(input: &[u8]) -> io::Result<Vec<Event>> {
    decode_batch_bytes(Bytes::copy_from_slice(input))
}

#[cfg(test)]
mod prepared_data_tests {
    use super::*;
    use crate::crypto::{InnerCipher, RecordSealer};

    #[test]
    fn first_open_preflight_distinguishes_unsupported_from_malformed_and_rejects_duplicates() {
        // 1. Unknown required flag bit -> Unsupported (before dial), unless trailing TLV is malformed.
        let base_open = [
            MSG_OPEN,
            FlowMode::Tcp as u8,
            0x80,
            0x00, // required flag bit 15
            1,
            1,
            1,
            1,
            1,
            1,
            0xbb, // 1.1.1.1:443
        ];
        let err = decode_batch_with_open(
            Bytes::copy_from_slice(&base_open),
            Some(OpenPolicy::new(true)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        // Wire-only TcpChunked (0x00) and unknown future FlowMode (0x04) -> Unsupported.
        let wire_chunked_mode = [MSG_OPEN, 0x00, 0x00, 0x00, 1, 1, 1, 1, 1, 1, 0xbb];
        let future_mode = [MSG_OPEN, 0x04, 0x00, 0x00];
        for unsupported_open in [&wire_chunked_mode[..], &future_mode[..]] {
            assert_eq!(
                decode_batch_with_open(
                    Bytes::copy_from_slice(unsupported_open),
                    Some(OpenPolicy::new(true)),
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::Unsupported,
            );
        }

        // Unknown critical TLV (0x81, qvarint len = 1) -> Unsupported.
        let mut critical_tlv = base_open.to_vec();
        critical_tlv[2] = 0;
        critical_tlv.extend_from_slice(&[0x81, 0x01, 0xff]);
        assert_eq!(
            decode_batch_with_open(critical_tlv.into(), Some(OpenPolicy::new(true)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported,
        );

        // Disabled UDP_MULTI -> Unsupported.
        let multi_open = [MSG_OPEN, FlowMode::UdpMulti as u8, 0x00, 0x00];
        assert_eq!(
            decode_batch_with_open(
                Bytes::copy_from_slice(&multi_open),
                Some(OpenPolicy::new(false)),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Unsupported,
        );
        assert!(
            decode_batch_with_open(
                Bytes::copy_from_slice(&multi_open),
                Some(OpenPolicy::new(true)),
            )
            .is_ok()
        );

        // Malformed TLV, non-canonical qvarint length, or duplicate TLV MUST fail with InvalidData.
        let mut dup_tlv = base_open.to_vec();
        dup_tlv.extend_from_slice(&[EXT_PADDING, 0, EXT_PADDING, 0]);
        let mut trunc_tlv = base_open.to_vec();
        trunc_tlv.extend_from_slice(&[EXT_PADDING, 4, 1]);
        let mut noncanon_tlv = base_open.to_vec();
        noncanon_tlv.extend_from_slice(&[EXT_PADDING, 0x40, 0x01, 0]);
        let mut zero_tlv = base_open.to_vec();
        zero_tlv.extend_from_slice(&[0x00, 0]);
        for malformed in [
            dup_tlv,
            trunc_tlv,
            noncanon_tlv,
            zero_tlv,
            vec![],
            vec![MSG_OPEN, 0, 0, 0],
            vec![MSG_OPEN, 1, 0],
            vec![MSG_FIN],
            vec![MSG_DATA, b'x'],
        ] {
            assert_eq!(
                decode_batch_with_open(malformed.into(), Some(OpenPolicy::new(true)))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData,
            );
        }

        // Exercise unknown optional bits as peer input, not as locally generated flags.
        let open = OpenRequest {
            mode: FlowMode::Tcp,
            target: Target {
                host: "example.com".into(),
                port: 80,
            },
            capabilities: 1 << 7,
        };
        let expected = vec![Event::Open(open)];
        let mut wire = encode_batch(&expected).unwrap();
        assert_eq!(wire[3], 0);
        wire[3] = 0x80;
        assert_eq!(
            decode_batch_with_open(wire.into(), Some(OpenPolicy::new(false))).unwrap(),
            expected
        );
    }

    #[test]
    fn binary_layout_matches_exact_byte_vectors_and_rejects_illegal_combinations() {
        // 1.1.1.1:443, TCP, no flags/extensions -> 11 B exact layout:
        // 01 (OPEN) | 01 (TCP) | 00 00 (flags) | 01 01 01 01 01 01 bb (TargetBlock)
        let open = Event::Open(OpenRequest {
            mode: FlowMode::Tcp,
            target: Target {
                host: "1.1.1.1".into(),
                port: 443,
            },
            capabilities: 0,
        });
        assert_eq!(
            encode_batch(std::slice::from_ref(&open)).unwrap(),
            [0x01, 0x01, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb]
        );

        // Minimal OPEN_OK -> 4 B (`02 00 00 00`), 9 B with gRPC header.
        let ok = Event::open_ok(0);
        assert_eq!(
            encode_batch(std::slice::from_ref(&ok)).unwrap(),
            [0x02, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode_grpc_batch_direct(std::slice::from_ref(&ok))
                .unwrap()
                .len(),
            9
        );

        // OPEN_ERROR(Unsupported, no_target_attempt = true) -> 4 B (`02 21 00 20`), sharing RESP_NO_TARGET_ATTEMPT with Wire.
        let err_ev = Event::OpenError {
            code: StatusCode::Unsupported,
            no_target_attempt: true,
            load_hint: None,
            server_flags: 0,
        };
        assert_eq!(
            encode_batch(std::slice::from_ref(&err_ev)).unwrap(),
            [0x02, 0x21, 0x00, 0x20]
        );
        assert_eq!(decode_batch(&[0x02, 0x21, 0x00, 0x20]).unwrap(), [err_ev]);

        // 16 × 32 B UDP_FIXED batch -> 1 + 16*(2+32) = 545 B plaintext, 566 B with AEAD + gRPC header.
        let mut sealer = RecordSealer::new(&[0x42; 32], crate::crypto::Direction::ClientToServer);
        let batch_16: Vec<Event> = (0..16)
            .map(|_| Event::Datagram(Bytes::from_static(&[0xaa; 32])))
            .collect();
        let plain_16 = encode_batch(&batch_16).unwrap();
        assert_eq!(plain_16[0], MSG_DATAGRAM_BATCH);
        assert_eq!(plain_16.len(), 545);
        let enc_16 = encode_encrypted_batch(&batch_16, &mut sealer, true).unwrap();
        assert_eq!(enc_16.len(), 566);
        assert_eq!(decode_batch(&plain_16).unwrap(), batch_16);

        // Single 32 B UDP_FIXED -> 1 + 32 = 33 B plaintext, 54 B with AEAD + gRPC header.
        let single_udp = [Event::Datagram(Bytes::from_static(&[0xaa; 32]))];
        let enc_1 = encode_encrypted_batch(&single_udp, &mut sealer, true).unwrap();
        assert_eq!(enc_1.len(), 54);

        // Illegal mixed combinations cannot be encoded at all.
        for illegal in [
            vec![open.clone(), Event::Data(Bytes::from_static(b"x"))],
            vec![open, Event::Fin],
            vec![Event::open_ok(0), Event::Data(Bytes::from_static(b"x"))],
            vec![Event::open_ok(0), Event::Fin],
            vec![Event::Fin, Event::Padding(Bytes::from_static(&[0]))],
            vec![Event::Data(Bytes::from_static(b"x")), Event::Fin],
            vec![Event::Datagram(Bytes::from_static(b"a")), Event::Fin],
        ] {
            assert!(encode_batch(&illegal).is_err(), "{illegal:?}");
        }

        // Status code & unified response_flags domain checks.
        assert!(decode_batch(&[MSG_OPEN_RESPONSE, 0x30, 0x00, 0x00]).is_err()); // Cancelled forbidden on OPEN_ERROR
        assert!(decode_batch(&[MSG_OPEN_RESPONSE, 0x03, 0x00, 0x40]).is_err()); // Grant bit forbidden on OPEN_ERROR
        assert!(decode_batch(&[MSG_OPEN_RESPONSE, 0x00, 0x00, 0x03]).is_err()); // resolved_family == 3 forbidden
        assert!(decode_batch(&[MSG_OPEN_RESPONSE, 0x00, 0x00, 0x20]).is_err()); // NO_TARGET_ATTEMPT forbidden on OPEN_OK
        assert!(decode_batch(&[MSG_ABORT, 0x00]).is_err()); // Zero code forbidden on ABORT
        assert!(decode_batch(&[MSG_FIN, EXT_PADDING, 1, 0]).is_err()); // Padding forbidden on FIN
    }

    #[test]
    fn open_and_multi_datagram_use_the_same_target_rules() {
        let mut open = OpenRequest {
            mode: FlowMode::Tcp,
            target: Target {
                host: "BÜCHER.Example.".into(),
                port: 53,
            },
            capabilities: 0,
        };
        let wire = encode_batch(&[Event::Open(open.clone())]).unwrap();
        let [Event::Open(decoded)]: [Event; 1] = decode_batch(&wire).unwrap().try_into().unwrap()
        else {
            panic!("expected OPEN");
        };
        assert_eq!(decoded.target.host, "xn--bcher-kva.example");
        let packet = pack_multi_datagram(&open.target, b"payload").unwrap();
        let (target, payload) = unpack_multi_datagram(packet).unwrap();
        assert_eq!(target, decoded.target);
        assert_eq!(payload, &b"payload"[..]);

        open.target.host = "::ffff:1.1.1.1".into();
        let ipv4_wire = encode_batch(&[Event::Open(open.clone())]).unwrap();
        assert_eq!(ipv4_wire, [MSG_OPEN, 1, 0, 0, 1, 1, 1, 1, 1, 0, 53]);
        assert_eq!(
            &pack_multi_datagram(&open.target, &[]).unwrap()[..],
            &[1, 1, 1, 1, 1, 0, 53]
        );

        // Reject uppercase domain, IP literal in domain atyp, and IPv4-mapped IPv6 on the wire.
        assert!(decode_batch(b"\x01\x01\x00\x00\x02\x03Nas\x00\x35").is_err());
        assert!(decode_batch(b"\x01\x01\x00\x00\x02\x071.1.1.1\x00\x35").is_err());
        assert!(
            decode_batch(&[
                MSG_OPEN, 1, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 1, 1, 1, 1, 0, 53
            ])
            .is_err()
        );

        // Inject unrecognized bits and UDP-only hints from a WSS TCP peer.
        let mut input = ipv4_wire;
        input[3] = 0x07;
        let [Event::Open(parsed)]: [Event; 1] = decode_batch(&input).unwrap().try_into().unwrap()
        else {
            panic!("expected OPEN");
        };
        assert_eq!(parsed.capabilities, 0x07);
        let mut state = crate::state::StreamState::new(crate::state::Role::Server);
        state.apply_inbound_batch(&[Event::Open(parsed)]).unwrap();
        assert!(state.apply_outbound_batch(&[Event::open_ok(1)]).is_err());
        state.apply_outbound_batch(&[Event::open_ok(0)]).unwrap();
    }

    #[test]
    fn multi_batch_slices_shared_input_without_copying() {
        let packets = [
            ("2001:db8::1", &b"payload"[..]),
            ("example.com", &b""[..]),
            ("1.1.1.1", &b"last"[..]),
        ]
        .map(|(host, data)| {
            Event::MultiDatagram(
                pack_multi_datagram(
                    &Target {
                        host: host.into(),
                        port: 53,
                    },
                    data,
                )
                .unwrap(),
            )
        });
        let wire = Bytes::from(encode_batch(&packets).unwrap());
        let original = wire.to_vec();
        let decoded = decode_batch_bytes(wire.clone()).unwrap();
        assert_eq!(&wire[..], original);
        let base = wire.as_ptr();
        assert_eq!(decoded, packets);
        let mut offset = 1;
        for event in decoded {
            let Event::MultiDatagram(packet) = event else {
                unreachable!()
            };
            offset += 2;
            assert_eq!(packet.as_ptr(), base.wrapping_add(offset));
            offset += packet.len();
        }
        // A partial final address, length or payload must invalidate the entire batch.
        let last = offset - (7 + 2 + b"last".len());
        for end in last + 1..offset {
            assert!(decode_batch(&original[..end]).is_err());
        }
    }

    #[test]
    fn multi_batch_length_excludes_even_the_longest_target() {
        let target = Target {
            host: [
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(61),
            ]
            .join("."),
            port: 53,
        };
        let packets = [MAX_DATAGRAM_LEN, 0]
            .map(|len| Event::MultiDatagram(pack_multi_datagram(&target, &vec![0; len]).unwrap()));
        let mut wire = encode_batch(&packets).unwrap();
        assert_eq!(wire.len(), 1 + 2 * (2 + 257) + MAX_DATAGRAM_LEN);
        assert_eq!(decode_batch(&wire).unwrap(), packets);
        // Keep the frame complete so only the payload limit can reject it.
        wire[1..3].copy_from_slice(&((MAX_DATAGRAM_LEN + 1) as u16).to_be_bytes());
        wire.insert(3 + 257 + MAX_DATAGRAM_LEN, 0);
        assert!(decode_batch(&wire).is_err());
    }

    #[test]
    fn multi_datagram_reply_requires_an_ip_and_separates_payload_from_address() {
        let mut target = Target {
            host: "nas".into(),
            port: 53,
        };
        let upstream = pack_multi_datagram(&target, b"q").unwrap();
        assert!(unpack_multi_reply(upstream).is_err());
        assert!(pack_multi_reply(&target, b"r").is_err());

        target.host = "::ffff:1.1.1.1".into();
        let downstream = pack_multi_reply(&target, &[]).unwrap();
        let (source, payload) = unpack_multi_reply(downstream).unwrap();
        assert_eq!(source.host, "1.1.1.1");
        assert_eq!(source.port, 53);
        assert!(payload.is_empty());
    }

    #[test]
    fn advisory_and_status_fields_accept_only_their_frozen_value_domains() {
        for load in [None, Some(0), Some(255)] {
            let ok = OpenOk {
                load_hint: load,
                capabilities: CAP_H3_DATAGRAM,
                server_flags: SERVER_DRAINING | 0x0002,
            };
            let wire = encode_batch(&[Event::OpenOk(ok)]).unwrap();
            assert_eq!(decode_batch(&wire).unwrap(), vec![Event::OpenOk(ok)]);
        }
        // High-nibble advisory response_flags (0xF000) are tolerated & ignored; critical unknown (0x0080) rejected.
        assert_eq!(
            decode_batch(&[MSG_OPEN_RESPONSE, 0, 0xF0, SERVER_DRAINING as u8]).unwrap(),
            vec![Event::OpenOk(OpenOk {
                server_flags: SERVER_DRAINING,
                ..Default::default()
            })]
        );
        assert!(decode_batch(&[MSG_OPEN_RESPONSE, 0, 0x00, 0x80]).is_err());
        // Invalid TLV_LOAD_HINT length (2 bytes instead of 1).
        assert!(decode_batch(&[MSG_OPEN_RESPONSE, 0, 0, 0, EXT_LOAD_HINT, 2, 0, 0]).is_err());
        assert!(decode_batch(&[MSG_OPEN_RESPONSE, 3, 0, 0, EXT_LOAD_HINT, 2, 0, 0]).is_err());
        assert!(decode_batch(&[MSG_CONTROL, EXT_LOAD_HINT, 1, 0]).is_err());
        // Unknown optional TLV (0x06) skipped cleanly on OPEN_RESPONSE and CONTROL.
        assert_eq!(
            decode_batch(&[MSG_OPEN_RESPONSE, 0, 0, 0, 0x06, 2, 0xaa, 0xbb]).unwrap(),
            vec![Event::open_ok(0)]
        );
        assert_eq!(
            decode_batch(&[MSG_CONTROL, EXT_TIMING, 1, 0, 0x07, 1, 0xff]).unwrap(),
            vec![Event::Timing(Box::default())]
        );

        for (value, kind) in [
            (0x06u8, io::ErrorKind::ConnectionAborted),
            (0x14, io::ErrorKind::PermissionDenied),
            (0x22, io::ErrorKind::Unsupported),
            (0x30, io::ErrorKind::Interrupted),
            (0x80, io::ErrorKind::Other),
            (0xff, io::ErrorKind::Other),
        ] {
            let [Event::Abort { code }]: [Event; 1] = decode_batch(&[MSG_ABORT, value])
                .unwrap()
                .try_into()
                .unwrap()
            else {
                panic!("expected ABORT");
            };
            assert_eq!(code.number(), value);
            assert_eq!(code.into_io_error("").kind(), kind);
        }

        let frame = encode_h3_datagram((1 << 60) - 1, b"").unwrap();
        assert_eq!(decode_h3_datagram(frame).unwrap().0, (1 << 60) - 1);
        assert!(
            decode_h3_datagram(Bytes::copy_from_slice(
                &(0xd000_0000_0000_0000_u64).to_be_bytes()
            ))
            .is_err()
        );
    }

    #[test]
    fn prepared_data_matches_reference_wire_at_length_boundaries() {
        for size in [
            1,
            119,
            125,
            126,
            127,
            128,
            16382,
            16384,
            65536,
            MAX_DATA_LEN,
        ] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            for grpc in [false, true] {
                for padding in [None, Some(vec![]), Some(vec![0x5a; 31])] {
                    if size + padding.as_ref().map_or(0, Vec::len) + 3 > MAX_PLAIN_MSG_LEN
                        && padding.is_some()
                    {
                        continue;
                    }
                    let mut events = vec![Event::Data(Bytes::copy_from_slice(&payload))];
                    if let Some(padding) = &padding {
                        events.push(Event::Padding(Bytes::copy_from_slice(padding)));
                    }
                    let reference = if grpc {
                        crate::grpc::encode_wire_batch(&events, None).unwrap()
                    } else {
                        crate::grpc::encode_wire_body(&events, None).unwrap()
                    };
                    let prepared = PreparedData::new(&payload).unwrap();
                    let original = prepared.buf.as_ptr();
                    let wire = prepared.encode(None, grpc, padding.as_deref()).unwrap();
                    if padding.is_none() {
                        assert_eq!(
                            wire.buf.as_ptr(),
                            original,
                            "unpadded DATA allocation moved"
                        );
                    }
                    assert_eq!(wire.into_bytes(), reference);
                }
            }
        }
    }

    #[test]
    fn prepared_aead_matches_reference_with_first_nonce_and_continuing_sequence() {
        let key = [0x91; 32];
        let nonce = [0x21; crate::crypto::NONCE_LEN];
        for cipher in [InnerCipher::Chacha20, InnerCipher::Aes256Gcm] {
            for grpc in [false, true] {
                let mut reference = RecordSealer::new_s2c_with_cipher(&key, nonce, cipher);
                let mut prepared_sealer = RecordSealer::new_s2c_with_cipher(&key, nonce, cipher);
                for (size, padding) in [
                    (73, Some(vec![0x6c; 101])),
                    (65536, None),
                    (MAX_DATA_LEN, None),
                    (11, Some(vec![])),
                ] {
                    let payload = vec![0x5e; size];
                    let mut events = vec![Event::Data(Bytes::copy_from_slice(&payload))];
                    if let Some(padding) = &padding {
                        events.push(Event::Padding(Bytes::copy_from_slice(padding)));
                    }
                    let expected = encode_encrypted_batch(&events, &mut reference, grpc).unwrap();
                    let data = PreparedData::new(&payload).unwrap();
                    let original = data.buf.as_ptr();
                    let wire = data
                        .encode(Some(&mut prepared_sealer), grpc, padding.as_deref())
                        .unwrap();
                    if padding.is_none() {
                        assert_eq!(
                            wire.buf.as_ptr(),
                            original,
                            "in-place AEAD allocation moved"
                        );
                    }
                    assert_eq!(wire.into_bytes(), expected);
                    assert_eq!(prepared_sealer.seq(), reference.seq());
                }
            }
        }
    }

    #[test]
    fn prepared_data_rejects_invalid_lengths_without_consuming_sequence() {
        assert!(PreparedData::new(&[]).is_err());
        assert!(PreparedData::new(&vec![0; MAX_DATA_LEN + 1]).is_err());
        let mut sealer = RecordSealer::new_s2c_with_salt(&[1; 32], [2; crate::crypto::NONCE_LEN]);
        let padding = vec![0; MAX_PADDING_LEN + 1];
        assert!(
            PreparedData::new(b"test")
                .unwrap()
                .encode(Some(&mut sealer), true, Some(&padding))
                .is_err()
        );
        assert_eq!(sealer.seq(), 0);
        assert!(sealer.first_salt().is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn prepared_data_pipeline_benchmark() {
        use crate::crypto::Direction;
        use std::hint::black_box;
        use std::time::Instant;
        enum Job {
            Legacy(Bytes),
            Prepared(PreparedData),
        }
        const RECORDS: usize = 4096;
        let payload = vec![0x5a; 64 * 1024];
        for cipher in [InnerCipher::Chacha20, InnerCipher::Aes256Gcm] {
            for trial in 1..=5 {
                for prepared in if trial % 2 == 0 {
                    [true, false]
                } else {
                    [false, true]
                } {
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<Job>(8);
                    let started = Instant::now();
                    let worker = tokio::spawn(async move {
                        let mut sealer = RecordSealer::with_cipher(
                            &[0x31; 32],
                            Direction::ClientToServer,
                            cipher,
                        );
                        let mut total = 0usize;
                        while let Some(job) = rx.recv().await {
                            let wire = match job {
                                Job::Legacy(data) => {
                                    encode_encrypted_batch(&[Event::Data(data)], &mut sealer, true)
                                        .unwrap()
                                }
                                Job::Prepared(data) => data
                                    .encode(Some(&mut sealer), true, None)
                                    .unwrap()
                                    .into_bytes(),
                            };
                            total += black_box(wire).len();
                        }
                        assert_eq!(sealer.seq(), RECORDS as u64);
                        total
                    });
                    for _ in 0..RECORDS {
                        let job = if prepared {
                            Job::Prepared(PreparedData::new(black_box(&payload)).unwrap())
                        } else {
                            Job::Legacy(Bytes::copy_from_slice(black_box(&payload)))
                        };
                        tx.send(job).await.unwrap();
                    }
                    drop(tx);
                    black_box(worker.await.unwrap());
                    println!(
                        "PREPARED,{cipher:?},{prepared},{trial},{:.3}",
                        RECORDS as f64 * payload.len() as f64
                            / (1024.0 * 1024.0)
                            / started.elapsed().as_secs_f64()
                    );
                }
            }
        }
    }
}
