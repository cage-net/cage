//! Parses WebSocket frames out-of-band from already-forwarded bytes. Results are for display only; parsing stops on error without affecting forwarding.
use super::{TunnelInfo, TunnelMessage, proxy::now_ms};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::{Decompress, FlushDecompress, Status};
use std::{collections::VecDeque, sync::Mutex};

/// Maximum payload bytes retained per message.
pub(super) const MESSAGE_LIMIT: usize = 16 * 1024;
/// Maximum total message bytes retained per tunnel; oldest messages are evicted when exceeded.
pub(super) const TUNNEL_LIMIT: usize = 256 * 1024;
/// Maximum decompressed bytes per compressed message to prevent high-ratio payloads from stalling forwarding.
const INFLATE_LIMIT: u64 = 4 * 1024 * 1024;
const MESSAGE_OVERHEAD: usize = 64;
/// Trailing bytes stripped by RFC 7692 senders that must be appended before decompression.
const DEFLATE_TAIL: [u8; 4] = [0, 0, 0xff, 0xff];
const UNDECODED: &str = "message could not be decompressed";

fn cost(message: &TunnelMessage) -> usize {
    MESSAGE_OVERHEAD
        + message.text.as_ref().map_or(0, String::len)
        + message.body_base64.as_ref().map_or(0, String::len)
}
fn trim(messages: &mut VecDeque<TunnelMessage>, size: &mut usize) -> u64 {
    let mut dropped = 0;
    while *size > TUNNEL_LIMIT {
        let Some(message) = messages.pop_front() else {
            break;
        };
        *size -= cost(&message);
        dropped += 1;
    }
    dropped
}

/// Messages buffered between publishes, subject to the same total budget.
#[derive(Default)]
pub(super) struct Pending {
    messages: VecDeque<TunnelMessage>,
    size: usize,
    observed: u64,
    dropped: u64,
    stopped: bool,
}
impl Pending {
    fn push(&mut self, message: TunnelMessage) {
        self.size += cost(&message);
        self.messages.push_back(message);
        self.observed += 1;
        self.dropped += trim(&mut self.messages, &mut self.size);
    }
    pub fn publish(&mut self, tunnel: &mut TunnelInfo) {
        tunnel.message_count += self.observed;
        tunnel.dropped_messages += self.dropped;
        tunnel.messages_incomplete |= self.stopped;
        tunnel.messages.append(&mut self.messages);
        let mut size = tunnel.messages.iter().map(cost).sum();
        tunnel.dropped_messages += trim(&mut tunnel.messages, &mut size);
        self.size = 0;
        self.observed = 0;
        self.dropped = 0;
    }
}

struct Partial {
    kind: &'static str,
    at: i64,
    data: Vec<u8>,
    bytes: u64,
    truncated: bool,
    compressed: bool,
    note: Option<&'static str>,
}
impl Partial {
    fn new(kind: &'static str, compressed: bool) -> Self {
        Self {
            kind,
            at: now_ms(),
            data: Vec::new(),
            bytes: 0,
            truncated: false,
            compressed,
            note: None,
        }
    }
    fn store(&mut self, bytes: &[u8]) {
        self.bytes += bytes.len() as u64;
        let room = MESSAGE_LIMIT - self.data.len();
        self.data.extend_from_slice(&bytes[..bytes.len().min(room)]);
        self.truncated |= bytes.len() > room;
    }
    fn wanted(&self) -> bool {
        self.compressed || self.data.len() < MESSAGE_LIMIT
    }
    fn into_message(self, upload: bool) -> TunnelMessage {
        let (text, body_base64) = match self.kind {
            "close" => (Some(close_text(&self.data)), None),
            "text" => match String::from_utf8(self.data) {
                Ok(text) => (Some(text), None),
                // Truncation may split a trailing multi-byte character; keep the valid UTF-8 prefix.
                Err(error) if error.utf8_error().error_len().is_none() => {
                    let valid = error.utf8_error().valid_up_to();
                    let mut bytes = error.into_bytes();
                    bytes.truncate(valid);
                    (String::from_utf8(bytes).ok(), None)
                }
                Err(error) => (None, Some(STANDARD.encode(error.into_bytes()))),
            },
            _ if self.data.is_empty() => (None, None),
            _ => (None, Some(STANDARD.encode(&self.data))),
        };
        TunnelMessage {
            at: self.at,
            upload,
            kind: self.kind.into(),
            bytes: self.bytes,
            text,
            body_base64,
            truncated: self.truncated,
            note: self.note.map(Into::into),
        }
    }
}
fn close_text(payload: &[u8]) -> String {
    match payload {
        [high, low, reason @ ..] => {
            let code = u16::from_be_bytes([*high, *low]);
            match String::from_utf8_lossy(reason).as_ref() {
                "" => code.to_string(),
                reason => format!("{code} {reason}"),
            }
        }
        _ => String::new(),
    }
}
fn inflate(decoder: &mut Decompress, mut input: &[u8], message: &mut Partial) -> bool {
    let mut output = [0; 8192];
    loop {
        let (read, written) = (decoder.total_in(), decoder.total_out());
        let Ok(status) = decoder.decompress(input, &mut output, FlushDecompress::Sync) else {
            return false;
        };
        let read = (decoder.total_in() - read) as usize;
        let written = (decoder.total_out() - written) as usize;
        input = &input[read..];
        message.store(&output[..written]);
        if message.bytes > INFLATE_LIMIT {
            return false;
        }
        if matches!(status, Status::StreamEnd) {
            decoder.reset(false);
        } else if written < output.len() && (input.is_empty() || read == 0) {
            return true;
        }
    }
}

struct Frame {
    fin: bool,
    mask: Option<[u8; 4]>,
    remaining: u64,
    offset: usize,
    control: Option<Partial>,
}
pub(super) struct Parser {
    upload: bool,
    negotiated: bool,
    decoder: Option<Decompress>,
    header: [u8; 14],
    header_len: usize,
    frame: Option<Frame>,
    message: Option<Partial>,
    scratch: Vec<u8>,
    stopped: bool,
}
impl Parser {
    pub fn new(upload: bool, deflate: bool) -> Self {
        Self {
            upload,
            negotiated: deflate,
            decoder: deflate.then(|| Decompress::new(false)),
            header: [0; 14],
            header_len: 0,
            frame: None,
            message: None,
            scratch: Vec::new(),
            stopped: false,
        }
    }
    pub fn feed(&mut self, mut input: &[u8], log: &Mutex<Pending>) {
        while !self.stopped {
            if self.frame.is_none() && !self.read_header(&mut input) {
                break;
            }
            let Some(frame) = self.frame.as_ref() else {
                break;
            };
            let take = frame.remaining.min(input.len() as u64) as usize;
            let (chunk, rest) = input.split_at(take);
            input = rest;
            if take > 0 {
                self.payload(chunk);
            }
            if self.frame.as_ref().is_some_and(|f| f.remaining > 0) {
                break;
            }
            self.finish_frame(log);
        }
        if self.stopped {
            log.lock().unwrap().stopped = true;
        }
    }
    fn read_header(&mut self, input: &mut &[u8]) -> bool {
        loop {
            let header = &self.header[..self.header_len];
            let needed = if header.len() < 2 {
                2
            } else {
                let extended = match header[1] & 0x7f {
                    126 => 2,
                    127 => 8,
                    _ => 0,
                };
                2 + extended + if header[1] & 0x80 != 0 { 4 } else { 0 }
            };
            if self.header_len == needed {
                break;
            }
            if input.is_empty() {
                return false;
            }
            let count = (needed - self.header_len).min(input.len());
            self.header[self.header_len..self.header_len + count].copy_from_slice(&input[..count]);
            self.header_len += count;
            *input = &input[count..];
        }
        let header = self.header;
        let size = std::mem::take(&mut self.header_len);
        let (fin, reserved, opcode) = (header[0] & 0x80 != 0, header[0] & 0x70, header[0] & 0x0f);
        let (remaining, length_end) = match header[1] & 0x7f {
            126 => (u16::from_be_bytes([header[2], header[3]]) as u64, 4),
            127 => (u64::from_be_bytes(header[2..10].try_into().unwrap()), 10),
            length => (length as u64, 2),
        };
        let mask = (header[1] & 0x80 != 0).then(|| {
            debug_assert_eq!(size, length_end + 4);
            header[length_end..length_end + 4].try_into().unwrap()
        });
        let compressed = reserved == 0x40;
        let valid_reserved = reserved == 0
            || compressed && self.negotiated && matches!(opcode, 1 | 2) && self.message.is_none();
        let mut control = None;
        let structure = match opcode {
            0 => self.message.is_some(),
            1 | 2 => {
                let exists = self.message.is_some();
                if !exists {
                    self.message = Some(Partial::new(
                        if opcode == 1 { "text" } else { "binary" },
                        compressed,
                    ));
                }
                !exists
            }
            8..=10 => {
                control = Some(Partial::new(
                    match opcode {
                        8 => "close",
                        9 => "ping",
                        _ => "pong",
                    },
                    false,
                ));
                fin && remaining <= 125
            }
            _ => false,
        };
        if !valid_reserved || !structure || remaining >> 63 != 0 {
            self.stopped = true;
            return false;
        }
        self.frame = Some(Frame {
            fin,
            mask,
            remaining,
            offset: 0,
            control,
        });
        true
    }
    fn payload(&mut self, chunk: &[u8]) {
        let frame = self.frame.as_mut().unwrap();
        frame.remaining -= chunk.len() as u64;
        let message = match frame.control.as_mut() {
            Some(control) => control,
            None => self.message.as_mut().unwrap(),
        };
        if !message.wanted() {
            message.bytes += chunk.len() as u64;
            message.truncated = true;
            return;
        }
        self.scratch.clear();
        self.scratch.extend_from_slice(chunk);
        if let Some(mask) = frame.mask {
            for (index, byte) in self.scratch.iter_mut().enumerate() {
                *byte ^= mask[(frame.offset + index) % 4];
            }
            frame.offset = (frame.offset + chunk.len()) % 4;
        }
        if !message.compressed {
            message.store(&self.scratch);
            return;
        }
        let Some(decoder) = self.decoder.as_mut() else {
            message.bytes += chunk.len() as u64;
            message.note = Some(UNDECODED);
            return;
        };
        if !inflate(decoder, &self.scratch, message) {
            self.decoder = None;
            message.note = Some(UNDECODED);
        }
    }
    fn finish_frame(&mut self, log: &Mutex<Pending>) {
        let frame = self.frame.take().unwrap();
        if let Some(control) = frame.control {
            log.lock().unwrap().push(control.into_message(self.upload));
            return;
        }
        if !frame.fin {
            return;
        }
        let mut message = self.message.take().unwrap();
        if message.compressed {
            let decoded = self
                .decoder
                .as_mut()
                .is_some_and(|decoder| inflate(decoder, &DEFLATE_TAIL, &mut message));
            if !decoded {
                self.decoder = None;
                message.note = Some(UNDECODED);
            }
        }
        log.lock().unwrap().push(message.into_message(self.upload));
    }
}
