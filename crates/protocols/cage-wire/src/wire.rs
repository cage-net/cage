//! Version 0x01 connection and flow boundary codecs.
pub use crate::flow_trailer::{
    CAP_FLOW_TRAILER, CAP_SERVER_TELEMETRY, OPEN_FLOW_TRAILER, OPEN_TRAILER, RESP_FLOW_TRAILER_ACK,
    TRAILER_ACK, validate_trailer,
};
use cage_proto::credentials::{BASE64URL, Engine as _};
pub use cage_proto::flow::{
    FlowMode, FlowMode as Mode, OPEN_NO_REUSE, OPEN_NO_REUSE as NO_REUSE, OPEN_OPTIONAL_MASK,
    OPEN_REQUIRED_MASK, RESP_ADVISORY_HINT_MASK, RESP_CRITICAL_RESERVED_MASK, RESP_DRAINING,
    RESP_DRAINING as RESPONSE_DRAINING, RESP_LOAD_VALID, RESP_LOAD_VALID as LOAD_VALID,
    RESP_NO_TARGET_ATTEMPT, RESP_NO_TARGET_ATTEMPT as NO_TARGET_ATTEMPT, RESP_RESOLVED_FAMILY_MASK,
    ResolvedFamily, validate_response_flags,
};
use cage_proto::proof::ServerProof;
use cage_proto::status::StatusCode;
use cage_proto::target::{MAX_TARGET_BLOCK_LEN, MIN_TARGET_BLOCK_LEN, TargetBlock};
use outbound::Target;
use ring::{
    aead::{CHACHA20_POLY1305, LessSafeKey, UnboundKey},
    hkdf,
};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-cage-wire-v1";
const AUTH_INFO_PREFIX: &[u8; 6] = b"CWIR1a";
const SETTINGS_INFO_PREFIX: &[u8; 6] = b"CWIR1p";
const EARLY_INFO_PREFIX: &[u8; 6] = b"CWIR1e";
pub const AUTH_LEN: usize = 36;
pub const AUTH_B64_LEN: usize = 48;
pub const MAX_STANDBY_PAD: u16 = 2048;
pub const MAX_INIT_DATA_LEN: usize = u16::MAX as usize;
pub const OPEN_RECORD_MIN: usize = OPEN_LEN;
pub const OPEN_RECORD_MAX: usize = OPEN_LEN + MAX_TARGET_BLOCK_LEN + u8::MAX as usize;
pub use cage_proto::auth_header::DEFAULT_AUTH_HEADER;
pub const DEFAULT_HANDSHAKE_PATH: &str = "/";

pub fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains('#')
        && path
            .parse::<http::uri::PathAndQuery>()
            .is_ok_and(|p| p.as_str() == path)
}
pub fn valid_auth_header(name: &str) -> bool {
    cage_proto::auth_header::Envelope::Wire.allows_auth_header(name)
}
const SETTINGS_BODY_LEN: usize = 14;
pub const SETTINGS_LEN: usize = SETTINGS_BODY_LEN + 16;
pub const OPEN_LEN: usize = 10;
pub const RESPONSE_LEN: usize = 17;
pub use cage_proto::flow::MAX_PRE_OPEN_BYTES as EARLY_BUDGET;
pub const MAX_DATA: usize = 262_144;
pub const FIN: u8 = 1;
pub const READY: u8 = 2;
pub const RETIRE: u8 = 3;
pub const ABORT: u8 = 4;
pub const CAP_REUSE: u16 = 1;
pub const REUSE: u16 = CAP_REUSE;
pub const CAP_UDP_FIXED: u16 = 8;
pub const UDP: u16 = CAP_UDP_FIXED;
pub const CAP_UDP_MULTI: u16 = 16;
pub const UDP_MULTI: u16 = CAP_UDP_MULTI;
pub const DRAINING: u8 = 1;
pub const UNKNOWN_REQUIRED: u16 = OPEN_REQUIRED_MASK & !OPEN_NO_REUSE;
pub const ESCALATE: [u8; 4] = 0xc0000000u32.to_be_bytes();

pub use cage_proto::crypto::{Key, xor_uuid};
use cage_proto::crypto::{
    derive, expand, open_auth_meta_in_place, seal_auth_meta_in_place, token_aad,
};

pub fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn uid_mask(binding: &Key, context: &[u8]) -> [u8; 16] {
    derive(binding, b"CWIR-v1-carrier-uid", &[context])
}

pub fn user_key(uuid: &[u8; 16], psk: &Key) -> Key {
    derive(psk, b"CWIR-v1-carrier-user", &[uuid])
}

pub fn context(service: &str, binding: &Key) -> Key {
    let mut buf = Vec::with_capacity(24 + 2 + service.len() + binding.len());
    buf.extend_from_slice(b"CWIR-v1-carrier-direct\0");
    cage_proto::crypto::put_lp(&mut buf, service.as_bytes()).expect("validated serviceId");
    buf.extend_from_slice(binding);
    cage_proto::crypto::sha256(&buf)
}

fn cipher(key: &Key) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("fixed key length"))
}

pub fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

pub fn encode_auth_b64(bytes: &[u8; AUTH_LEN]) -> String {
    BASE64URL.encode(bytes)
}

pub fn decode_auth_b64(input: &[u8]) -> Option<[u8; AUTH_LEN]> {
    if input.len() != AUTH_B64_LEN || !input.iter().all(|&b| is_b64url_byte(b)) {
        return None;
    }
    let decoded = BASE64URL.decode(input).ok()?;
    decoded.try_into().ok()
}

/// Extract a 36-byte AuthHeader from an HTTP header value.
/// For `authorization`, expects `Bearer <48B-b64url>` (case-insensitive scheme).
/// For custom headers, accepts either `<48B-b64url>` or `Bearer <48B-b64url>`.
pub fn parse_auth_header_value(header_name: &str, raw: &[u8]) -> Option<[u8; AUTH_LEN]> {
    cage_proto::auth_header::decode_fixed_auth_value(header_name, raw)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthMode {
    Standby = 0,
    Inline = 1,
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static AUTH_OPEN_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone)]
pub struct AuthProof {
    bytes: [u8; AUTH_LEN],
    settings_key: Key,
    early_key: Key,
}

impl AuthProof {
    pub fn new(
        uuid: &[u8; 16],
        user: &Key,
        binding: &Key,
        context: &Key,
        mode: AuthMode,
        pad_len: u16,
    ) -> io::Result<Self> {
        if (mode == AuthMode::Standby && pad_len > MAX_STANDBY_PAD)
            || (mode == AuthMode::Inline && pad_len != 0)
        {
            return Err(invalid("Cage Wire auth pad_len"));
        }
        let mask = uid_mask(binding, context);
        let masked = xor_uuid(uuid, &mask);
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, binding).extract(user);
        let auth_key = expand(&prk, &[AUTH_INFO_PREFIX, context]);
        let pad_bytes = pad_len.to_be_bytes();
        let mut meta = [1, mode as u8, pad_bytes[0], pad_bytes[1]];
        let tag = seal_auth_meta_in_place(&auth_key, &token_aad(context, &masked), &mut meta);
        let mut bytes = [0; AUTH_LEN];
        bytes[..16].copy_from_slice(&masked);
        bytes[16..20].copy_from_slice(&meta);
        bytes[20..].copy_from_slice(tag.as_ref());
        Ok(Self {
            bytes,
            settings_key: expand(&prk, &[SETTINGS_INFO_PREFIX, context]),
            early_key: expand(&prk, &[EARLY_INFO_PREFIX, context]),
        })
    }

    #[doc(hidden)]
    pub fn seal_raw_meta(
        uuid: &[u8; 16],
        user: &Key,
        binding: &Key,
        context: &Key,
        mut meta: [u8; 4],
    ) -> [u8; AUTH_LEN] {
        let mask = uid_mask(binding, context);
        let masked = xor_uuid(uuid, &mask);
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, binding).extract(user);
        let auth_key = expand(&prk, &[AUTH_INFO_PREFIX, context]);
        let tag = seal_auth_meta_in_place(&auth_key, &token_aad(context, &masked), &mut meta);
        let mut bytes = [0; AUTH_LEN];
        bytes[..16].copy_from_slice(&masked);
        bytes[16..20].copy_from_slice(&meta);
        bytes[20..].copy_from_slice(tag.as_ref());
        bytes
    }

    pub fn unmask_uuid(binding: &Key, context: &[u8], bytes: &[u8; AUTH_LEN]) -> [u8; 16] {
        let mask = uid_mask(binding, context);
        let masked: &[u8; 16] = bytes[..16].try_into().unwrap();
        xor_uuid(masked, &mask)
    }

    #[cfg(test)]
    pub(crate) fn derived_keys(&self) -> (&Key, &Key) {
        (&self.settings_key, &self.early_key)
    }

    pub fn verify(
        user: &Key,
        binding: &Key,
        context: &Key,
        bytes: [u8; AUTH_LEN],
    ) -> cage_proto::auth_header::AuthDecision<(AuthMode, u16, Self)> {
        use cage_proto::auth_header::AuthDecision;
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, binding).extract(user);
        let auth_key = expand(&prk, &[AUTH_INFO_PREFIX, context]);
        let Some(first) = bytes.first_chunk() else {
            return AuthDecision::Unrecognized;
        };
        let aad = token_aad(context, first);
        let Ok(mut encrypted) = <[u8; 20]>::try_from(&bytes[16..]) else {
            return AuthDecision::Unrecognized;
        };
        #[cfg(test)]
        AUTH_OPEN_ATTEMPTS.with(|count| count.set(count.get() + 1));
        let Some(meta) = open_auth_meta_in_place(&auth_key, &aad, &mut encrypted) else {
            return AuthDecision::Unrecognized;
        };
        if meta[0] != 1 {
            return AuthDecision::RecognizedInvalid;
        }
        let pad_len = u16::from_be_bytes([meta[2], meta[3]]);
        let mode = match meta[1] {
            0 if pad_len <= MAX_STANDBY_PAD => AuthMode::Standby,
            1 if pad_len == 0 => AuthMode::Inline,
            _ => return AuthDecision::RecognizedInvalid,
        };
        AuthDecision::Accepted((
            mode,
            pad_len,
            Self {
                bytes,
                settings_key: expand(&prk, &[SETTINGS_INFO_PREFIX, context]),
                early_key: expand(&prk, &[EARLY_INFO_PREFIX, context]),
            },
        ))
    }

    pub fn bytes(&self) -> &[u8; AUTH_LEN] {
        &self.bytes
    }

    pub fn encode_b64(&self) -> String {
        encode_auth_b64(&self.bytes)
    }

    pub fn encode_http_envelope(&self, host: &str, path: &str, auth_header: &str) -> Vec<u8> {
        self.encode_http_envelope_with_fingerprint(host, path, auth_header, None)
    }

    pub fn encode_http_envelope_with_fingerprint(
        &self,
        host: &str,
        path: &str,
        auth_header: &str,
        fingerprint: Option<&str>,
    ) -> Vec<u8> {
        let header_value = cage_proto::auth_header::encode_auth_token(auth_header, &self.bytes);
        let user_agent = cage_proto::auth_header::browser_user_agent(fingerprint);
        let mut out = String::with_capacity(
            192 + host.len() + path.len() + auth_header.len() + user_agent.len(),
        );
        out.push_str("GET ");
        out.push_str(path);
        out.push_str(" HTTP/1.1\r\nHost: ");
        out.push_str(host);
        out.push_str("\r\n");
        cage_proto::auth_header::append_http1_defaults(&mut out, auth_header, user_agent, None);
        if cage_proto::auth_header::uses_bearer(auth_header) {
            out.push_str("Authorization: ");
        } else {
            out.push_str(auth_header);
            out.push_str(": ");
        }
        out.push_str(&header_value);
        out.push_str("\r\n\r\n");
        out.into_bytes()
    }

    pub(crate) fn records(&self, context: &Key) -> crate::early::Records {
        crate::early::Records::new(cipher(&self.early_key), context, &self.bytes)
    }

    fn tag(&self, body: &[u8]) -> ServerProof {
        ServerProof::calculate(&self.settings_key, &self.bytes, body)
    }

    pub fn settings(
        &self,
        settings: CarrierSettings,
        mode: AuthMode,
    ) -> io::Result<[u8; SETTINGS_LEN]> {
        settings.validate(mode)?;
        if settings.flags & !DRAINING != 0
            || settings.capabilities & !(REUSE | CAP_SERVER_TELEMETRY | UDP | UDP_MULTI) != 0
        {
            return Err(invalid("Cage Wire settings fields"));
        }
        let mut bytes = [0; SETTINGS_LEN];
        bytes[0] = 1;
        bytes[1] = settings.flags;
        bytes[2..4].copy_from_slice(&settings.capabilities.to_be_bytes());
        bytes[4..6].copy_from_slice(&settings.ttl.to_be_bytes());
        bytes[6..8].copy_from_slice(&settings.max_flows.to_be_bytes());
        bytes[8..12].copy_from_slice(&settings.max_age.to_be_bytes());
        bytes[12..14].copy_from_slice(&settings.pad_len.to_be_bytes());
        let tag = self.tag(&bytes[..SETTINGS_BODY_LEN]);
        bytes[SETTINGS_BODY_LEN..].copy_from_slice(tag.bytes());
        Ok(bytes)
    }

    pub fn parse_settings(
        &self,
        bytes: [u8; SETTINGS_LEN],
        mode: AuthMode,
    ) -> io::Result<CarrierSettings> {
        let tag = self.tag(&bytes[..SETTINGS_BODY_LEN]);
        if !tag.verify(&bytes[SETTINGS_BODY_LEN..]) {
            return Err(invalid("Cage Wire settings proof"));
        }
        if bytes[0] != 1 {
            return Err(invalid("Cage Wire settings version"));
        }
        let settings = CarrierSettings {
            flags: bytes[1],
            capabilities: u16::from_be_bytes(bytes[2..4].try_into().unwrap()),
            ttl: u16::from_be_bytes(bytes[4..6].try_into().unwrap()),
            max_flows: u16::from_be_bytes(bytes[6..8].try_into().unwrap()),
            max_age: u32::from_be_bytes(bytes[8..12].try_into().unwrap()),
            pad_len: u16::from_be_bytes(bytes[12..14].try_into().unwrap()),
        };
        settings.validate(mode)?;
        Ok(settings)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrierSettings {
    pub flags: u8,
    pub capabilities: u16,
    pub ttl: u16,
    pub max_flows: u16,
    pub max_age: u32,
    pub pad_len: u16,
}

impl CarrierSettings {
    fn validate(self, _mode: AuthMode) -> io::Result<()> {
        if self.flags & 0x0e != 0
            || self.pad_len > MAX_STANDBY_PAD
            || self.max_flows == 0
            || self.max_age == 0
            || u32::from(self.ttl) > self.max_age
            || self.capabilities & REUSE != 0 && (self.ttl == 0 || self.max_flows < 2)
            || self.flags & DRAINING != 0 && self.capabilities & REUSE != 0
            || self.flags & DRAINING != 0 && self.ttl != 0
        {
            return Err(invalid("Cage Wire settings fields"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct OpenRequest {
    pub seq: u32,
    pub mode: FlowMode,
    pub pad_len: u8,
    pub flags: u16,
    pub target: Option<Target>,
}

#[derive(Clone, Debug)]
pub(crate) enum ParsedOpen {
    Known(OpenRequest),
    UnsupportedMode {
        seq: u32,
        raw_mode: u8,
        pad_len: u8,
        flags: u16,
    },
}

impl ParsedOpen {
    pub(crate) fn decode_initial(bytes: &[u8]) -> io::Result<Self> {
        let (header, target) = bytes
            .split_first_chunk::<OPEN_LEN>()
            .ok_or_else(|| invalid("truncated initial OPEN"))?;
        OpenHeader::decode(header, 1)?.with_parsed_target(target)
    }

    pub(crate) fn known_mode(&self) -> Option<FlowMode> {
        match self {
            Self::Known(open) => Some(open.mode),
            Self::UnsupportedMode { .. } => None,
        }
    }
}

impl OpenRequest {
    #[cfg(test)]
    pub(crate) fn decode_initial(bytes: &[u8]) -> io::Result<Self> {
        match ParsedOpen::decode_initial(bytes)? {
            ParsedOpen::Known(open) => Ok(open),
            ParsedOpen::UnsupportedMode { .. } => Err(invalid("Cage Wire OPEN mode")),
        }
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.seq == 0
            || self.flags & !(OPEN_FLOW_TRAILER | OPEN_NO_REUSE) != 0
            || (self.mode != FlowMode::TcpChunked && self.flags != 0)
        {
            return Err(invalid("Cage Wire OPEN flags"));
        }
        let target = match (self.mode, &self.target) {
            (FlowMode::UdpMulti, None) => None,
            (FlowMode::UdpMulti, Some(_)) | (_, None) => {
                return Err(invalid("Cage Wire OPEN target"));
            }
            (_, Some(t)) => Some(TargetBlock::from_input(&t.host, t.port)?),
        };
        let target_len = target.as_ref().map_or(0, TargetBlock::encoded_len);
        let mut out = Vec::with_capacity(OPEN_LEN + target_len + usize::from(self.pad_len));
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.push(self.mode as u8);
        out.push(self.pad_len);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&(target_len as u16).to_be_bytes());
        if let Some(target) = target {
            target.encode(&mut out);
        }
        out.resize(out.len() + usize::from(self.pad_len), 0);
        Ok(out)
    }

    pub async fn read_header<R: AsyncRead + Unpin + ?Sized>(
        reader: &mut R,
        seq: u32,
    ) -> io::Result<OpenHeader> {
        let mut header = [0; OPEN_LEN];
        reader.read_exact(&mut header).await?;
        OpenHeader::decode(&header, seq)
    }
}

pub struct OpenHeader {
    pub seq: u32,
    pub raw_mode: u8,
    pub mode: Option<FlowMode>,
    pub pad_len: u8,
    pub flags: u16,
    len: usize,
}

impl OpenHeader {
    fn decode(header: &[u8; OPEN_LEN], seq: u32) -> io::Result<Self> {
        let got = u32::from_be_bytes(header[..4].try_into().unwrap());
        let raw_mode = header[4];
        let mode = FlowMode::from_u8(raw_mode);
        let pad_len = header[5];
        // Keep all required bits for pre-admission checks. Unknown hints never affect parsing.
        let flags = u16::from_be_bytes([header[6], header[7]])
            & (OPEN_REQUIRED_MASK
                | if mode == Some(FlowMode::TcpChunked) {
                    OPEN_FLOW_TRAILER
                } else {
                    0
                });
        let len = usize::from(u16::from_be_bytes([header[8], header[9]]));
        let len_valid = match mode {
            Some(FlowMode::UdpMulti) => len == 0,
            Some(_) => (MIN_TARGET_BLOCK_LEN..=MAX_TARGET_BLOCK_LEN).contains(&len),
            None => len <= MAX_TARGET_BLOCK_LEN,
        };
        if got != seq
            || seq == 0
            || mode.is_some_and(|m| m != FlowMode::TcpChunked) && flags & OPEN_NO_REUSE != 0
            || !len_valid
        {
            return Err(invalid("Cage Wire OPEN header"));
        }
        Ok(Self {
            seq,
            raw_mode,
            mode,
            flags,
            pad_len,
            len,
        })
    }

    fn with_parsed_target(&self, bytes: &[u8]) -> io::Result<ParsedOpen> {
        if bytes.len() != self.remaining_len() {
            return Err(invalid("Cage Wire OPEN target length mismatch"));
        }
        let Some(mode) = self.mode else {
            return Ok(ParsedOpen::UnsupportedMode {
                seq: self.seq,
                raw_mode: self.raw_mode,
                pad_len: self.pad_len,
                flags: self.flags,
            });
        };
        let target = if mode == FlowMode::UdpMulti {
            None
        } else {
            let (host, port) = TargetBlock::decode(&bytes[..self.len])?.into_parts();
            Some(Target { host, port })
        };
        Ok(ParsedOpen::Known(OpenRequest {
            seq: self.seq,
            mode,
            flags: self.flags,
            pad_len: self.pad_len,
            target,
        }))
    }

    pub fn from_open(open: &OpenRequest) -> Self {
        Self {
            seq: open.seq,
            raw_mode: open.mode as u8,
            mode: Some(open.mode),
            flags: open.flags,
            pad_len: open.pad_len,
            len: 0,
        }
    }

    pub(crate) fn from_parsed(parsed: &ParsedOpen) -> Self {
        match parsed {
            ParsedOpen::Known(open) => Self::from_open(open),
            ParsedOpen::UnsupportedMode {
                seq,
                raw_mode,
                pad_len,
                flags,
            } => Self {
                seq: *seq,
                raw_mode: *raw_mode,
                mode: None,
                flags: *flags,
                pad_len: *pad_len,
                len: 0,
            },
        }
    }

    pub(crate) fn remaining_len(&self) -> usize {
        self.len + usize::from(self.pad_len)
    }

    pub(crate) async fn read_parsed<R: AsyncRead + Unpin + ?Sized>(
        &self,
        reader: &mut R,
    ) -> io::Result<ParsedOpen> {
        let mut bytes = [0; MAX_TARGET_BLOCK_LEN + u8::MAX as usize];
        let target = &mut bytes[..self.remaining_len()];
        reader.read_exact(target).await?;
        self.with_parsed_target(target)
    }

    pub async fn read_target<R: AsyncRead + Unpin + ?Sized>(
        self,
        reader: &mut R,
    ) -> io::Result<OpenRequest> {
        match self.read_parsed(reader).await? {
            ParsedOpen::Known(open) => Ok(open),
            ParsedOpen::UnsupportedMode { .. } => Err(invalid("Cage Wire OPEN mode")),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OpenResponse {
    pub seq: u32,
    pub status: u8,
    pub flags: u16,
    pub dns_us: u32,
    pub connect_us: u32,
    pub load: u8,
    pub pad_len: u8,
}

impl OpenResponse {
    pub fn encode(self) -> [u8; RESPONSE_LEN] {
        let mut b = [0; RESPONSE_LEN];
        b[..4].copy_from_slice(&self.seq.to_be_bytes());
        b[4] = self.status;
        b[5] = self.pad_len;
        b[6..8].copy_from_slice(&self.flags.to_be_bytes());
        b[8..12].copy_from_slice(&self.dns_us.to_be_bytes());
        b[12..16].copy_from_slice(&self.connect_us.to_be_bytes());
        b[16] = self.load;
        b
    }

    pub async fn write<W: AsyncWrite + Unpin + ?Sized>(self, writer: &mut W) -> io::Result<()> {
        let mut buf = [0u8; RESPONSE_LEN + u8::MAX as usize];
        buf[..RESPONSE_LEN].copy_from_slice(&self.encode());
        let total = RESPONSE_LEN + usize::from(self.pad_len);
        writer.write_all(&buf[..total]).await
    }

    pub async fn read<R: AsyncRead + Unpin + ?Sized>(
        reader: &mut R,
        open: &OpenRequest,
        settings: CarrierSettings,
    ) -> io::Result<Self> {
        let mut b = [0; RESPONSE_LEN];
        reader.read_exact(&mut b).await?;
        let response = Self {
            seq: u32::from_be_bytes(b[..4].try_into().unwrap()),
            status: b[4],
            flags: u16::from_be_bytes([b[6], b[7]]),
            dns_us: u32::from_be_bytes(b[8..12].try_into().unwrap()),
            connect_us: u32::from_be_bytes(b[12..16].try_into().unwrap()),
            load: b[16],
            pad_len: b[5],
        };
        response.validate(open, settings)?;
        if response.pad_len != 0 {
            reader
                .read_exact(&mut [0; 255][..usize::from(response.pad_len)])
                .await?;
        }
        Ok(response)
    }

    pub(crate) fn validate(self, open: &OpenRequest, settings: CarrierSettings) -> io::Result<()> {
        let response = self;
        if response.status != 0 {
            StatusCode::from(response.status).validate_open_error()?;
        }
        let (flags, _) = validate_response_flags(
            response.status,
            response.flags,
            RESP_FLOW_TRAILER_ACK | RESP_LOAD_VALID,
        )?;
        if response.seq != open.seq
            || response.status == 0 && open.flags & UNKNOWN_REQUIRED != 0
            || response.status == 0 && settings.flags & DRAINING != 0
            || response.status == 0
                && open.mode == FlowMode::UdpFixed
                && settings.capabilities & CAP_UDP_FIXED == 0
            || response.status == 0
                && open.mode == FlowMode::UdpMulti
                && settings.capabilities & CAP_UDP_MULTI == 0
            || response.status != 0 && flags & RESP_FLOW_TRAILER_ACK != 0
            || flags & RESP_FLOW_TRAILER_ACK != 0
                && (open.mode != FlowMode::TcpChunked
                    || open.flags & OPEN_FLOW_TRAILER == 0
                    || settings.capabilities & CAP_FLOW_TRAILER == 0)
            || flags & RESP_LOAD_VALID == 0 && response.load != 0
        {
            return Err(invalid("Cage Wire OPEN response"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Data(usize),
    Padded { data: usize, pad: usize },
    Control { opcode: u8, flags: u8, len: usize },
    Escalate,
}

impl Block {
    pub fn decode(bytes: [u8; 4]) -> io::Result<Self> {
        let word = u32::from_be_bytes(bytes);
        let param = word & 0x3fff_ffff;
        let len = param as usize;
        match word >> 30 {
            0 if (1..=MAX_DATA).contains(&len) => Ok(Self::Data(len)),
            1 => {
                let data = len >> 15;
                let pad = len & 0x7fff;
                if !(1..=16_384).contains(&data) || pad > 2048 {
                    return Err(invalid("Cage Wire PADDED length"));
                }
                Ok(Self::Padded { data, pad })
            }
            2 => {
                let opcode = (param >> 22) as u8;
                let flags = ((param >> 16) & 63) as u8;
                let len = (param & 0xffff) as usize;
                let valid = match opcode {
                    FIN => flags == 0 && len <= crate::flow_trailer::MAX_LEN,
                    READY => flags == 0 && len == 2,
                    RETIRE | ABORT => flags == 0 && len == 1,
                    _ => false,
                };
                if !valid {
                    return Err(invalid("Cage Wire CONTROL header"));
                }
                Ok(Self::Control { opcode, flags, len })
            }
            3 if param == 0 => Ok(Self::Escalate),
            _ => Err(invalid("Cage Wire block header")),
        }
    }
}

pub fn control(opcode: u8, flags: u8, body: &[u8]) -> Vec<u8> {
    let word =
        (2u32 << 30) | (u32::from(opcode) << 22) | (u32::from(flags) << 16) | body.len() as u32;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&word.to_be_bytes());
    out.extend_from_slice(body);
    out
}

pub async fn write_control<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    opcode: u8,
    flags: u8,
    body: &[u8],
) -> io::Result<()> {
    writer.write_all(&control(opcode, flags, body)).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|v| format!("{v:02x}")).collect()
    }

    #[test]
    fn custom_auth_replaces_conflicting_http_defaults() {
        let proof =
            AuthProof::new(&[7; 16], &[1; 32], &[2; 32], &[3; 32], AuthMode::Inline, 0).unwrap();
        for name in ["uSeR-aGeNt", "ACCEPT", "accept-language", "Cache-Control"] {
            let request = proof.encode_http_envelope("example.com", "/", name);
            let (_, _, headers) = crate::carrier::parse_http_head(&request).unwrap().unwrap();
            let token = cage_proto::auth_header::extract_fixed_auth_token(&headers, name);
            assert_eq!(token.as_ref(), Some(proof.bytes()), "{name}");
        }
    }

    #[test]
    fn auth_and_settings_are_bound_to_identity_channel_and_request() {
        let uuid = [7; 16];
        let psk = [9; 32];
        let binding = [2; 32];
        let user = user_key(&uuid, &psk);
        let ctx = context("test", &binding);
        let client = AuthProof::new(&uuid, &user, &binding, &ctx, AuthMode::Inline, 0).unwrap();
        assert_eq!(
            hex(&uid_mask(&binding, &ctx)),
            "e8f70f2089fe4da7d8368fea1a8d3212"
        );
        assert_eq!(
            hex(&client.bytes()[..16]),
            "eff008278ef94aa0df3188ed1d8a3515"
        );
        assert_eq!(
            hex(client.bytes()),
            "eff008278ef94aa0df3188ed1d8a3515b72a8a4e1f1f523465595d52fa77d8e1a1ce4078"
        );
        assert_eq!(
            client.encode_b64(),
            "7_AIJ475SqDfMYjtHYo1Fbcqik4fH1I0ZVldUvp32OGhzkB4"
        );
        assert_eq!(
            decode_auth_b64(client.encode_b64().as_bytes()).unwrap(),
            *client.bytes()
        );
        assert_eq!(AuthProof::unmask_uuid(&binding, &ctx, client.bytes()), uuid);

        let cage_proto::auth_header::AuthDecision::Accepted((mode, pad_len, server)) =
            AuthProof::verify(&user, &binding, &ctx, *client.bytes())
        else {
            panic!("expected accepted AuthProof");
        };
        assert_eq!(mode, AuthMode::Inline);
        assert_eq!(pad_len, 0);

        let settings = CarrierSettings {
            flags: 0,
            capabilities: REUSE,
            ttl: 75,
            max_flows: 128,
            max_age: 900,
            pad_len: 0,
        };
        let mut bytes = server.settings(settings, mode).unwrap();
        assert_eq!(
            hex(&bytes),
            "01000001004b0080000003840000e2bdbed29447631a3b70b21404d7ba8b"
        );
        assert_eq!(bytes[0], 1);
        assert_eq!(client.parse_settings(bytes, mode).unwrap(), settings);

        for (pad_len, expected) in [
            (
                64,
                "01000001004b008000000384004088ce96e9ef2d4d7d0006930eee067a3f",
            ),
            (
                2048,
                "01000001004b0080000003840800f98d6b8e5fbbd7986ab0050d63455c2f",
            ),
        ] {
            assert_eq!(
                hex(&server
                    .settings(
                        CarrierSettings {
                            pad_len,
                            ..settings
                        },
                        mode
                    )
                    .unwrap()),
                expected
            );
        }
        let mut future = bytes;
        future[1] = 0x80;
        future[2] |= 0x80;
        let tag = server.tag(&future[..SETTINGS_BODY_LEN]);
        future[SETTINGS_BODY_LEN..].copy_from_slice(tag.bytes());
        assert!(client.parse_settings(future, mode).is_ok());
        future[1] |= 0x02;
        let tag = server.tag(&future[..SETTINGS_BODY_LEN]);
        future[SETTINGS_BODY_LEN..].copy_from_slice(tag.bytes());
        assert!(client.parse_settings(future, mode).is_err());
        assert!(validate_trailer(&[0x05, 0x01, 0x80, 0x7e, 0x01, 0x61], true).is_ok());
        assert!(validate_trailer(&[0x05, 0x01, 0x80, 0xff, 0x01, 0x61], true).is_err());
        for (code, kind) in [
            (0x06, io::ErrorKind::ConnectionAborted),
            (0x14, io::ErrorKind::PermissionDenied),
            (0x22, io::ErrorKind::Unsupported),
            (0x30, io::ErrorKind::Interrupted),
            (0x80, io::ErrorKind::Other),
        ] {
            assert_eq!(Status::rejection(code).unwrap().2, kind);
        }

        // Separately encrypted initial OPEN + initial payload vectors.
        let open = OpenRequest {
            pad_len: 0,
            seq: 1,
            mode: FlowMode::TcpChunked,
            flags: 0,
            target: Some(Target {
                host: "1.1.1.1".into(),
                port: 443,
            }),
        };
        let mut tx = client.records(&ctx);
        let mut rx = server.records(&ctx);
        for (plain, expected) in [
            (
                open.encode().unwrap(),
                "0011628e41a3db9233d6d31a97e1b10c97417d3a4c8e85f2306fafda7d2ec6b8f7b22e",
            ),
            (
                b"\0\0\0\x05hello".to_vec(),
                "00092744f3647fdce002be4671c168c3394a492e1e7e44f1426df9",
            ),
            (
                b"\0\0\0\x05world".to_vec(),
                "00095b626354ada85d3c09d3d12f595de09787d9fbda2ba1e8205f",
            ),
            (vec![], "0000858443a21c66d279e683f61d9bd803bb"),
        ] {
            let mut record = Vec::new();
            tx.seal(&plain, &mut record).unwrap();
            assert_eq!(hex(&record), expected);
            let mut body = record[2..].to_vec();
            rx.open(&mut body).unwrap();
            assert_eq!(body, plain);
            let mut tampered = record[2..].to_vec();
            tampered[0] ^= 1;
            assert!(server.records(&ctx).open(&mut tampered).is_err());
        }
        assert!(tx.seal(&[], &mut Vec::new()).is_err());

        // §9.1.4 uses a different exporter from the AEAD_END vector.
        let early_binding = [4; 32];
        let early_ctx = context("test", &early_binding);
        let proof = AuthProof::new(
            &uuid,
            &user,
            &early_binding,
            &early_ctx,
            AuthMode::Inline,
            0,
        )
        .unwrap();
        let mut records = proof.records(&early_ctx);
        let mut wire = Vec::new();
        records.seal(&open.encode().unwrap(), &mut wire).unwrap();
        records.seal(b"\0\0\0\x05hello", &mut wire).unwrap();
        records.seal_fin(&mut wire).unwrap();
        assert_eq!(
            hex(&wire),
            concat!(
                "00114f7a77c9e2ac82e7ef2ae56d6e1c81c2969e2919847098f782e0f40e5cf33ec1f2",
                "00095a92e206654d44f80fdfea5aa110b2e943750815fdfb8171e4",
                "00041937d811aeea7bfbc8a397ddb9bcde45f49e5d2f"
            )
        );
        assert!(records.seal(&[], &mut wire).is_err());

        // Negative checks.
        let mut wrong_version = bytes;
        wrong_version[0] = 2;
        let tag = client.tag(&wrong_version[..SETTINGS_BODY_LEN]);
        wrong_version[SETTINGS_BODY_LEN..].copy_from_slice(tag.bytes());
        assert!(client.parse_settings(wrong_version, mode).is_err());
        bytes[4] ^= 1;
        assert!(client.parse_settings(bytes, mode).is_err());
        assert_eq!(
            AuthProof::verify(
                &user,
                &binding,
                &context("other", &binding),
                *client.bytes()
            )
            .map(|_| ()),
            cage_proto::auth_header::AuthDecision::Unrecognized
        );
        let other_binding = [3; 32];
        assert_eq!(
            AuthProof::verify(
                &user,
                &other_binding,
                &context("test", &other_binding),
                *client.bytes()
            )
            .map(|_| ()),
            cage_proto::auth_header::AuthDecision::Unrecognized
        );
        let mut bad_masked = *client.bytes();
        bad_masked[0] ^= 1;
        assert_eq!(
            AuthProof::verify(&user, &binding, &ctx, bad_masked).map(|_| ()),
            cage_proto::auth_header::AuthDecision::Unrecognized
        );
    }

    #[tokio::test]
    async fn response_flags_padding_and_proxy_evidence_are_independent() {
        let settings = CarrierSettings {
            flags: 0,
            capabilities: 0,
            ttl: 0,
            max_flows: 1,
            max_age: 10,
            pad_len: 0,
        };
        let open = OpenRequest {
            seq: 1,
            mode: FlowMode::Tcp,
            pad_len: 0,
            flags: 0,
            target: Some(Target {
                host: "nas".into(),
                port: 53,
            }),
        };
        let reply = OpenResponse {
            seq: 1,
            status: 0x40,
            flags: NO_TARGET_ATTEMPT,
            dns_us: u32::MAX,
            connect_us: u32::MAX,
            load: 0,
            pad_len: 0,
        };
        assert_eq!(hex(&reply.encode()), "0000000140000020ffffffffffffffff00");
        for (flags, valid) in [
            (0x0040, false),
            (0x0800, false),
            (0x1000, true),
            (0xf020, true),
        ] {
            let b = OpenResponse { flags, ..reply }.encode();
            assert_eq!(
                OpenResponse::read(&mut b.as_slice(), &open, settings)
                    .await
                    .is_ok(),
                valid
            );
        }
        let mut bytes = OpenResponse {
            pad_len: 2,
            ..reply
        }
        .encode()
        .to_vec();
        bytes.push(0xaa);
        assert!(
            OpenResponse::read(&mut bytes.as_slice(), &open, settings)
                .await
                .is_err()
        );
        bytes.extend_from_slice(&[0xbb, 0xcc]);
        let mut r = bytes.as_slice();
        assert_eq!(
            OpenResponse::read(&mut r, &open, settings)
                .await
                .unwrap()
                .flags,
            NO_TARGET_ATTEMPT
        );
        assert_eq!(r, &[0xcc]);
    }

    #[test]
    fn udp_multi_open_has_no_target_and_honors_optional_flags() {
        let bytes = [0, 0, 0, 1, 3, 0, 0, 0, 0, 0];
        let mut open = OpenRequest::decode_initial(&bytes).unwrap();
        assert_eq!(open.mode, Mode::UdpMulti);
        assert_eq!(open.target, None);
        assert_eq!(open.encode().unwrap(), bytes);
        let mut hinted = bytes;
        hinted[7] = 0xff;
        assert_eq!(OpenRequest::decode_initial(&hinted).unwrap().flags, 0);
        let padded = [0, 0, 0, 1, 3, 3, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc];
        let ctx = context("test", &[3; 32]);
        let proof = AuthProof::new(
            &[7; 16],
            &user_key(&[7; 16], &[9; 32]),
            &[3; 32],
            &ctx,
            AuthMode::Inline,
            0,
        )
        .unwrap();
        let mut wire = Vec::new();
        let mut records = proof.records(&ctx);
        records.seal(&padded, &mut wire).unwrap();
        assert_eq!(
            hex(&wire),
            "000db722cf159bfa45a1e15e2c459c0c511fbf4064b27c312952c2fbd0cf25"
        );
        let mut frame = Vec::new();
        crate::udp::encode_frame(
            &mut frame,
            Some(TargetBlock::from_input("1.1.1.1", 53).unwrap()),
            &[0xab, 0xcd],
        );
        assert_eq!(hex(&frame), "000201010101010035abcd");
        wire.clear();
        records.seal(&frame, &mut wire).unwrap();
        assert_eq!(
            hex(&wire),
            "000ba48afeed4ece8d6222eca6cfebb37323514a1f266b6ef97dce9d76"
        );
        assert_eq!(OpenRequest::decode_initial(&padded).unwrap().pad_len, 3);
        assert!(OpenRequest::decode_initial(&padded[..12]).is_err());
        assert!(OpenRequest::decode_initial(&padded[..10]).is_err());
        open.target = Some(Target {
            host: "example.com".into(),
            port: 53,
        });
        assert!(open.encode().is_err());
        for (mode, flags, len) in [(0, 0, 3), (2, 0, 0), (2, 0, 4), (3, 1, 0), (3, 0, 7)] {
            let header = [0, 0, 0, 1, mode, 0, flags, 0, 0, len];
            assert!(OpenHeader::decode(&header, 1).is_err());
        }
        for len in [0u16, 1, 4, 257] {
            let len_be = len.to_be_bytes();
            let header = [0, 0, 0, 1, 0x05, 0, 0, 0, len_be[0], len_be[1]];
            assert!(OpenHeader::decode(&header, 1).is_ok());
        }
        let over = 258u16.to_be_bytes();
        assert!(OpenHeader::decode(&[0, 0, 0, 1, 0x05, 0, 0, 0, over[0], over[1]], 1).is_err());
    }

    #[tokio::test]
    async fn open_uses_canonical_target_bytes_and_enforces_the_declared_length() {
        let mut open = OpenRequest {
            pad_len: 0,
            seq: 1,
            mode: FlowMode::TcpChunked,
            flags: 0,
            target: Some(Target {
                host: "Nas.".into(),
                port: 53,
            }),
        };
        let bytes = open.encode().unwrap();
        assert_eq!(&bytes, b"\0\0\0\x01\0\0\0\0\0\x07\x02\x03nas\0\x35");
        let mut trailing = bytes.clone();
        trailing[9] += 1;
        trailing.push(0);
        let mut reader = trailing.as_slice();
        let header = OpenRequest::read_header(&mut reader, 1).await.unwrap();
        assert!(header.read_target(&mut reader).await.is_err());

        open.target.as_mut().unwrap().host = [63, 63, 63, 61].map(|n| "a".repeat(n)).join(".");
        open.pad_len = 255;
        let mut longest = open.encode().unwrap();
        assert_eq!(longest.len(), 522);
        assert_eq!(
            OpenRequest::decode_initial(&longest).unwrap().target,
            open.target
        );
        let mut source = longest.as_slice();
        assert_eq!(
            OpenRequest::read_header(&mut source, 1)
                .await
                .unwrap()
                .read_target(&mut source)
                .await
                .unwrap()
                .pad_len,
            255
        );
        assert!(source.is_empty());
        assert_eq!(&longest[8..12], &[1, 1, 2, 253]);
        longest[9] += 1;
        assert!(
            OpenRequest::read_header(&mut longest.as_slice(), 1)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn target_and_header_roundtrip_and_bounds() {
        for host in ["127.0.0.1", "::1", "example.test"] {
            let open = OpenRequest {
                pad_len: 0,
                seq: 1,
                mode: FlowMode::TcpChunked,
                flags: 0,
                target: Some(Target {
                    host: host.into(),
                    port: 443,
                }),
            };
            let bytes = open.encode().unwrap();
            let mut reader = bytes.as_slice();
            let decoded = OpenRequest::read_header(&mut reader, 1)
                .await
                .unwrap()
                .read_target(&mut reader)
                .await
                .unwrap();
            assert_eq!(decoded.target, open.target);
            assert!(reader.is_empty());
        }
        assert!(Block::decode([0x80, 0x41, 0, 2]).is_err());
        assert!(Block::decode([0x80, 0x42, 0, 1]).is_err());
        assert_eq!(Block::decode(ESCALATE).unwrap(), Block::Escalate);
        assert!(Block::decode([0; 4]).is_err());
        assert!(Block::decode([0x80, 0x80, 0, 3]).is_err());
    }

    #[tokio::test]
    async fn udp_padded_rfc_section_9_1_5_vectors() {
        use crate::udp::{Association, encode_frame, encode_padded_frame_with_bytes};
        use outbound::Datagrams as _;

        let ip = || TargetBlock::from_input("1.1.1.1", 53).unwrap();
        let nas = TargetBlock::from_input("nas", 53).unwrap();

        // Standalone ordinary and padded UDP frame vectors (§9.1.5).
        let mut frame = Vec::new();
        encode_frame(&mut frame, None, &[0xab, 0xcd]);
        assert_eq!(hex(&frame), "0002abcd");

        encode_padded_frame_with_bytes(&mut frame, None, &[0xab, 0xcd], &[0, 0, 0, 0]).unwrap();
        assert_eq!(hex(&frame), "fffe00040002abcd00000000");

        encode_padded_frame_with_bytes(&mut frame, None, &[], &[0xaa, 0xbb]).unwrap();
        assert_eq!(hex(&frame), "fffe00020000aabb");

        encode_padded_frame_with_bytes(&mut frame, Some(ip()), &[0xab, 0xcd], &[0, 0, 0]).unwrap();
        let rec1_plain = frame.clone();
        assert_eq!(hex(&rec1_plain), "fffe0003000201010101010035abcd000000");

        encode_padded_frame_with_bytes(&mut frame, Some(ip()), &[], &[0x55]).unwrap();
        let empty_padded_multi = frame.clone();
        assert_eq!(hex(&empty_padded_multi), "fffe000100000101010101003555");

        // Independent INITIAL_OPEN protected record sequence with tls_exporter_32B = 0x05 * 32.
        let uuid = [7; 16];
        let psk = [9; 32];
        let binding = [5; 32];
        let user = user_key(&uuid, &psk);
        let ctx = context("test", &binding);
        assert_eq!(
            hex(&ctx),
            "1a459f91c65bc68e104de5a1f2cece5408e02b4792b63f37e1d5c2fe8c3da51f"
        );
        let proof = AuthProof::new(&uuid, &user, &binding, &ctx, AuthMode::Inline, 0).unwrap();
        assert_eq!(
            hex(proof.bytes()),
            "1bfd17db1f338f146e77740668ec6bf442b52f6995ab86b441a1c9b6acc161df2287a3cf"
        );
        let settings = CarrierSettings {
            flags: 0,
            capabilities: UDP | UDP_MULTI,
            ttl: 75,
            max_flows: 128,
            max_age: 900,
            pad_len: 0,
        };
        assert_eq!(
            hex(&proof.settings(settings, AuthMode::Inline).unwrap()),
            "01000018004b00800000038400008d04f4d9bcb227dc4f92bbb7f39f5f29"
        );

        let open = OpenRequest {
            seq: 1,
            mode: FlowMode::UdpMulti,
            pad_len: 0,
            flags: 0,
            target: None,
        };
        let open_plain = open.encode().unwrap();
        assert_eq!(hex(&open_plain), "00000001030000000000");

        let mut ord_empty_nas = Vec::new();
        encode_frame(&mut ord_empty_nas, Some(nas), &[]);
        let mut rec2_plain = ord_empty_nas;
        rec2_plain.extend_from_slice(&empty_padded_multi);
        assert_eq!(
            hex(&rec2_plain),
            "000002036e61730035fffe000100000101010101003555"
        );

        let mut tx = proof.records(&ctx);
        let mut rx = proof.records(&ctx);
        let mut wire = Vec::new();
        for (plain, expected) in [
            (
                open_plain.as_slice(),
                "000a1c16fde952b2fbf4bebcfcb09609080e309da9180dc9a476aa6f",
            ),
            (
                rec1_plain.as_slice(),
                "0012cbbf28f646304dea89e01b43dc52cba51f3bee13157e1634cded68e64a49bfe816a5",
            ),
            (
                rec2_plain.as_slice(),
                "00172d0bcef25c8cb94f81e50b24c9df7b7e6fff1f928bb47e9ec09fcaee46ae9bca34d455141bd7d0",
            ),
            (
                &[][..],
                "00000fc529c034d6d47564ec849edbad5af5",
            ),
        ] {
            let mut rec = Vec::new();
            tx.seal(plain, &mut rec).unwrap();
            assert_eq!(hex(&rec), expected);
            if plain != open_plain.as_slice() {
                wire.extend_from_slice(&rec);
            } else {
                let mut body = rec[2..].to_vec();
                rx.open(&mut body).unwrap();
                assert_eq!(body, plain);
            }
        }
        // Post-AEAD_END 4th datagram (still within first 8 datagrams, padded).
        encode_padded_frame_with_bytes(&mut frame, Some(ip()), &[0x42], &[0, 0]).unwrap();
        assert_eq!(hex(&frame), "fffe0002000101010101010035420000");
        wire.extend_from_slice(&frame);

        let reader = crate::early::wrap(Box::new(std::io::Cursor::new(wire)), rx, FlowMode::UdpMulti);
        let addr = "127.0.0.1:1234".parse().unwrap();
        let server = Association::server(
            reader,
            inbound::DatagramContext {
                listen: addr,
                peer: addr,
                local: addr,
            },
            None,
        );
        let dns = Target {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let nas_target = Target {
            host: "nas".into(),
            port: 53,
        };
        assert_eq!(server.recv_from().await.unwrap(), (dns.clone(), vec![0xab, 0xcd]));
        assert_eq!(server.recv_from().await.unwrap(), (nas_target, vec![]));
        assert_eq!(server.recv_from().await.unwrap(), (dns.clone(), vec![]));
        assert_eq!(server.recv_from().await.unwrap(), (dns, vec![0x42]));
    }
}

/// Shared, bounded sender state for both the initial OPEN pipeline and
/// ordinary Chunked writes. Padding uses overlapping randomized bucket
/// shaping within the 8-block / 32 KiB budget and never delays a write.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct PaddingTx {
    enabled: bool,
    blocks: u8,
    payload: usize,
}
impl PaddingTx {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            ..Default::default()
        }
    }
    pub fn needs_padding(&self) -> bool {
        self.enabled && self.blocks < 8 && self.payload < 32 * 1024
    }
    pub fn ordinary(&mut self) {
        self.enabled = false;
    }
    pub fn frame(
        &mut self,
        bytes: &[u8],
        max_wire: usize,
        max_payload: usize,
        out: &mut Vec<u8>,
    ) -> usize {
        let limit = bytes
            .len()
            .min(max_payload)
            .min(MAX_DATA)
            .min(max_wire.saturating_sub(4));
        if limit == 0 {
            return 0;
        }
        if self.needs_padding() {
            let n = limit.min(16 * 1024).min(32 * 1024 - self.payload);
            let pad = random_bucket_pad(n, max_wire);
            let word = (1u32 << 30) | ((n as u32) << 15) | pad as u32;
            out.extend_from_slice(&word.to_be_bytes());
            out.extend_from_slice(&bytes[..n]);
            out.resize(out.len() + pad, 0);
            self.blocks += 1;
            self.payload += n;
            return n;
        }
        self.enabled = false;
        out.extend_from_slice(&(limit as u32).to_be_bytes());
        out.extend_from_slice(&bytes[..limit]);
        limit
    }
}

pub(crate) fn uniform_u32(bound: u32) -> u32 {
    if bound <= 1 {
        return 0;
    }
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let mut r = [0u8; 4];
        if getrandom::fill(&mut r).is_err() {
            return 0;
        }
        let sample = u32::from_be_bytes(r);
        if sample >= threshold {
            return sample % bound;
        }
    }
}

fn random_bucket_pad(data_len: usize, max_wire: usize) -> usize {
    let base = 4 + data_len;
    let max_pad = max_wire.saturating_sub(base).min(2048);
    if max_pad == 0 {
        return 0;
    }
    let coin = uniform_u32(100);
    let (lo, hi) = if base < 256 {
        if coin < 75 {
            (192, 512)
        } else {
            (512, 1024)
        }
    } else if base < 512 {
        if coin < 50 {
            (base, 512)
        } else {
            (512, 1024)
        }
    } else if base < 1024 {
        if coin < 65 {
            (base, 1024)
        } else {
            (1280, 1792)
        }
    } else if base < 1792 {
        if coin < 65 {
            (base.max(1280), 1792)
        } else {
            (2048, 2560)
        }
    } else if base < 2560 {
        if coin < 65 {
            (base.max(2048), 2560)
        } else {
            (base + 128, base + 1024)
        }
    } else {
        (base + 64, base + 1024)
    };
    let span = (hi - lo) as u32;
    let target = lo + uniform_u32(span) as usize;
    target.saturating_sub(base).min(max_pad)
}

pub(crate) fn random_settings_pad(mode: AuthMode) -> u16 {
    match mode {
        AuthMode::Standby => (128 + uniform_u32(641)) as u16,
        AuthMode::Inline => (32 + uniform_u32(225)) as u16,
    }
}

pub(crate) fn random_response_pad() -> u8 {
    (16 + uniform_u32(145)) as u8
}

pub(crate) fn jitter_raw_threshold(threshold: Option<usize>) -> Option<usize> {
    let base = threshold?;
    if base < 64 * 1024 {
        return Some(base);
    }
    let min = base - base / 4;
    let max = base.saturating_add(base / 2);
    let span = max.saturating_sub(min).saturating_add(1);
    let mut r = [0u8; 8];
    let _ = getrandom::fill(&mut r);
    let offset = (u64::from_be_bytes(r) as usize) % span;
    Some(min + offset)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = StatusCode::Ok.number(),
    DnsFailed = StatusCode::DnsFailed.number(),
    Unreachable = StatusCode::Unreachable.number(),
    Refused = StatusCode::Refused.number(),
    TimedOut = StatusCode::TimedOut.number(),
    Reset = StatusCode::Reset.number(),
    PolicyDenied = StatusCode::PolicyDenied.number(),
    AuthRevoked = StatusCode::AuthRevoked.number(),
    QuotaExceeded = StatusCode::QuotaExceeded.number(),
    Draining = StatusCode::Draining.number(),
    ProtocolError = StatusCode::ProtocolError.number(),
    Unsupported = StatusCode::Unsupported.number(),
    ProxyFailed = StatusCode::ProxyFailed.number(),
}

impl Status {
    pub fn failure(self) -> Option<(&'static str, &'static str, io::ErrorKind, &'static str)> {
        Self::rejection(self as u8)
    }

    pub(crate) fn rejection(
        value: u8,
    ) -> Option<(&'static str, &'static str, io::ErrorKind, &'static str)> {
        use StatusCode::*;
        use cage_proto::status::Fault;
        let code = StatusCode::from(value);
        let (stage, reason, detail) = match code {
            Ok => return None,
            Refused => ("connect", "refused", "target refused connection"),
            Unreachable => ("connect", "hostUnreachable", "target unreachable"),
            TimedOut => ("connect", "timeout", "target connection timed out"),
            PolicyDenied => ("route", "denied", "connection denied by server policy"),
            AuthRevoked => ("open", "unauthorized", "authorization revoked"),
            Draining => ("open", "draining", "server is draining"),
            DnsFailed => ("resolve", "notFound", "target resolution failed"),
            Reset => ("connect", "reset", "target connection reset"),
            ProxyFailed => ("open", "proxyFailed", "internal proxy node failure"),
            ProtocolError => ("open", "invalid", "invalid Cage Wire request"),
            QuotaExceeded => ("open", "quotaExceeded", "server connection quota exceeded"),
            Unsupported => ("open", "unsupported", "requested mode not enabled on server"),
            Cancelled => ("open", "remoteRejected", "connection rejected by server"),
            Unknown(_) => match code.fault() {
                Fault::Proxy => ("open", "proxyFailed", "internal proxy node failure"),
                Fault::Target => ("connect", "remoteRejected", "remote target connection failed"),
                Fault::Admission => ("open", "denied", "admission denied by server"),
                Fault::Protocol => ("open", "unsupported", "server protocol negotiation failed"),
                Fault::Cancelled | Fault::Unknown => {
                    ("open", "remoteRejected", "connection rejected by server")
                }
            },
        };
        Some((stage, reason, code.io_kind(), detail))
    }
}
