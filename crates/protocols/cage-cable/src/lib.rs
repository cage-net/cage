//! Cage Cable: each H2/H3 POST or WSS Upgrade carries exactly one application flow.

pub mod auth;
pub mod client;
pub mod crypto;
mod datagram;
pub mod fallback;
pub mod grpc;
pub mod probe;
pub mod proto;
pub mod server;
pub mod state;
pub mod timing;
pub mod ws;

pub use auth::Mode;
pub use client::Client;
pub use outbound::parse_uuid;
pub use server::Listener;

pub use cage_proto::auth_header::{
    AuthDecision, default_http_response, default_http1_response_bytes,
};
pub use cage_proto::credentials::{encode_psk, parse_psk, validate_service_id};

use outbound::Target;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

pub(crate) trait FlowChannels {
    fn write_channel<T>(self) -> (mpsc::Sender<T>, mpsc::Receiver<T>);
    fn read_channel<T>(self) -> (mpsc::Sender<T>, mpsc::Receiver<T>);
}

impl FlowChannels for proto::FlowMode {
    fn write_channel<T>(self) -> (mpsc::Sender<T>, mpsc::Receiver<T>) {
        mpsc::channel(if self.is_tcp() { 8 } else { 32 })
    }

    fn read_channel<T>(self) -> (mpsc::Sender<T>, mpsc::Receiver<T>) {
        mpsc::channel(if self.is_tcp() {
            // The server receives up to 16 pre-sent units plus one FIN while dialing; all must fit in the queue at once.
            20
        } else {
            // The connection-level H3 DATAGRAM dispatcher must keep reading for other associations; a full queue drops packets.
            64
        })
    }
}

/// Bidirectional expiration and sojourn-time telemetry for ordered UDP queues (§6.2.1).
#[derive(Debug, Default)]
pub struct UdpQueueStats {
    pub uplink_expired: AtomicU64,
    pub downlink_expired: AtomicU64,
    pub uplink_max_sojourn_us: AtomicU64,
    pub downlink_max_sojourn_us: AtomicU64,
}

impl UdpQueueStats {
    pub fn record_uplink(&self, sojourn: Duration, expired: bool) {
        let us = sojourn.as_micros().min(u64::MAX as u128) as u64;
        self.uplink_max_sojourn_us.fetch_max(us, Ordering::Relaxed);
        if expired {
            self.uplink_expired.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_downlink(&self, sojourn: Duration, expired: bool) {
        let us = sojourn.as_micros().min(u64::MAX as u128) as u64;
        self.downlink_max_sojourn_us
            .fetch_max(us, Ordering::Relaxed);
        if expired {
            self.downlink_expired.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub const ALPN_H3: &[u8] = b"h3";
pub const DEFAULT_PATH: &str = "/api.v1.SyncService/Stream";
pub use cage_proto::auth_header::{DEFAULT_AUTH_HEADER, DEFAULT_PROOF_HEADER};
pub const TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Chrome-scale initial H2 flow-control windows (6 MiB stream window / 15 MiB connection window).
pub const H2_STREAM_WINDOW: u32 = 6 * 1024 * 1024;
pub const H2_CONNECTION_WINDOW: u32 = 15 * 1024 * 1024;
/// Mainstream max concurrent streams limit advertised by the server.
pub const H2_SERVER_MAX_CONCURRENT_STREAMS: u32 = 128;

pub use config_model::CageCableCarrier as Carrier;

pub fn valid_auth_header(name: &str, carrier: Carrier) -> bool {
    use cage_proto::auth_header::Envelope;
    let envelope = match carrier {
        Carrier::Ws => Envelope::WebSocket,
        Carrier::H2 | Carrier::H3 | Carrier::Auto => Envelope::Grpc,
    };
    envelope.allows_auth_header(name)
}

pub fn valid_proof_header(name: &str) -> bool {
    cage_proto::auth_header::allows_proof_header(name)
}

pub fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= u16::MAX as usize
        && !path.contains('#')
        && !path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && path
            .parse::<http::uri::PathAndQuery>()
            .is_ok_and(|p| p.as_str() == path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Congestion {
    Cubic,
    Bbr,
    BbrQuiche,
    Bbr2,
    NewReno,
    /// Taut: this project's custom congestion controller; see the `taut` crate.
    #[default]
    Taut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapingConfig {
    pub enabled: bool,
    pub initial_messages: usize,
    pub initial_bytes: usize,
    /// Per-direction cumulative padding byte budget cap (default 1536 B, <= 3 KiB combined bidirectional).
    pub max_padding_bytes: usize,
}

impl Default for ShapingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_messages: 6,
            initial_bytes: 16 * 1024,
            max_padding_bytes: 1536,
        }
    }
}

/// Per-direction staged overlapping-bucket traffic shaper (shared by client and server):
/// pads payloads into overlapping target ranges (covering 1..=2048 B, including post-quantum TLS ClientHello),
/// strictly bounded by `initial_messages`, `initial_bytes`, and `max_padding_bytes`.
#[derive(Debug, Clone)]
pub struct ShapingState {
    cfg: ShapingConfig,
    msgs: usize,
    bytes: usize,
    pad_bytes: usize,
}

impl ShapingState {
    pub fn new(cfg: ShapingConfig) -> Self {
        Self {
            cfg,
            msgs: 0,
            bytes: 0,
            pad_bytes: 0,
        }
    }

    pub fn is_exhausted(&self) -> bool {
        !self.cfg.enabled
            || self.msgs >= self.cfg.initial_messages
            || self.bytes >= self.cfg.initial_bytes
            || self.pad_bytes >= self.cfg.max_padding_bytes
    }

    /// Compute overlapping-bucket random padding bytes for the current batch payload; returns `None` once outside the window or budget.
    pub fn next_padding(&mut self, payload_len: usize) -> Option<bytes::Bytes> {
        self.next_padding_with_budget(payload_len, proto::MAX_PADDING_LEN)
    }

    /// Padding during pre-send is further constrained by the stream's remaining allowance.
    pub fn next_padding_with_budget(
        &mut self,
        payload_len: usize,
        max_pad_for_batch: usize,
    ) -> Option<bytes::Bytes> {
        static ZERO_PAD: [u8; proto::MAX_PADDING_LEN] = [0u8; proto::MAX_PADDING_LEN];
        if !self.cfg.enabled
            || max_pad_for_batch == 0
            || self.msgs >= self.cfg.initial_messages
            || self.bytes >= self.cfg.initial_bytes
            || self.pad_bytes >= self.cfg.max_padding_bytes
        {
            return None;
        }
        self.msgs += 1;
        self.bytes = self.bytes.saturating_add(payload_len);

        // Overlapping target buckets: small messages of different lengths (e.g., 100 B and 400 B) map into the same output range [512, 1024),
        // and post-quantum X25519MLKEM768 ClientHello (~1600-1800 B) maps into [2048, 2560).
        let (target_min, target_max) = match payload_len {
            0 => (192usize, 512usize),
            1..=512 => (512, 1024),
            513..=1280 => (1280, 1792),
            1281..=2048 => (2048, 2560),
            _ => return None,
        };
        let mut r = [0u8; 2];
        let _ = getrandom::fill(&mut r);
        let span = target_max.saturating_sub(target_min).max(1);
        let target = target_min + (usize::from(u16::from_be_bytes(r)) % span);
        let wanted = target.saturating_sub(payload_len);
        let budget_left = self.cfg.max_padding_bytes.saturating_sub(self.pad_bytes);
        let pad_len = wanted
            .min(budget_left)
            .min(max_pad_for_batch)
            .min(proto::MAX_PADDING_LEN);
        if pad_len == 0 {
            return None;
        }
        self.pad_bytes = self.pad_bytes.saturating_add(pad_len);
        Some(bytes::Bytes::from_static(&ZERO_PAD[..pad_len]))
    }
}

/// Default transmit batching: both peers run Cage, relaxing Quinn's 10/20 defaults.
pub const TRANSMIT: outbound::QuicTransmit = outbound::QuicTransmit {
    segments: Some(32),
    datagrams: Some(64),
    apple_batch: None,
    adaptive: false,
};

#[derive(Debug, Clone)]
pub struct Config {
    pub server: Target,
    pub user_id: [u8; 16],
    pub psk: [u8; crypto::PSK_LEN],
    pub service_id: String,
    pub mode: Mode,
    pub carrier: Carrier,
    pub path: String,
    pub auth_header: String,
    pub proof_header: String,
    pub server_name: Option<String>,
    pub verify_name: Option<String>,
    pub ech_config_list: Option<String>,
    pub skip_cert_verify: bool,
    pub client_fingerprint: Option<String>,
    pub quic_version: Option<outbound::QuicVersion>,
    pub congestion: Congestion,
    pub windows: outbound::QuicWindows,
    pub transmit: outbound::QuicTransmit,
    /// Optional PTO backoff cap; defaults to `None` to match browser behavior, or `Some(outbound::quic::MAX_PTO_BACKOFF)` for lossy/roaming networks.
    pub max_pto_backoff: Option<Duration>,
    pub inner_cipher: crypto::InnerCipher,
    pub udp_multi_target: bool,
    pub h2: config_model::CageCableH2Config,
    pub record_size_kib: u32,
    /// Whether to negotiate unreliable HTTP/3 Datagrams (RFC 9297) for UDP over Direct H3 (default true; set to false to send all UDP reliably in-stream).
    pub h3_datagram: bool,
    pub shaping: ShapingConfig,
}

impl Config {
    pub fn new(server: Target, user_id: [u8; 16], psk: [u8; crypto::PSK_LEN]) -> Self {
        let service_id = server.host.clone();
        Self {
            server,
            user_id,
            psk,
            service_id,
            mode: Mode::Direct,
            carrier: Carrier::Auto,
            path: DEFAULT_PATH.to_owned(),
            auth_header: DEFAULT_AUTH_HEADER.to_owned(),
            proof_header: DEFAULT_PROOF_HEADER.to_owned(),
            server_name: None,
            verify_name: None,
            ech_config_list: None,
            skip_cert_verify: false,
            client_fingerprint: None,
            quic_version: None,
            congestion: Congestion::default(),
            windows: outbound::QuicWindows::default(),
            transmit: outbound::QuicTransmit::default(),
            max_pto_backoff: None,
            inner_cipher: crypto::InnerCipher::Auto,
            udp_multi_target: false,
            h2: Default::default(),
            record_size_kib: 64,
            h3_datagram: true,
            shaping: ShapingConfig::default(),
        }
    }
}
