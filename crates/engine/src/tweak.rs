//! Low-level parameter tuning. Omitted fields use built-in defaults and are not written back to config, allowing defaults to evolve across releases.
//! The engine is rebuilt on config updates, and settings take effect for subsequently established connections.
use serde::{Deserialize, Serialize};
use std::time::Duration;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tweak {
    #[serde(default, skip_serializing_if = "is_default")]
    pub connection: Connection,
    /// Userspace network stack for WireGuard and WARP endpoints.
    #[serde(default, skip_serializing_if = "is_default")]
    pub stack: Stack,
    /// QUIC connections for TUIC and Hysteria2.
    #[serde(default, skip_serializing_if = "is_default")]
    pub quic: Quic,
    /// OS TCP sockets (excluding the userspace TCP/IP stack).
    #[serde(default, skip_serializing_if = "is_default")]
    pub tcp: Tcp,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Connection {
    /// Timeout for establishing an outbound connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    /// Idle timeout before closing an inactive UDP session; defaults depend on the capture mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_idle_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tcp {
    /// Kernel TCP unsent-data low-water mark (`TCP_NOTSENT_LOWAT`); 0 uses the system default.
    /// Defaults to 128 KiB for regular TCP and 256 KiB for relay paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_sent_lowat_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Stack {
    /// Allocated once per TCP connection and also acts as the receive window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_receive_buffer_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_send_buffer_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Quic {
    /// TUIC client only: pin Quinn drivers for the same endpoint to a dedicated thread pool; disabled by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedicated_drivers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_receive_window_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive_window_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_window_bytes: Option<u64>,
    /// TUIC only: maximum number of pooled connections per outbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u64>,
    /// TUIC only: open a new connection when all existing connections reach this count of active TCP relays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams_per_connection: Option<u64>,
    /// Maximum datagrams coalesced per segmented send (GSO); defaults to 10.
    /// Higher values reduce syscalls at the cost of larger bursts, which can hurt throughput when the peer returns flow-control credit slowly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_transmit_segments: Option<u64>,
    /// Maximum datagrams generated per connection driver poll before yielding; defaults to 20.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_transmit_datagrams: Option<u64>,
    /// Experimental per-path adaptive transmit budget; disabled by default. Any explicit fixed transmit limit takes precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive_transmit_budget: Option<bool>,
    /// macOS only: batch send/receive using `sendmsg_x`/`recvmsg_x`; enabled by default for subsequently created sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apple_batch: Option<bool>,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

fn check(
    value: Option<u64>,
    range: std::ops::RangeInclusive<u64>,
    name: &str,
) -> Result<(), String> {
    match value {
        Some(value) if !range.contains(&value) => Err(format!(
            "Tweak parameter {name} must be between {} and {}",
            range.start(),
            range.end()
        )),
        _ => Ok(()),
    }
}

impl Tweak {
    pub fn validate(&self) -> Result<(), String> {
        let Self {
            connection,
            stack,
            quic,
            tcp,
        } = self;
        check(
            connection.connect_timeout_ms,
            1_000..=300_000,
            "connection.connectTimeoutMs",
        )?;
        check(
            connection.udp_idle_timeout_ms,
            1_000..=3_600_000,
            "connection.udpIdleTimeoutMs",
        )?;
        check(
            stack.tcp_receive_buffer_bytes,
            16 * KIB..=16 * MIB,
            "stack.tcpReceiveBufferBytes",
        )?;
        check(
            stack.tcp_send_buffer_bytes,
            16 * KIB..=16 * MIB,
            "stack.tcpSendBufferBytes",
        )?;
        check(
            quic.stream_receive_window_bytes,
            64 * KIB..=256 * MIB,
            "quic.streamReceiveWindowBytes",
        )?;
        check(
            quic.receive_window_bytes,
            64 * KIB..=256 * MIB,
            "quic.receiveWindowBytes",
        )?;
        check(
            quic.send_window_bytes,
            64 * KIB..=256 * MIB,
            "quic.sendWindowBytes",
        )?;
        check(quic.max_connections, 1..=16, "quic.maxConnections")?;
        check(
            quic.streams_per_connection,
            1..=1024,
            "quic.streamsPerConnection",
        )?;
        check(
            quic.max_transmit_segments,
            1..=64,
            "quic.maxTransmitSegments",
        )?;
        check(
            quic.max_transmit_datagrams,
            1..=1024,
            "quic.maxTransmitDatagrams",
        )?;
        check(
            tcp.not_sent_lowat_bytes,
            0..=16 * MIB,
            "tcp.notSentLowatBytes",
        )?;
        Ok(())
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connection
            .connect_timeout_ms
            .map_or(DEFAULT_CONNECT_TIMEOUT, Duration::from_millis)
    }

    pub fn tcp_not_sent_lowat(&self) -> Option<u32> {
        self.tcp.not_sent_lowat_bytes.map(|value| value as u32)
    }

    /// `default` is the built-in value for the active capture mode.
    pub fn udp_idle_timeout(&self, default: Duration) -> Duration {
        self.connection
            .udp_idle_timeout_ms
            .map_or(default, Duration::from_millis)
    }

    pub(crate) fn stack_buffers(&self) -> endpoint::StackBuffers {
        let default = endpoint::StackBuffers::default();
        endpoint::StackBuffers {
            tcp_receive: self
                .stack
                .tcp_receive_buffer_bytes
                .map_or(default.tcp_receive, |v| v as usize),
            tcp_send: self
                .stack
                .tcp_send_buffer_bytes
                .map_or(default.tcp_send, |v| v as usize),
        }
    }

    pub(crate) fn quic_windows(&self) -> outbound::QuicWindows {
        let default = outbound::QuicWindows::default();
        outbound::QuicWindows {
            stream_receive: self
                .quic
                .stream_receive_window_bytes
                .map_or(default.stream_receive, |v| v as u32),
            receive: self
                .quic
                .receive_window_bytes
                .map_or(default.receive, |v| v as u32),
            send: self.quic.send_window_bytes.unwrap_or(default.send),
        }
    }

    /// Shared by client outbounds and server inbounds.
    pub fn quic_transmit(&self) -> outbound::QuicTransmit {
        outbound::QuicTransmit {
            segments: self.quic.max_transmit_segments.map(|v| v as usize),
            datagrams: self.quic.max_transmit_datagrams.map(|v| v as usize),
            apple_batch: cfg!(target_os = "macos").then(|| self.apple_batch()),
            adaptive: self.quic.adaptive_transmit_budget.unwrap_or(false),
        }
    }

    pub fn apple_batch(&self) -> bool {
        self.quic.apple_batch.unwrap_or(true)
    }

    pub(crate) fn tuic_pool(&self) -> tuic::Pool {
        let default = tuic::Pool::default();
        tuic::Pool {
            max_connections: self
                .quic
                .max_connections
                .map_or(default.max_connections, |v| v as usize),
            streams_per_connection: self
                .quic
                .streams_per_connection
                .map_or(default.streams_per_connection, |v| v as usize),
            ..default
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omits_unset_values_and_rejects_unknown_or_out_of_range() {
        let parse = |value: serde_json::Value| serde_json::from_value::<Tweak>(value);
        let tweak = parse(serde_json::json!({"connection": {"connectTimeoutMs": 5000}})).unwrap();
        tweak.validate().unwrap();
        assert_eq!(tweak.connect_timeout(), Duration::from_secs(5));
        assert_eq!(
            serde_json::to_value(&tweak).unwrap(),
            serde_json::json!({"connection": {"connectTimeoutMs": 5000}})
        );
        assert!(Tweak::default().quic_windows() == outbound::QuicWindows::default());
        for enabled in [false, true] {
            let json = serde_json::json!({"quic": {"dedicatedDrivers": enabled}});
            let tweak = parse(json.clone()).unwrap();
            tweak.validate().unwrap();
            assert_eq!(tweak.quic.dedicated_drivers, Some(enabled));
            assert_eq!(serde_json::to_value(tweak).unwrap(), json);
        }
        assert!(parse(serde_json::json!({"quic": {"dedicatedDrivers": 1}})).is_err());

        let json = serde_json::json!({"quic": {"adaptiveTransmitBudget": true}});
        let tweak = parse(json.clone()).unwrap();
        tweak.validate().unwrap();
        assert!(tweak.quic_transmit().adaptive_enabled());
        assert_eq!(serde_json::to_value(tweak).unwrap(), json);
        let fixed = parse(serde_json::json!({"quic": {
            "adaptiveTransmitBudget": true, "maxTransmitSegments": 16
        }}))
        .unwrap();
        fixed.validate().unwrap();
        assert!(!fixed.quic_transmit().adaptive_enabled());

        assert_eq!(Tweak::default().tcp_not_sent_lowat(), None);
        for value in [0, 16 * KIB, 256 * KIB] {
            let json = serde_json::json!({"tcp": {"notSentLowatBytes": value}});
            let tweak = parse(json.clone()).unwrap();
            tweak.validate().unwrap();
            assert_eq!(tweak.tcp_not_sent_lowat(), Some(value as u32));
            assert_eq!(serde_json::to_value(tweak).unwrap(), json);
        }
        assert!(
            parse(serde_json::json!({"tcp": {"notSentLowatBytes": 16 * MIB + 1}}))
                .unwrap()
                .validate()
                .is_err()
        );

        assert!(parse(serde_json::json!({"connection": {"connectTimeout": 5000}})).is_err());
        assert!(parse(serde_json::json!({"stak": {}})).is_err());
        let error = parse(serde_json::json!({"stack": {"tcpReceiveBufferBytes": 1024}}))
            .unwrap()
            .validate()
            .unwrap_err();
        assert!(error.contains("stack.tcpReceiveBufferBytes"));
    }
}
