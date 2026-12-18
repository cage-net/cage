//! Wire and Cable status values, direction checks and error attribution.
use std::{fmt, io};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// Generate both directions from one registry. Unknown codes still round-trip.
macro_rules! status_codes {
    ($($name:ident = $value:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum StatusCode {
            $($name,)+
            Unknown(u8),
        }

        impl From<u8> for StatusCode {
            fn from(value: u8) -> Self {
                match value {
                    $($value => Self::$name,)+
                    _ => Self::Unknown(value),
                }
            }
        }

        impl StatusCode {
            pub const fn number(self) -> u8 {
                match self {
                    $(Self::$name => $value,)+
                    Self::Unknown(value) => value,
                }
            }
        }
    };
}

status_codes! {
    Ok = 0x00,
    DnsFailed = 0x01,
    Unreachable = 0x02,
    Refused = 0x03,
    TimedOut = 0x04,
    Reset = 0x05,
    PolicyDenied = 0x10,
    AuthRevoked = 0x11,
    QuotaExceeded = 0x12,
    Draining = 0x13,
    ProtocolError = 0x20,
    Unsupported = 0x21,
    Cancelled = 0x30,
    ProxyFailed = 0x40,
}

impl StatusCode {
    pub fn from_u64(v: u64) -> io::Result<Self> {
        let value = u8::try_from(v).map_err(|_| invalid("invalid status code"))?;
        Ok(Self::from(value))
    }

    pub fn from_connect_error(kind: io::ErrorKind) -> Self {
        use io::ErrorKind as Kind;
        match kind {
            Kind::ConnectionRefused => Self::Refused,
            Kind::TimedOut => Self::TimedOut,
            Kind::NetworkUnreachable | Kind::HostUnreachable => Self::Unreachable,
            Kind::PermissionDenied => Self::PolicyDenied,
            Kind::NotFound => Self::DnsFailed,
            Kind::ConnectionReset => Self::Reset,
            Kind::InvalidData => Self::ProtocolError,
            Kind::ResourceBusy => Self::QuotaExceeded,
            Kind::Unsupported => Self::Unsupported,
            // BrokenPipe alone does not identify a reset by the target.
            _ => Self::ProxyFailed,
        }
    }

    pub const fn fault(self) -> Fault {
        match self.number() {
            1..=0x0f => Fault::Target,
            0x10..=0x1f => Fault::Admission,
            0x20..=0x2f => Fault::Protocol,
            0x30..=0x3f => Fault::Cancelled,
            0x40..=0x4f => Fault::Proxy,
            _ => Fault::Unknown,
        }
    }

    pub const fn is_target_fault(self) -> bool {
        matches!(self.fault(), Fault::Target)
    }

    pub const fn is_admission_fault(self) -> bool {
        matches!(self.fault(), Fault::Admission)
    }

    pub const fn is_protocol_fault(self) -> bool {
        matches!(self.fault(), Fault::Protocol)
    }

    pub const fn is_cancelled(self) -> bool {
        matches!(self.fault(), Fault::Cancelled)
    }

    pub const fn is_proxy_fault(self) -> bool {
        matches!(self.fault(), Fault::Proxy)
    }

    pub fn validate_open_error(self) -> io::Result<()> {
        match self.number() {
            0 | 0x30..=0x3f => Err(invalid("invalid OPEN_ERROR status")),
            _ => Ok(()),
        }
    }

    pub fn validate_abort(self, uplink: bool) -> io::Result<()> {
        match self.number() {
            0 => Err(invalid("invalid ABORT status")),
            1..=0x1f | 0x21 | 0x40..=0x4f if uplink => Err(invalid("invalid client ABORT status")),
            _ => Ok(()),
        }
    }

    pub fn rejection(self, no_target_attempt: bool) -> io::Error {
        io::Error::new(
            self.io_kind(),
            PeerFailure::Rejected {
                code: self.number(),
                no_target_attempt,
            },
        )
    }
    pub fn aborted(self) -> io::Error {
        io::Error::new(
            self.io_kind(),
            PeerFailure::Aborted {
                code: self.number(),
            },
        )
    }

    pub fn io_kind(self) -> io::ErrorKind {
        match self {
            Self::Refused => io::ErrorKind::ConnectionRefused,
            Self::Unreachable => io::ErrorKind::HostUnreachable,
            Self::TimedOut => io::ErrorKind::TimedOut,
            Self::PolicyDenied => io::ErrorKind::PermissionDenied,
            Self::DnsFailed => io::ErrorKind::NotFound,
            Self::Reset => io::ErrorKind::ConnectionReset,
            Self::ProtocolError => io::ErrorKind::InvalidData,
            Self::QuotaExceeded | Self::Draining => io::ErrorKind::ResourceBusy,
            Self::AuthRevoked => io::ErrorKind::PermissionDenied,
            Self::Unsupported => io::ErrorKind::Unsupported,
            Self::Unknown(0x01..=0x0f) => io::ErrorKind::ConnectionAborted,
            Self::Unknown(0x10..=0x1f) => io::ErrorKind::PermissionDenied,
            Self::Unknown(0x20..=0x2f) => io::ErrorKind::Unsupported,
            Self::Cancelled | Self::Unknown(0x30..=0x3f) => io::ErrorKind::Interrupted,
            Self::ProxyFailed | Self::Ok | Self::Unknown(_) => io::ErrorKind::Other,
        }
    }

    pub fn into_io_error(self, detail: &str) -> io::Error {
        let kind = self.io_kind();
        if detail.is_empty() {
            io::Error::from(kind)
        } else {
            io::Error::new(kind, detail.to_owned())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerFailure {
    Rejected { code: u8, no_target_attempt: bool },
    Aborted { code: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Target,
    Admission,
    Protocol,
    Cancelled,
    Proxy,
    Unknown,
}

impl PeerFailure {
    pub fn status(self) -> StatusCode {
        let code = match self {
            Self::Rejected { code, .. } | Self::Aborted { code } => code,
        };
        StatusCode::from(code)
    }

    pub const fn has_no_target_attempt(self) -> bool {
        matches!(
            self,
            Self::Rejected {
                no_target_attempt: true,
                ..
            }
        )
    }

    pub fn fault(self) -> Fault {
        self.status().fault()
    }

    pub fn retry_kind(self) -> Option<crate::retry::RetryKind> {
        match self {
            Self::Rejected {
                code,
                no_target_attempt,
            } => crate::retry::classify_rejection(StatusCode::from(code), no_target_attempt),
            Self::Aborted { .. } => None,
        }
    }

    pub fn permits_automatic_retry(self) -> bool {
        self.retry_kind().is_some()
    }

    /// Whether switching to another healthy proxy node is permitted (`STATUS_DRAINING` or `STATUS_PROXY_FAILED` with `NO_TARGET_ATTEMPT`).
    pub fn permits_node_failover(self) -> bool {
        self.retry_kind()
            .is_some_and(crate::retry::RetryKind::permits_node_failover)
    }

    /// A different healthy node may be considered for a proxy fault only.
    /// The caller still needs a replayable request, fresh authentication and a retry budget.
    pub fn permits_proxy_failover(self) -> bool {
        matches!(
            self.retry_kind(),
            Some(crate::retry::RetryKind::ProxyFailover)
        )
    }

    pub fn copy_error(error: &io::Error) -> io::Error {
        if let Some(inner) = error.get_ref() {
            if let Some(failure) = inner.downcast_ref::<Self>() {
                return io::Error::new(error.kind(), *failure);
            }
            if let Some(unprocessed) = inner.downcast_ref::<crate::retry::UnprocessedTransport>() {
                return io::Error::new(error.kind(), *unprocessed);
            }
        }
        io::Error::new(error.kind(), error.to_string())
    }
}
impl fmt::Display for PeerFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { code, .. } => write!(f, "Cage OPEN_ERROR (0x{code:02x})"),
            Self::Aborted { code } => write!(f, "Cage ABORT (0x{code:02x})"),
        }
    }
}
impl std::error::Error for PeerFailure {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_ranges_apply_to_known_and_unassigned_values() {
        for value in 0..=u8::MAX {
            let code = StatusCode::from(value);
            assert_eq!(code.number(), value);
            assert_eq!(
                code.validate_open_error().is_ok(),
                matches!(value, 1..=0x2f | 0x40..=0xff)
            );
            assert_eq!(code.validate_abort(false).is_ok(), value != 0);
            assert_eq!(
                code.validate_abort(true).is_ok(),
                matches!(value, 0x20 | 0x22..=0x3f | 0x50..=0xff)
            );
        }
    }

    #[test]
    fn connect_failure_requires_evidence_for_target_reset() {
        use io::ErrorKind::*;
        for (kind, expected) in [
            (ConnectionReset, StatusCode::Reset),
            (ConnectionRefused, StatusCode::Refused),
            (BrokenPipe, StatusCode::ProxyFailed),
            (OutOfMemory, StatusCode::ProxyFailed),
            (ResourceBusy, StatusCode::QuotaExceeded),
        ] {
            let status = StatusCode::from_connect_error(kind);
            assert_eq!(status, expected);
            assert_eq!(StatusCode::from(status.number()), expected);
        }
    }

    #[test]
    fn attribution_never_substitutes_for_replay_evidence() {
        for code in [0x40, 0x41, 0x4f, 0x50, 0xff] {
            for no_target_attempt in [true, false] {
                let failure = PeerFailure::Rejected {
                    code,
                    no_target_attempt,
                };
                assert_eq!(
                    failure.permits_proxy_failover(),
                    code == 0x40 && no_target_attempt
                );
                assert_eq!(failure.fault() == Fault::Proxy, code <= 0x4f);
            }
            assert!(!PeerFailure::Aborted { code }.permits_proxy_failover());
        }
        assert_eq!(
            PeerFailure::Aborted { code: 0x31 }.fault(),
            Fault::Cancelled
        );
    }
}
