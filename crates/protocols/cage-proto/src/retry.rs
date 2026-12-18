//! Shared Cage submission states and automatic retry eligibility (RFC §7.2).
//!
//! Profile-specific transport non-processing proofs (such as Direct H2/H3
//! `REFUSED_STREAM`, `H3_REQUEST_REJECTED`, or qualifying `GOAWAY` frames prior
//! to `ServerProof`) are validated by the profile and represented here via
//! [`UnprocessedTransport`].
use crate::status::{PeerFailure, StatusCode};
use std::{fmt, io};

/// Logical submission progression of a single flow `OPEN` attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionState {
    /// `OPEN` has not been written to the underlying carrier yet.
    NotSubmitted,
    /// `OPEN` was written (or started writing), outcome unknown.
    PossiblySubmitted,
    /// `OPEN_OK` was authenticated and validated; replay is permanently forbidden.
    Confirmed,
    /// `OPEN_ERROR` was authenticated and validated.
    Rejected {
        code: StatusCode,
        no_target_attempt: bool,
    },
}

/// Authorized retry category when an attempt is proven never to have accessed the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryKind {
    /// `OPEN` was never submitted, or a profile-verified transport proof
    /// confirmed the request stream was refused before processing.
    UnprocessedTransport,
    /// `STATUS_DRAINING (0x13)` with `NO_TARGET_ATTEMPT`: node is draining,
    /// caller may switch to another healthy node.
    Draining,
    /// `STATUS_QUOTA_EXCEEDED (0x12)` with `NO_TARGET_ATTEMPT`: caller may
    /// backoff or switch route according to quota policy.
    QuotaExceeded,
    /// `STATUS_UNSUPPORTED (0x21)` with `NO_TARGET_ATTEMPT`: caller may switch
    /// to a route or mode supporting the required capability.
    Unsupported,
    /// `STATUS_PROXY_FAILED (0x40)` with `NO_TARGET_ATTEMPT`: proxy internal
    /// failure prior to target access; caller may failover to another healthy node.
    ProxyFailover,
}

impl RetryKind {
    /// Whether reconnecting to the *same* proxy node on a fresh carrier/connection is appropriate.
    pub const fn permits_same_node_reconnect(self) -> bool {
        matches!(self, Self::UnprocessedTransport)
    }

    /// Whether failing over to a different healthy proxy node is permitted.
    pub const fn permits_node_failover(self) -> bool {
        matches!(
            self,
            Self::UnprocessedTransport | Self::Draining | Self::ProxyFailover
        )
    }

    /// Whether bounded quota backoff or alternate-quota route selection is permitted.
    pub const fn permits_quota_retry(self) -> bool {
        matches!(self, Self::QuotaExceeded)
    }

    /// Whether switching to a path/mode that satisfies the required capability is permitted.
    pub const fn permits_capability_fallback(self) -> bool {
        matches!(self, Self::Unsupported)
    }
}

/// Classify a validated `OPEN_ERROR` status and its `NO_TARGET_ATTEMPT` flag.
pub const fn classify_rejection(code: StatusCode, no_target_attempt: bool) -> Option<RetryKind> {
    if !no_target_attempt {
        return None;
    }
    match code {
        StatusCode::Draining => Some(RetryKind::Draining),
        StatusCode::QuotaExceeded => Some(RetryKind::QuotaExceeded),
        StatusCode::Unsupported => Some(RetryKind::Unsupported),
        StatusCode::ProxyFailed => Some(RetryKind::ProxyFailover),
        _ => None,
    }
}

impl SubmissionState {
    pub const fn retry_kind(self) -> Option<RetryKind> {
        match self {
            Self::NotSubmitted => Some(RetryKind::UnprocessedTransport),
            Self::PossiblySubmitted | Self::Confirmed => None,
            Self::Rejected {
                code,
                no_target_attempt,
            } => classify_rejection(code, no_target_attempt),
        }
    }
}

/// Check the complete RFC §7.2 replay preconditions:
/// 1. Valid unattempted-target retry classification (`kind.is_some()`),
/// 2. All pre-open payload bytes, datagram boundaries, and half-close state can be reconstructed,
/// 3. Remaining bounded retry budget (`attempt < max_attempts`).
pub const fn can_replay(
    kind: Option<RetryKind>,
    payload_recoverable: bool,
    attempt: usize,
    max_attempts: usize,
) -> bool {
    kind.is_some() && payload_recoverable && attempt < max_attempts
}

/// Marker attached to an [`io::Error`] when a profile validates transport-level
/// proof that a submitted request stream was refused without processing
/// (e.g., Direct H2 `REFUSED_STREAM` / `GOAWAY`, Direct H3 `H3_REQUEST_REJECTED` / `GOAWAY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnprocessedTransport {
    detail: &'static str,
}

impl UnprocessedTransport {
    pub const fn new(detail: &'static str) -> Self {
        Self { detail }
    }

    pub fn into_io_error(self, kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, self)
    }
}

impl fmt::Display for UnprocessedTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.detail)
    }
}

impl std::error::Error for UnprocessedTransport {}

pub fn is_unprocessed_transport(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<UnprocessedTransport>())
}

/// Extract [`RetryKind`] from an attempt's submission progress and terminal [`io::Error`].
///
/// - Once `confirmed` is `true`, automatic replay is unconditionally `None`.
/// - Before `submitted` becomes `true`, any pre-submission failure yields [`RetryKind::UnprocessedTransport`].
/// - While `submitted && !confirmed`, only an explicit [`UnprocessedTransport`] proof or a
///   qualifying [`PeerFailure::Rejected`] with `no_target_attempt == true` yields `Some`.
pub fn retry_kind_from_error(
    submitted: bool,
    confirmed: bool,
    error: &io::Error,
) -> Option<RetryKind> {
    if confirmed {
        return None;
    }
    if !submitted {
        return Some(RetryKind::UnprocessedTransport);
    }
    let inner = error.get_ref()?;
    if inner.is::<UnprocessedTransport>() {
        return Some(RetryKind::UnprocessedTransport);
    }
    inner.downcast_ref::<PeerFailure>()?.retry_kind()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_four_proven_rejection_codes_permit_post_submission_retry() {
        for raw in 0..=u8::MAX {
            let code = StatusCode::from(raw);
            assert_eq!(classify_rejection(code, false), None);
            let expected = match raw {
                0x12 => Some(RetryKind::QuotaExceeded),
                0x13 => Some(RetryKind::Draining),
                0x21 => Some(RetryKind::Unsupported),
                0x40 => Some(RetryKind::ProxyFailover),
                _ => None,
            };
            assert_eq!(classify_rejection(code, true), expected, "code 0x{raw:02x}");
        }
    }

    #[test]
    fn replay_requires_proof_recoverable_payload_and_bounded_budget() {
        let kind = Some(RetryKind::ProxyFailover);
        assert!(can_replay(kind, true, 0, 1));
        assert!(!can_replay(kind, false, 0, 1));
        assert!(!can_replay(kind, true, 1, 1));
        assert!(!can_replay(None, true, 0, 2));
    }

    #[test]
    fn error_extraction_respects_confirmed_and_transport_proofs() {
        let transport_err =
            UnprocessedTransport::new("H2 REFUSED_STREAM").into_io_error(io::ErrorKind::Other);
        assert_eq!(
            retry_kind_from_error(true, false, &transport_err),
            Some(RetryKind::UnprocessedTransport)
        );
        assert_eq!(retry_kind_from_error(true, true, &transport_err), None);

        let copied = PeerFailure::copy_error(&transport_err);
        assert!(is_unprocessed_transport(&copied));
        assert_eq!(
            retry_kind_from_error(true, false, &copied),
            Some(RetryKind::UnprocessedTransport)
        );

        let drain_err = StatusCode::Draining.rejection(true);
        assert_eq!(
            retry_kind_from_error(true, false, &drain_err),
            Some(RetryKind::Draining)
        );
        let revoked_err = StatusCode::AuthRevoked.rejection(true);
        assert_eq!(retry_kind_from_error(true, false, &revoked_err), None);
        let timeout_err = io::Error::from(io::ErrorKind::TimedOut);
        assert_eq!(retry_kind_from_error(true, false, &timeout_err), None);
        assert_eq!(
            retry_kind_from_error(false, false, &timeout_err),
            Some(RetryKind::UnprocessedTransport)
        );
    }
}
